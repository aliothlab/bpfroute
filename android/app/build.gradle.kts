// SPDX-License-Identifier: GPL-2.0-or-later
import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import java.io.ByteArrayOutputStream

plugins {
	alias(libs.plugins.android)
	alias(libs.plugins.compose)
}

fun output(vararg command: String) = providers.exec { commandLine(*command) }.standardOutput.asText.get().trim()

android {
	namespace = "io.github.aliothlab.approuting"
	compileSdk {
		version = release(37) { minorApiLevel = 2 }
	}
	buildToolsVersion = "37.0.0"
	ndkVersion = "30.0.16248370"

	defaultConfig {
		applicationId = "io.github.aliothlab.approuting"
		minSdk = 37
		targetSdk = 37
		// same as the module
		versionCode = output("git", "rev-list", "--count", "HEAD").toInt()
		versionName = output(file("../version.sh").path)
		ndk { abiFilters += "arm64-v8a" }
	}

	buildTypes {
		release {
			isMinifyEnabled = true
			isShrinkResources = true
			proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
			vcsInfo.include = false
		}
	}

	// not used at runtime
	packaging {
		resources.excludes += listOf("META-INF/**", "kotlin/**", "DebugProbesKt.bin")
	}

	androidResources {
		// The module is already compressed.
		noCompress += "zip"
		localeFilters += listOf("en", "zh-rCN")
	}

	dependenciesInfo {
		includeInApk = false
	}

	lint {
		abortOnError = true
		warningsAsErrors = true
		checkDependencies = true
		// The module only supports phones.
		disable += "ChromeOsAbiSupport"
		// The result depends on what others release, not on the code.
		informational += listOf("AndroidGradlePluginVersion", "GradleDependency", "NewerVersionAvailable")
	}

	testOptions {
		unitTests {
			isIncludeAndroidResources = true
			all {
				// Robolectric loads native libraries.
				it.jvmArgs("--enable-native-access=ALL-UNNAMED")
				// render screenshots with hardware acceleration, like a device
				it.systemProperty("robolectric.pixelCopyRenderMode", "hardware")
				// Robolectric downloads its Android image itself, not through Gradle.
				it.systemProperty("robolectric.dependency.repo.url", providers.gradleProperty("mavenMirror").get())
			}
		}
	}
}

/** Builds the native library of the VPN mode, see engine/. */
abstract class Engine @Inject constructor(private val exec: ExecOperations, private val files: FileSystemOperations) : DefaultTask() {
	@get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE)
	abstract val source: DirectoryProperty

	@get:InputFiles @get:PathSensitive(PathSensitivity.RELATIVE)
	abstract val manifests: ConfigurableFileCollection

	@get:Internal
	abstract val ndk: DirectoryProperty

	@get:Internal
	abstract val target: DirectoryProperty

	/** Maps ABIs to architecture names. */
	@get:Input
	abstract val abis: MapProperty<String, String>

	@get:Input
	abstract val api: Property<Int>

	@get:OutputDirectory
	abstract val out: DirectoryProperty

	@TaskAction
	fun build() = files.sync {
		into(out)
		for ((abi, arch) in abis.get()) {
			val triple = "$arch-linux-android"
			val bin = ndk.dir("toolchains/llvm/prebuilt/linux-x86_64/bin").get()
			val clang = bin.file("$triple${api.get()}-clang").toString()
			exec.exec {
				workingDir(source.get().dir(".."))
				environment("CARGO_TARGET_${triple.uppercase().replace('-', '_')}_LINKER", clang)
				environment("CC_${triple.replace('-', '_')}", clang)
				environment("AR_${triple.replace('-', '_')}", bin.file("llvm-ar").toString())
				environment("CARGO_TARGET_DIR", target.get().toString())
				commandLine("cargo", "build", "--release", "--quiet", "--locked", "--lib", "--target", triple)
			}
			from(target.file("$triple/release/libengine.so")) { into(abi) }
		}
	}
}

/** Adds the module package, built by make -C android module. */
abstract class Packed @Inject constructor(private val files: FileSystemOperations) : DefaultTask() {
	@get:InputFile @get:PathSensitive(PathSensitivity.NONE)
	abstract val module: RegularFileProperty

	@get:OutputDirectory
	abstract val out: DirectoryProperty

	@TaskAction
	fun copy() = files.sync {
		from(module)
		into(out)
	}
}

/** Lists the libraries in the engine and their licenses. If a library offers a choice, Apache 2.0 is used, as the app already contains its text. */
abstract class Licenses @Inject constructor(private val exec: ExecOperations) : DefaultTask() {
	@get:InputFiles @get:PathSensitive(PathSensitivity.RELATIVE)
	abstract val manifests: ConfigurableFileCollection

	@get:Internal
	abstract val engine: DirectoryProperty

	@get:OutputDirectory
	abstract val out: DirectoryProperty

	private fun cargo(vararg args: String) = ByteArrayOutputStream().also {
		exec.exec {
			workingDir(engine)
			commandLine("cargo", *args, "--locked")
			standardOutput = it
		}
	}.toString()

	@TaskAction
	fun write() {
		val built = cargo("tree", "--target", "aarch64-linux-android", "--edges", "normal,no-proc-macro", "--prefix", "none", "--format", "{p}")
			.lineSequence().map { it.split(' ') }.filter { it.size > 1 }.map { it[0] to it[1].drop(1) }.toSet()
		val known = (JsonSlurper().parseText(cargo("metadata", "--format-version", "1")) as Map<*, *>)["packages"] as List<*>
		val libraries = known.map { it as Map<*, *> }.filter { it["source"] != null && it["name"] to it["version"] in built }.map {
			val terms = it["license"] as String
			if ("Apache-2.0" in terms.split(" OR ", "/")) return@map mapOf("name" to it["name"], "license" to "Apache-2.0")
			val files = File(it["manifest_path"] as String).parentFile.listFiles { f -> f.name.matches(Regex("(?i)(licen[cs]e|copying).*")) }!!.sorted()
			val mit = files.filter { f -> "MIT" in f.name && " OR " in terms }
			val texts = mit.ifEmpty { files }
			check(texts.isNotEmpty()) { "${it["name"]} has no license file" }
			mapOf("name" to it["name"], "license" to if (mit.isEmpty()) terms else "MIT", "text" to texts.joinToString("\n\n") { f -> f.readText().trim() })
		}.distinct() + mapOf("name" to "Rust standard library", "license" to "Apache-2.0")
		check(libraries.distinctBy { it["name"] }.size == libraries.size) { "two versions with different licenses" }
		out.file("raw/engine_licenses.json").get().asFile.apply { parentFile.mkdirs() }.writeText(JsonOutput.toJson(libraries))
	}
}

androidComponents {
	val abis = android.defaultConfig.ndk.abiFilters.associateWith(mapOf("arm64-v8a" to "aarch64", "x86_64" to "x86_64")::getValue)
	onVariants { variant ->
		val licenses = tasks.register<Licenses>("${variant.name}Licenses") {
			manifests.from("engine/Cargo.toml", "engine/Cargo.lock")
			engine = layout.projectDirectory.dir("engine")
		}
		variant.sources.res?.addGeneratedSourceDirectory(licenses, Licenses::out)
		val engine = tasks.register<Engine>("${variant.name}Engine") {
			source = layout.projectDirectory.dir("engine/src")
			// including the code shared with the module
			manifests.from("engine/Cargo.toml", "engine/Cargo.lock", "../resolver/Cargo.toml", fileTree("../resolver/src"))
			ndk = sdkComponents.ndkDirectory
			target = layout.projectDirectory.dir("engine/target")
			this.abis = abis
			api = android.defaultConfig.minSdk
		}
		val packed = tasks.register<Packed>("${variant.name}Module") {
			module = layout.projectDirectory.file("../out/${abis.values.single()}/module.zip")
		}
		variant.sources.assets?.addGeneratedSourceDirectory(packed, Packed::out)
		variant.sources.jniLibs?.addGeneratedSourceDirectory(engine, Engine::out)
	}
}

kotlin {
	compilerOptions {
		allWarningsAsErrors = true
	}
}

dependencies {
	implementation(libs.activity)
	implementation(platform(libs.compose.bom))
	implementation(libs.material3)

	testImplementation(platform(libs.compose.bom))
	testImplementation(libs.compose.test)
	testImplementation(libs.robolectric)
	testImplementation(libs.junit)
}
