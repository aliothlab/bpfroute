// SPDX-License-Identifier: GPL-2.0-or-later
plugins {
	alias(libs.plugins.android)
	alias(libs.plugins.compose)
}

fun git(vararg args: String) = providers.exec { commandLine("git", *args) }.standardOutput.asText.get().trim()

android {
	namespace = "io.github.aliothlab.approuting"
	compileSdk {
		version = release(37) { minorApiLevel = 2 }
	}
	buildToolsVersion = "37.0.0"

	defaultConfig {
		applicationId = "io.github.aliothlab.approuting"
		minSdk = 37
		targetSdk = 37
		// as the module has them
		versionCode = git("rev-list", "--count", "HEAD").toInt()
		versionName = git("describe", "--tags", "--always", "--dirty")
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

	// Nothing reads these on a device.
	packaging {
		resources.excludes += listOf("META-INF/**", "kotlin/**", "DebugProbesKt.bin")
	}

	androidResources {
		localeFilters += listOf("en", "zh-rCN")
	}

	dependenciesInfo {
		includeInApk = false
	}

	lint {
		abortOnError = true
		warningsAsErrors = true
		checkDependencies = true
		// The module, without which there is nothing to route, is for phones.
		disable += "ChromeOsAbiSupport"
	}

	testOptions {
		unitTests {
			isIncludeAndroidResources = true
			// Lets a test draw the screen the way a device does.
			all { it.systemProperty("robolectric.pixelCopyRenderMode", "hardware") }
		}
	}
}

kotlin {
	jvmToolchain(21)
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
