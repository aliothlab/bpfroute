// SPDX-License-Identifier: GPL-2.0-or-later
pluginManagement {
	repositories {
		google()
		maven(providers.gradleProperty("mavenMirror").get())
		mavenCentral()
	}
}

dependencyResolutionManagement {
	repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS
	repositories {
		google()
		maven(providers.gradleProperty("mavenMirror").get())
		mavenCentral()
	}
}

rootProject.name = "approuting"
