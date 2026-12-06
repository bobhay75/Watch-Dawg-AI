pluginManagement {
    // LiteRT-LM contains Kotlin 2.4 metadata, which requires R8 9.1.29.
    buildscript {
        repositories {
            maven("https://storage.googleapis.com/r8-releases/raw") {
                content { includeModule("com.android.tools", "r8") }
            }
            google()
            mavenCentral()
        }
        dependencies {
            classpath("com.android.tools:r8:9.1.29")
        }
    }

    repositories {
        google()
        // Maven Central's mirror also serves transitive plugin POMs during shared-runner throttling.
        if (System.getenv("GITHUB_ACTIONS") == "true") {
            maven("https://maven-central.storage-download.googleapis.com/maven2")
        }
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "WatchDawgSensor"
include(":app")

if (providers.gradleProperty("netGuardFixtureAar").isPresent) {
    include(":netguard-fixture")
}
