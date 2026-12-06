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
        // Use the official Central mirror on hosted runners to avoid shared-egress throttling.
        if (System.getenv("GITHUB_ACTIONS") == "true") {
            maven("https://maven-central.storage-download.googleapis.com/maven2") {
                content {
                    includeVersion("org.apache.maven", "maven-core", "3.10.0")
                    includeVersion("org.apache.maven", "maven", "3.10.0")
                    includeVersion("org.apache.maven", "maven-parent", "50")
                    includeVersion("org.apache", "apache", "40")
                    includeVersion("org.cyclonedx", "cyclonedx-core-java", "13.4.0")
                    includeVersion("org.junit", "junit-bom", "5.14.4")
                    includeVersion("org.junit", "junit-bom", "6.1.3")
                    includeVersion("com.fasterxml.jackson", "jackson-bom", "2.22.3")
                    includeVersion("com.fasterxml.jackson", "jackson-parent", "2.22")
                    includeVersion("com.fasterxml", "oss-parent", "79")
                    includeVersion("com.github.package-url", "packageurl-java", "1.5.0")
                    includeVersion("org.jspecify", "jspecify", "1.0.1")
                }
            }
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
