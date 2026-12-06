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
                    includeVersion("com.fasterxml.jackson.dataformat", "jackson-dataformat-xml", "2.22.3")
                    includeVersion("com.google.guava", "failureaccess", "1.0.3")
                    includeVersion("com.google.guava", "guava", "33.7.1-jre")
                    includeVersion("com.google.inject", "guice", "5.1.0")
                    includeVersion("com.networknt", "json-schema-validator", "2.0.8")
                    includeVersion("org.apache.maven", "maven-artifact", "3.10.0")
                    includeVersion("org.apache.maven", "maven-builder-support", "3.10.0")
                    includeVersion("org.apache.maven", "maven-model", "3.10.0")
                    includeVersion("org.apache.maven", "maven-model-builder", "3.10.0")
                    includeVersion("org.apache.maven", "maven-plugin-api", "3.10.0")
                    includeVersion("org.apache.maven", "maven-repository-metadata", "3.10.0")
                    includeVersion("org.apache.maven", "maven-resolver-provider", "3.10.0")
                    includeVersion("org.apache.maven", "maven-settings", "3.10.0")
                    includeVersion("org.apache.maven", "maven-settings-builder", "3.10.0")
                    includeVersion("org.apache.maven.resolver", "maven-resolver-api", "2.0.24")
                    includeVersion("org.apache.maven.resolver", "maven-resolver-impl", "2.0.24")
                    includeVersion("org.apache.maven.resolver", "maven-resolver-spi", "2.0.24")
                    includeVersion("org.apache.maven.resolver", "maven-resolver-util", "2.0.24")
                    includeVersion("org.codehaus.plexus", "plexus-classworlds", "2.12.1")
                    includeVersion("org.codehaus.plexus", "plexus-component-annotations", "2.2.0")
                    includeVersion("org.codehaus.plexus", "plexus-interpolation", "1.30.0")
                    includeVersion("org.codehaus.plexus", "plexus-utils", "3.6.2")
                    includeVersion("org.eclipse.sisu", "org.eclipse.sisu.inject", "1.1.0")
                    includeVersion("org.eclipse.sisu", "org.eclipse.sisu.plexus", "1.1.0")
                    includeVersion("org.ow2.asm", "asm", "9.10.1")
                    includeVersion("org.slf4j", "slf4j-api", "2.0.19")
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
