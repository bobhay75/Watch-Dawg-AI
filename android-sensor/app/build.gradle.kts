import org.cyclonedx.model.Component
import java.security.MessageDigest

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.cyclonedx.bom") version "3.6.1"
}

val ownerTcpAar = providers.gradleProperty("netGuardOwnerTcpAar")

android {
    namespace = "com.bobsome1.watchdawg.sensor"
    compileSdk = 35
    sourceSets.getByName("main").java.srcDir(rootProject.file("netguard-common/src/main/java"))
    sourceSets.getByName("androidTest").java.srcDir(rootProject.file("netguard-common/src/androidTest/java"))
    sourceSets.getByName("debug").java.srcDir("src/vpnPreview/kotlin")
    if (providers.gradleProperty("deepSentinelTestManagedPreview").isPresent) {
        testBuildType = "managedPreview"
    } else if (providers.gradleProperty("deepSentinelTestOwnerTcpPreview").isPresent) {
        testBuildType = "ownerTcpPreview"
    }

    defaultConfig {
        applicationId = "com.bobsome1.watchdawg.sensor"
        minSdk = 26
        targetSdk = 35
        versionCode = 5
        versionName = "0.3.1-survival-preview"

        testInstrumentationRunner = "android.test.InstrumentationTestRunner"
        if (providers.gradleProperty("deepSentinelExcludeCredentialFixture").isPresent) {
            testInstrumentationRunnerArguments["notAnnotation"] =
                "com.bobsome1.watchdawg.sensor.DeviceCredentialFixture"
        }
    }

    buildTypes {
        create("vpnPreview") {
            initWith(getByName("debug"))
            applicationIdSuffix = ".vpnpreview"
            matchingFallbacks += "debug"
        }
        if (ownerTcpAar.isPresent) {
            create("ownerTcpPreview") {
                initWith(getByName("debug"))
                applicationIdSuffix = ".tcppreview"
                matchingFallbacks += "debug"
            }
        }
        create("managedPreview") {
            initWith(getByName("debug"))
            applicationIdSuffix = ".managed"
            matchingFallbacks += "debug"
        }
        release {
            // CI records the exact source commit and tree alongside the release artifacts.
            vcsInfo.include = false
            isMinifyEnabled = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    if (ownerTcpAar.isPresent) {
        sourceSets.getByName("ownerTcpPreview").apply {
            java.srcDir("src/vpnPreview/kotlin")
            java.srcDir("src/ownerTcpPreview/kotlin")
            java.srcDir(rootProject.file("netguard-common/src/nativePreview/java"))
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

androidComponents {
    beforeVariants(selector().withBuildType("ownerTcpPreview")) { variant ->
        variant.minSdk = 29
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    if (ownerTcpAar.isPresent) {
        val pinnedAar = providers.provider {
            val archive = rootProject.file(ownerTcpAar.get())
            val checksum = MessageDigest.getInstance("SHA-256").digest(archive.readBytes())
                .joinToString("") { "%02x".format(it) }
            check(checksum == "2568dc70a4ed3bb0efea297cc19e1191fd75ba8f686eefb795d29c833aa249d2") {
                "The owner TCP preview requires the pinned source-built native AAR."
            }
            archive
        }
        add("ownerTcpPreviewImplementation", files(pinnedAar))
    }
    implementation("com.google.ai.edge.litertlm:litertlm-android:0.18.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    androidTestCompileOnly(files(android.sdkDirectory.resolve("platforms/android-35/optional/android.test.base.jar")))
    androidTestCompileOnly(files(android.sdkDirectory.resolve("platforms/android-35/optional/android.test.runner.jar")))
    testImplementation("junit:junit:4.13.2")
}


tasks.cyclonedxDirectBom {
    includeConfigs = listOf("releaseRuntimeClasspath")
    failOnUnresolvedDependencies = true
    projectType = Component.Type.APPLICATION
    componentName = checkNotNull(android.defaultConfig.applicationId)
    componentVersion = checkNotNull(android.defaultConfig.versionName)
    jsonOutput.set(layout.buildDirectory.file("reports/deep-sentinel/release-sbom.json"))
    xmlOutput.unsetConvention()
}

configurations.matching { it.name == "releaseRuntimeClasspath" }.configureEach {
    resolutionStrategy.activateDependencyLocking()
}
