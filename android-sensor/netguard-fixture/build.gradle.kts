plugins {
    id("com.android.application")
}

android {
    namespace = "com.bobsome1.watchdawg.netguardfixture"
    compileSdk = 35
    sourceSets.getByName("main").java.srcDir(rootProject.file("netguard-common/src/main/java"))
    sourceSets.getByName("main").java.srcDir(rootProject.file("netguard-common/src/nativePreview/java"))
    sourceSets.getByName("androidTest").java.srcDir(rootProject.file("netguard-common/src/androidTest/java"))

    defaultConfig {
        applicationId = "com.bobsome1.watchdawg.netguardfixture"
        minSdk = 29
        targetSdk = 35
        testInstrumentationRunner = "android.test.InstrumentationTestRunner"
        testInstrumentationRunnerArguments["notAnnotation"] =
            "com.bobsome1.watchdawg.netguardfixture.ManagedPolicyFixtureTest\$RequiresDeviceOwner"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildTypes {
        create("managedVpn") {
            initWith(getByName("debug"))
            applicationIdSuffix = ".managedvpn"
            matchingFallbacks += "debug"
        }
        create("competitor") {
            initWith(getByName("debug"))
            applicationIdSuffix = ".competitor"
            matchingFallbacks += "debug"
        }
        create("telecomPeer") {
            initWith(getByName("debug"))
            applicationIdSuffix = ".telecompeer"
            matchingFallbacks += "debug"
        }
    }
}

dependencies {
    implementation(files(providers.gradleProperty("netGuardFixtureAar").get()))
    androidTestCompileOnly(files(android.sdkDirectory.resolve("platforms/android-35/optional/android.test.base.jar")))
    androidTestCompileOnly(files(android.sdkDirectory.resolve("platforms/android-35/optional/android.test.runner.jar")))
}
