plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.bobsome1.watchdawg.sensor"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.bobsome1.watchdawg.sensor"
        minSdk = 26
        targetSdk = 35
        versionCode = 5
        versionName = "0.3.1-survival-preview"

        testInstrumentationRunner = "android.test.InstrumentationTestRunner"
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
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

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    implementation("com.google.ai.edge.litertlm:litertlm-android:0.18.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    androidTestCompileOnly(files(android.sdkDirectory.resolve("platforms/android-35/optional/android.test.base.jar")))
    androidTestCompileOnly(files(android.sdkDirectory.resolve("platforms/android-35/optional/android.test.runner.jar")))
    testImplementation("junit:junit:4.13.2")
}
