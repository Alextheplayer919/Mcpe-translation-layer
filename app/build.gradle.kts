import java.io.File

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "io.mcpe.extractor"
    compileSdk = 34

    defaultConfig {
        applicationId = "io.mcpe.extractor"
        minSdk = 24
        targetSdk = 34
        versionCode = 5
        versionName = "2.0.0"

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            // Sign release with debug key by default so the release APK is also directly installable
            signingConfig = signingConfigs.getByName("debug")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        debug {
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    testOptions {
        unitTests.all { testTask ->
            val hostRustLibDir = File(rootProject.projectDir, "rust/mcpe_ghidra_rust/target/release").absolutePath
            val existingPath = System.getProperty("java.library.path").orEmpty()
            val combinedPath = if (existingPath.isEmpty()) {
                hostRustLibDir
            } else {
                "$hostRustLibDir${File.pathSeparator}$existingPath"
            }
            testTask.systemProperty("java.library.path", combinedPath)
        }
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.activity:activity-ktx:1.9.1")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.4")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")

    testImplementation("junit:junit:4.13.2")
}
