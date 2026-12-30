import java.io.File

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val abiSplitFilter = (project.findProperty("reidnsAbi") as? String)?.trim().orEmpty()
val signingStorePath = System.getenv("REIDNS_KEYSTORE_PATH")?.takeIf { it.isNotBlank() }
val requireReleaseSigning = System.getenv("REIDNS_REQUIRE_SIGNING") == "1"

android {
    namespace = "io.reidns.client"
    compileSdk = 35

    defaultConfig {
        applicationId = "io.reidns.client"
        minSdk = 24
        targetSdk = 35
        versionCode = (project.findProperty("reidnsVersionCode") as? String)?.toIntOrNull() ?: 1
        versionName = "0.8.0"

        ndk {
            when (abiSplitFilter) {
                "arm64-v8a", "armeabi-v7a", "x86_64" -> abiFilters.add(abiSplitFilter)
                else -> abiFilters.addAll(listOf("arm64-v8a", "armeabi-v7a", "x86_64"))
            }
        }
    }

    signingConfigs {
        if (signingStorePath != null && File(signingStorePath).exists()) {
            create("release") {
                storeFile = File(signingStorePath)
                storePassword = System.getenv("REIDNS_KEYSTORE_PASSWORD") ?: ""
                keyAlias = System.getenv("REIDNS_KEY_ALIAS") ?: ""
                keyPassword = System.getenv("REIDNS_KEY_PASSWORD") ?: ""
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            isShrinkResources = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            signingConfig = if (signingConfigs.findByName("release") != null) {
                signingConfigs.getByName("release")
            } else if (requireReleaseSigning) {
                throw GradleException("REIDNS_REQUIRE_SIGNING=1 but release keystore is missing!")
            } else {
                signingConfigs.getByName("debug")
            }
        }
        debug {
            applicationIdSuffix = ".debug"
            isDebuggable = true
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2024.12.01")
    implementation(composeBom)

    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")

    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("com.google.zxing:core:3.5.3")
}
