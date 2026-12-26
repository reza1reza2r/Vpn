plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Release signing: the keystore (reza-release.jks) and its password are local secrets only and
// are never committed (.gitignore covers *.jks). Provide the password through the
// REZA_KEYSTORE_PASSWORD environment variable; when either is missing the release build is
// produced unsigned so CI/other machines can still compile it.
val rezaKeystore = rootProject.file("reza-release.jks")
val rezaKeystorePassword: String? = System.getenv("REZA_KEYSTORE_PASSWORD")
val rezaKeyAlias: String = System.getenv("REZA_KEY_ALIAS") ?: "reza"

android {
    namespace = "com.reza.vpn"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.reza.vpn"
        minSdk = 24
        targetSdk = 35
        versionCode = 3
        versionName = "1.0.2"

        // Universal build: include every ABI present inside libv2ray.aar
        // (armeabi-v7a, arm64-v8a, x86, x86_64) so the APK installs on all Android phones.
        // Override with -PABI_FILTER="arm64-v8a" for a smaller arm64-only build.
        val abiFilter = providers.gradleProperty("ABI_FILTER").getOrElse("armeabi-v7a,arm64-v8a,x86,x86_64")
        ndk {
            abiFilters += abiFilter.split(",").map { it.trim() }.filter { it.isNotEmpty() }
        }
    }

    signingConfigs {
        if (rezaKeystore.exists() && !rezaKeystorePassword.isNullOrEmpty()) {
            create("release") {
                storeFile = rezaKeystore
                storePassword = rezaKeystorePassword
                keyAlias = rezaKeyAlias
                keyPassword = rezaKeystorePassword
                enableV1Signing = true
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        release {
            // R8 shrinking removes the thousands of unused material-icons-extended classes so the
            // 4-ABI universal APK stays under the 64 MiB GitHub release-asset upload limit.
            // Obfuscation is disabled in proguard-rules.pro (-dontobfuscate) to stay reflection-safe.
            isMinifyEnabled = true
            isShrinkResources = false
            isDebuggable = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            signingConfig = signingConfigs.findByName("release")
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
        // Extract native libraries on install (matches android:extractNativeLibs="true").
        // Required for the 16 KB page size / Android 15+ devices and Xray's libgojni.so.
        jniLibs {
            useLegacyPackaging = true
        }
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

dependencies {
    // Xray-core (verified release: 2dust/AndroidLibXrayLite v26.12.22, downloaded by CI into app/libs)
    implementation(files("libs/libv2ray.aar"))

    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.fragment:fragment-ktx:1.8.5")

    implementation(platform("androidx.compose:compose-bom:2024.12.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.navigation:navigation-compose:2.8.5")
    debugImplementation("androidx.compose.ui:ui-tooling")

    implementation("com.google.code.gson:gson:2.11.0")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")

    testImplementation("junit:junit:4.13.2")
}
