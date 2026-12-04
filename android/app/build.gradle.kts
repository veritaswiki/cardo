plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val cardoVersionName = providers.gradleProperty("cardoVersionName").orElse("0.3.0").get()
val cardoVersionCode = providers.gradleProperty("cardoVersionCode").map(String::toInt).orElse(3).get()
val cardoPublisherPubkeyHex = providers.gradleProperty("cardoPublisherPubkeyHex").orElse("").get()

val keystorePath = System.getenv("CARDO_ANDROID_KEYSTORE_PATH")
val keystorePass = System.getenv("CARDO_ANDROID_KEYSTORE_PASS")
val keyAliasEnv = System.getenv("CARDO_ANDROID_KEY_ALIAS")
val keyPassEnv = System.getenv("CARDO_ANDROID_KEY_PASS")
val hasReleaseSigning = !keystorePath.isNullOrBlank()
    && !keystorePass.isNullOrBlank()
    && !keyAliasEnv.isNullOrBlank()
    && !keyPassEnv.isNullOrBlank()

android {
    namespace = "wiki.veritas.cardo"
    compileSdk = 35

    defaultConfig {
        applicationId = "wiki.veritas.cardo"
        minSdk = 28
        targetSdk = 35
        versionCode = cardoVersionCode
        versionName = cardoVersionName

        ndk {
            abiFilters += listOf("arm64-v8a")
        }

        buildConfigField("String", "CARDO_VERSION_NAME", "\"$cardoVersionName\"")
        buildConfigField("String", "CARDO_PUBLISHER_PUBKEY_HEX", "\"$cardoPublisherPubkeyHex\"")
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(keystorePath!!)
                storePassword = keystorePass
                keyAlias = keyAliasEnv
                keyPassword = keyPassEnv
                storeType = if (keystorePath.endsWith(".p12", ignoreCase = true) ||
                    keystorePath.endsWith(".pfx", ignoreCase = true)
                ) {
                    "PKCS12"
                } else {
                    "JKS"
                }
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            signingConfig = if (hasReleaseSigning) {
                signingConfigs.getByName("release")
            } else {
                signingConfigs.getByName("debug")
            }
        }
        debug {
            isMinifyEnabled = false
        }
    }

    buildFeatures {
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    packaging {
        jniLibs {
            // Required on Android 10+ so PackageManager extracts libcardo_bin.so
            // into nativeLibraryDir with executable SELinux context.
            useLegacyPackaging = true
        }
        resources {
            excludes += setOf(
                "META-INF/*.kotlin_module",
                "META-INF/AL2.0",
                "META-INF/LGPL2.1"
            )
        }
    }
}

dependencies {
    // Zero third-party AndroidX/Material bloat: pure Android platform APIs +
    // Kotlin stdlib + native Rust libcardo_bin.so keep the APK tiny and fast.
}
