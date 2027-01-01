// Packages the Rust `libtoloo.so` (built with cargo-ndk) into a NativeActivity
// APK hosted by gpui-mobile's GpuiActivity.

fun resolveGpuiMobileSrc(): File {
    val explicit = System.getenv("GPUI_MOBILE_SRC")?.takeIf { it.isNotBlank() }?.let(::File)
    if (explicit != null) {
        val root = if (File(explicit, "android/java").isDirectory) explicit else File(explicit, "src")
        return root
    }

    val pinnedRev = "247d46235e3f5b09db8ef69c216d5ce3b354ce4e"
    val cargoHome = File(
        System.getenv("CARGO_HOME") ?: File(System.getProperty("user.home"), ".cargo").path,
    )
    val checkouts = File(cargoHome, "git/checkouts")
    val candidates = checkouts
        .listFiles { dir -> dir.isDirectory && dir.name.startsWith("gpui-mobile-") }
        ?.flatMap { repo -> repo.listFiles()?.toList() ?: emptyList() }
        ?.map { checkout -> File(checkout, "src") }
        ?.filter { src -> File(src, "android/java").isDirectory }
        ?: emptyList()
    val match = candidates.firstOrNull { src ->
        src.parentFile?.name?.startsWith(pinnedRev.take(7)) == true
    } ?: candidates.firstOrNull()
    if (match == null) {
        throw GradleException(
            "gpui-mobile Java sources were not found under $checkouts. " +
                "Run `cargo fetch` first or set GPUI_MOBILE_SRC to the gpui-mobile crate root.",
        )
    }
    return match
}

plugins {
    id("com.android.application")
}

val gpuiMobileSrc = resolveGpuiMobileSrc()

android {
    namespace = "dev.toloo.app"
    compileSdk = 34

    defaultConfig {
        applicationId = "dev.toloo.app"
        minSdk = 26
        targetSdk = 34
        versionCode = 15
        versionName = "0.5.10"

        ndk {
            abiFilters += listOf("arm64-v8a")
        }

        manifestPlaceholders["nativeLibraryName"] = "toloo"
    }

    signingConfigs {
        create("releaseTest") {
            // Stable committed test keystore so every release APK has the same
            // signing certificate and can be installed as an in-place update.
            // This is public test-only material, not a production signing key.
            storeFile = rootProject.file("test-signing.p12")
            storeType = "PKCS12"
            storePassword = "toloo-test-signing-2026"
            keyAlias = "toloo-test"
            keyPassword = "toloo-test-signing-2026"
        }
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.getByName("releaseTest")
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
        debug {
            isDebuggable = true
            isJniDebuggable = true
        }
    }

    externalNativeBuild {
        // Intentionally empty: libtoloo.so is produced by cargo-ndk.
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }

    sourceSets {
        getByName("main") {
            jniLibs.srcDirs("src/main/jniLibs")
            java.srcDir(File(gpuiMobileSrc, "android/java"))
            java.srcDir(File(gpuiMobileSrc, "packages/clipboard/java"))
        }
    }

    packaging {
        jniLibs {
            keepDebugSymbols += listOf("*/arm64-v8a/libtoloo.so")
        }
    }

    lint {
        abortOnError = false
        checkReleaseBuilds = false
    }
}

dependencies {
    implementation("androidx.core:core:1.12.0")
    implementation("androidx.core:core-splashscreen:1.0.1")
}
