// The Android app (ROADMAP.md T-20.3): the shared screens of :ui on top of
// the tunnel of :tunnel, plus what only Android has: the Keystore for the
// keys, the Activity Result API for files and permissions, Wi-Fi names, the
// camera for QR codes.
//
// AGP 9 compiles Kotlin itself (built-in Kotlin), as in :tunnel; the Compose
// compiler plugin comes from the catalog's Kotlin version.
plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

// One version for the whole project: [workspace.package] of Cargo.toml, which
// release.yml checks against the tag and the desktop app uses too, so the app
// cannot stay at an old version after a bump.
val workspaceVersion: String = rootDir.resolve("../Cargo.toml").readLines()
    .dropWhile { it.trim() != "[workspace.package]" }
    .drop(1)
    .takeWhile { !it.trim().startsWith("[") }
    .firstOrNull { it.trim().startsWith("version") }
    ?.substringAfter('"')
    ?.substringBefore('"')
    ?: error("no version in [workspace.package] of Cargo.toml")

// Android installs an update only over a smaller versionCode, so it grows with
// every release: MAJOR.MINOR.PATCH as MAJOR * 1_000_000 + MINOR * 1_000 + PATCH
// (0.1.0 is 1000). A pre-release suffix such as -rc.1 is not part of the code.
val workspaceVersionCode: Int = workspaceVersion.substringBefore('-').split('.').let { parts ->
    require(parts.size == 3) { "version $workspaceVersion is not MAJOR.MINOR.PATCH" }
    val (major, minor, patch) = parts.map { it.toInt() }
    require(minor < 1000 && patch < 1000) { "version $workspaceVersion does not fit the versionCode scheme" }
    major * 1_000_000 + minor * 1_000 + patch
}

android {
    namespace = "io.github.asofwar.protocolalpha"
    // Compose 1.13 needs the Android 37.1 APIs at compile time, as in :ui.
    compileSdk {
        version = release(37) {
            minorApiLevel = 1
        }
    }

    defaultConfig {
        applicationId = "io.github.asofwar.protocolalpha"
        // Same as :tunnel and :ui.
        minSdk = 26
        // Android 17, the newest API level AGP 9.5 supports.
        targetSdk = 37
        versionCode = workspaceVersionCode
        versionName = workspaceVersion
    }

    buildTypes {
        release {
            // R8 stays off until a release PR adds signing and a check on a
            // device: shrinking bugs (JNI names, reflection in serialization)
            // show only at run time, and nothing here can run the APK yet.
            // :tunnel already ships the keep rule for its JNI bridge.
            isMinifyEnabled = false
        }
    }

    buildFeatures {
        compose = true
        // BuildConfig.VERSION_NAME for the About section.
        buildConfig = true
    }

    // Same bytecode level as the other modules; Kotlin's jvmTarget follows it.
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    compilerOptions {
        allWarningsAsErrors.set(true)
    }
}

dependencies {
    implementation(project(":ui"))
    implementation(project(":tunnel"))
    implementation(libs.androidx.activity.compose)
    // QR codes (T-20.3c): CameraX for the scanner's preview and frames, ZXing
    // to decode and encode. CameraX needs camera2 at run time.
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.zxing.core)
    implementation(libs.compose.runtime)
    implementation(libs.kotlinx.coroutines.android)

    // kotlin-test-junit5 rather than kotlin-test, as in :tunnel.
    testImplementation(libs.kotlin.test.junit5)
    testImplementation(libs.kotlinx.coroutines.test)
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
}
