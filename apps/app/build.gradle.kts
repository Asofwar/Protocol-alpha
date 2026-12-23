import com.android.build.api.artifact.SingleArtifact
import java.util.zip.ZipFile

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
        // CameraX and Compose also ship 32-bit libraries. Only advertise ABIs
        // for which the Android build ships the Rust tunnel (T-16.4).
        ndk { abiFilters += setOf("arm64-v8a", "x86_64") }
    }

    buildTypes {
        release {
            // No signing here: release.yml signs the APK after the build
            // (.github/scripts/sign-apk.sh), so Gradle never sees the key.
            // R8 stays off until a check on a device: shrinking bugs (JNI
            // names, reflection in serialization) show only at run time.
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

// Each ABI advertised by the APK must be able to load NativeBridge. Check the
// packaged artifact, since transitive AARs contribute their own native code.
androidComponents.onVariants { variant ->
    val apks = variant.artifacts.get(SingleArtifact.APK)
    val rustLibs = rootProject.fileTree("tunnel/build/rustJniLibs") {
        include("*/libalpha_android.so")
    }
    val verify = tasks.register("check${variant.name.replaceFirstChar { it.uppercase() }}ApkAbis") {
        inputs.dir(apks)
        inputs.files(rustLibs)
        doLast {
            val apk = apks.get().asFile.listFiles().orEmpty().single { it.extension == "apk" }
            ZipFile(apk).use { zip ->
                val abis = zip.entries().asSequence().map { it.name }
                    .filter { it.startsWith("lib/") && it.endsWith(".so") }
                    .map { it.substringAfter('/').substringBefore('/') }
                    .toSet()
                check(abis == setOf("arm64-v8a", "x86_64")) {
                    "Unexpected native ABIs in ${apk.name}: $abis"
                }
                // A checkout without cargo-ndk still supports JVM-only development.
                if (!rustLibs.isEmpty) {
                    for (abi in abis) {
                        val path = "lib/$abi/libalpha_android.so"
                        check((zip.getEntry(path)?.size ?: 0L) > 0L) {
                            "Missing or empty $path in ${apk.name}"
                        }
                    }
                }
            }
        }
    }
    tasks.named("check") { dependsOn(verify) }
}
