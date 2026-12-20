// Android library: AlphaVpnService and the Rust core over JNI (ROADMAP.md T-16.4).
//
// AGP 9 compiles Kotlin itself (built-in Kotlin), so the
// org.jetbrains.kotlin.android plugin is not applied; the `kotlin {}` block
// below configures that built-in compilation.
plugins {
    alias(libs.plugins.android.library)
}

android {
    namespace = "io.github.asofwar.protocolalpha.tunnel"
    // Android 17, the newest API level AGP 9.5 supports.
    compileSdk = 37

    defaultConfig {
        // Android 8.0: notification channels and startForegroundService()
        // without compatibility code.
        minSdk = 26
        consumerProguardFiles("consumer-rules.pro")
    }

    // Same bytecode level as :tunnel-api; Kotlin's jvmTarget follows it.
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    // libalpha_android.so for each ABI, built from crates/alpha-android by
    // cargo-ndk into build/rustJniLibs/<abi>/. Without it (a plain checkout)
    // the library still builds, it just has no native code to load.
    sourceSets.getByName("main").jniLibs.directories.add(
        layout.buildDirectory.dir("rustJniLibs").get().asFile.path,
    )
}

kotlin {
    explicitApi()
    compilerOptions {
        allWarningsAsErrors.set(true)
    }
}

dependencies {
    api(project(":tunnel-api"))

    // kotlin-test-junit5 rather than kotlin-test: the JUnit variant of
    // kotlin-test is not picked automatically for Android unit tests.
    testImplementation(libs.kotlin.test.junit5)
    // android.jar only has stubs of org.json that throw; the JVM unit tests
    // need a real implementation.
    testImplementation(libs.org.json)
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
}
