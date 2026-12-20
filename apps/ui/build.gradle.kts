// Shared screens of the Android and desktop apps (ROADMAP.md T-20): Compose
// Multiplatform, targets Android and JVM (desktop). Talks to the tunnel only
// through :tunnel-api, so the same code runs on top of VpnService (Android) and
// the alpha service (Windows, macOS, Linux).
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import java.util.Base64 // TEMPORARY

plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.android.kotlin.multiplatform.library)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.compose.multiplatform)
    alias(libs.plugins.kotlin.serialization)
}

kotlin {
    android {
        namespace = "io.github.asofwar.protocolalpha.ui"
        // Compose 1.13 needs the Android 37.1 APIs at compile time.
        compileSdk {
            version = release(37) {
                minorApiLevel = 1
            }
        }
        minSdk = 26
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_17)
        }
    }

    // Desktop: Windows, macOS and Linux.
    jvm {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_17)
        }
    }

    sourceSets {
        commonMain.dependencies {
            api(project(":tunnel-api"))
            api(project(":autotunnel"))
            implementation(libs.compose.runtime)
            implementation(libs.compose.foundation)
            implementation(libs.compose.ui)
            implementation(libs.compose.material3)
            implementation(libs.compose.material.icons.core)
            implementation(libs.kotlinx.serialization.json)
        }
        commonTest.dependencies {
            implementation(libs.kotlin.test)
            implementation(libs.kotlinx.coroutines.test)
        }
        // Compose's desktop artifacts carry Skia for every OS, so the tests run
        // the same on Linux CI and on a developer's Windows or macOS machine.
        jvmTest.dependencies {
            implementation(libs.compose.ui.test)
        }
    }
}

// Screenshots of every screen, rendered with fake data; CI uploads them.
tasks.named<Test>("jvmTest") {
    useJUnitPlatform()
    val dir = layout.buildDirectory.dir("screenshots")
    outputs.dir(dir)
    doFirst { systemProperty("screenshots.dir", dir.get().asFile.absolutePath) }
}

// TEMPORARY (reverted before review): print screenshots into the CI log.
tasks.named<Test>("jvmTest") {
    doLast {
        layout.buildDirectory.dir("screenshots").get().asFile.listFiles()?.sorted()?.forEach { f ->
            val b64 = Base64.getEncoder().encodeToString(f.readBytes())
            b64.chunked(4000).forEachIndexed { i, part -> println("SHOT ${f.name} $i $part") }
        }
    }
}
