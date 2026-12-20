// The desktop app (ROADMAP.md T-20.5): the shared screens of :ui on Windows,
// macOS and Linux. The tunnel needs administrator rights, so the privileged
// `alpha service` runs it and keeps the profiles; this app talks to it over a
// Unix socket or a named pipe (docs/desktop-service.md, docs/desktop-app.md).
//
// `./gradlew :desktop:run` starts it. Installers come with a later PR.
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.compose.multiplatform)
    alias(libs.plugins.kotlin.serialization)
}

// Same bytecode level as the other modules. UnixDomainSocketAddress needs a
// JDK 16+ at run time, which Compose Desktop needs anyway.
java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
    }
}

dependencies {
    implementation(project(":ui"))
    // Compose 1.13 desktop artifacts carry Skia for every OS (the plugin's
    // `compose.desktop.currentOs` is deprecated for that reason).
    implementation(libs.compose.runtime)
    implementation(libs.compose.foundation)
    implementation(libs.compose.ui)
    implementation(libs.compose.material3)
    implementation(libs.kotlinx.coroutines.swing)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.jna.platform)

    testImplementation(libs.kotlin.test)
    testImplementation(libs.kotlinx.coroutines.test)
}

compose.desktop {
    application {
        mainClass = "io.github.asofwar.protocolalpha.desktop.MainKt"
    }
}

tasks.test {
    useJUnitPlatform()
}
