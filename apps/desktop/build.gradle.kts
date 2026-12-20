// The desktop app (ROADMAP.md T-20.5): the shared screens of :ui on Windows,
// macOS and Linux. The tunnel needs administrator rights, so the privileged
// `alpha service` runs it and keeps the profiles; this app talks to it over a
// Unix socket or a named pipe (docs/desktop-service.md, docs/desktop-app.md).
//
// `./gradlew :desktop:run` starts it; `./gradlew :desktop:packageDistributionForCurrentOS`
// builds the installer of the current OS (T-20.5c): MSI on Windows, DMG on
// macOS, DEB and RPM on Linux. The workflow desktop-packages.yml builds them in
// CI and for releases.
import org.jetbrains.compose.desktop.application.dsl.TargetFormat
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

// One version for the project: the workspace version of Cargo.toml, which
// release.yml checks against the tag. It fits the Windows and Linux formats
// (MAJOR.MINOR.PATCH, MSI allows up to 255.255.65535).
val workspaceVersion: String = rootDir.resolve("../Cargo.toml").readLines()
    .dropWhile { it.trim() != "[workspace.package]" }
    .drop(1)
    .takeWhile { !it.trim().startsWith("[") }
    .firstOrNull { it.trim().startsWith("version") }
    ?.substringAfter('"')
    ?.substringBefore('"')
    ?: error("no version in [workspace.package] of Cargo.toml")

// jpackage on macOS refuses a version that starts with 0 (CFBundleVersion), so
// until 1.0 the macOS app calls itself 1.Y.Z for 0.Y.Z (docs/desktop-app.md).
val macVersion: String = workspaceVersion.split('.').let { parts ->
    if (parts.first() == "0") (listOf("1") + parts.drop(1)).joinToString(".") else workspaceVersion
}

compose.desktop {
    application {
        mainClass = "io.github.asofwar.protocolalpha.desktop.MainKt"

        nativeDistributions {
            targetFormats(TargetFormat.Msi, TargetFormat.Dmg, TargetFormat.Deb, TargetFormat.Rpm)
            packageName = "ProtocolAlpha"
            packageVersion = workspaceVersion
            description = "Protocol Alpha client"
            vendor = "Protocol Alpha"
            // The default runtime (java.base, java.desktop, java.logging,
            // jdk.crypto.ec) plus sun.misc.Unsafe, which JNA and Skiko may use.
            modules("jdk.unsupported")

            windows {
                iconFile.set(project.file("icons/protocol-alpha.ico"))
                menuGroup = "Protocol Alpha"
                menu = true
                shortcut = true
                // Per machine, into Program Files. A fixed code lets a newer MSI
                // replace the installed version.
                perUserInstall = false
                upgradeUuid = "0f8a61ea-62f3-40f3-85d4-926c66f05d4e"
            }
            macOS {
                iconFile.set(project.file("icons/protocol-alpha.icns"))
                bundleID = "io.github.asofwar.protocolalpha.desktop"
                packageVersion = macVersion
                appCategory = "public.app-category.utilities"
                dockName = "Protocol Alpha"
            }
            linux {
                iconFile.set(project.file("icons/protocol-alpha.png"))
                packageName = "protocol-alpha"
                appCategory = "Network"
                menuGroup = "Network"
                shortcut = true
                appRelease = "1"
                rpmLicenseType = "MIT or ASL 2.0"
            }
        }
    }
}

// Use the Linux launcher artwork for the window and service screen too.
tasks.processResources {
    from("icons/protocol-alpha.png")
}

tasks.test {
    useJUnitPlatform()
}
