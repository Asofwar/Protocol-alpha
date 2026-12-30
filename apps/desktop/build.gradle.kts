// The desktop app (ROADMAP.md T-20.5): the shared screens of :ui on Windows,
// macOS and Linux. The tunnel needs administrator rights, so the privileged
// `alpha service` runs it and keeps the profiles; this app talks to it over a
// Unix socket or a named pipe (docs/desktop-service.md, docs/desktop-app.md).
//
// `./gradlew :desktop:run` starts it; `./gradlew :desktop:packageDistributionForCurrentOS`
// builds the installer of the current OS (T-20.5c): MSI on Windows, PKG on
// macOS, DEB and RPM on Linux. MSI and PKG also install the service (T-25).
// The workflow desktop-packages.yml builds them in CI
// and for releases.
import java.net.URI
import java.nio.file.FileSystems
import java.nio.file.Files
import javax.inject.Inject
import org.gradle.process.ExecOperations
import org.jetbrains.compose.desktop.application.dsl.TargetFormat
import org.jetbrains.compose.desktop.application.tasks.AbstractJPackageTask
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
            targetFormats(TargetFormat.Msi, TargetFormat.Pkg, TargetFormat.Deb, TargetFormat.Rpm)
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
                // Per machine, into Program Files: the MSI installs a service. A
                // fixed code lets a newer MSI replace the installed version.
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

/**
 * Builds the MSI with the app and `alpha service` in it (ROADMAP.md T-25.1).
 *
 * The Compose plugin packs only the app, and its `packageMsi` leaves no way to
 * add to the WiX sources of jpackage: it passes a resource directory of its own
 * and empties it before each run. So this task runs jpackage on the same app
 * image with the settings of `packageMsi` and [wixSources].
 */
abstract class WindowsInstaller @Inject constructor(private val processes: ExecOperations) : DefaultTask() {
    /** The app as `createDistributable` leaves it. */
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val appImage: DirectoryProperty

    /** `alpha.exe`, `wintun.dll` and `wintun-LICENSE.txt`; [build] says which one is missing. */
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val serviceFiles: DirectoryProperty

    /** `alpha-service.wxi`, the service as WiX describes it, and `overrides.wxi`. */
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val wixSources: DirectoryProperty

    /** What jpackage is told about the package itself. */
    @get:Input
    abstract val packageArguments: ListProperty<String>

    /** The JDK whose jpackage runs: the one that runs Gradle. */
    @get:Input
    abstract val javaHome: Property<String>

    /** Where the MSI goes. */
    @get:OutputDirectory
    abstract val destinationDir: DirectoryProperty

    /** Builds the MSI. */
    @TaskAction
    fun build() {
        val service = serviceFiles.get().asFile
        for (name in listOf("alpha.exe", "wintun.dll", "wintun-LICENSE.txt")) {
            require(service.resolve(name).isFile) {
                "the installer needs $name in $service (docs/development.md)"
            }
        }
        destinationDir.get().asFile.listFiles()?.forEach { it.deleteRecursively() }
        val resources = temporaryDir.resolve("resources")
        resources.deleteRecursively()
        resources.mkdirs()
        wixSources.get().asFile.resolve("overrides.wxi").copyTo(resources.resolve("overrides.wxi"))
        resources.resolve("main.wxs").writeText(mainWithService(jpackageMain()))

        processes.exec {
            commandLine(
                listOf(File(javaHome.get(), "bin/jpackage.exe").path, "--type", "msi") +
                    listOf("--app-image", appImage.get().asFile.path) +
                    listOf("--resource-dir", resources.path) +
                    listOf("--dest", destinationDir.get().asFile.path) +
                    packageArguments.get(),
            )
            // WiX, which jpackage looks for in PATH; the Compose plugin reads
            // the same variable.
            System.getenv("WIX_PATH")?.let { wix ->
                environment("PATH", wix + File.pathSeparator + System.getenv("PATH").orEmpty())
            }
            environment("ALPHA_SERVICE_DIR", service.path)
            environment("ALPHA_SERVICE_WXI", wixSources.get().asFile.resolve("alpha-service.wxi").path)
        }
    }

    /** The WiX source that jpackage of this JDK starts from. */
    private fun jpackageMain(): String = Files.readString(
        FileSystems.getFileSystem(URI("jrt:/"))
            .getPath("modules", "jdk.jpackage", "jdk", "jpackage", "internal", "resources", "main.wxs"),
    )

    /**
     * [main] with the service: its component group in the feature of the app,
     * and `alpha-service.wxi`, which defines the group, behind the product,
     * where WiX allows fragments.
     *
     * jpackage removes the old version before the installation of the new one
     * begins; if that fails, nothing is left. Here the removal is a part of the
     * installation, so a failure brings the old version back (ROADMAP.md
     * T-26.2). REINSTALLMODE in `alpha-service.wxi` belongs to it.
     *
     * jpackage notes the folder of the app only in the first installation, and
     * a repair would clear the note. The service needs it for the next version
     * (crates/alpha-cli/src/service/msi.rs).
     */
    private fun mainWithService(main: String): String = main
        .addAfter("""<ComponentGroupRef Id="Files"/>""", """<ComponentGroupRef Id="AlphaService"/>""")
        .addAfter("</Product>", "<?include \$(env.ALPHA_SERVICE_WXI) ?>")
        .replaceSingle(
            """<RemoveExistingProducts Before="CostInitialize"/>""",
            """<RemoveExistingProducts After="InstallInitialize"/>""",
        )
        .replaceSingle(
            """<Custom Action="JpSetARPINSTALLLOCATION" After="CostFinalize">Not Installed</Custom>""",
            """<Custom Action="JpSetARPINSTALLLOCATION" After="CostFinalize"/>""",
        )

    private fun String.addAfter(anchor: String, addition: String): String =
        replaceSingle(anchor, "$anchor\n$addition")

    private fun String.replaceSingle(old: String, new: String): String {
        check(split(old).size == 2) {
            "main.wxs of this JDK's jpackage has no single $old: adapt WindowsInstaller to it"
        }
        return replace(old, new)
    }
}

// The Compose plugin adds its tasks after this script is evaluated, too.
afterEvaluate {
    // jpackage's stock PKG only carries the app. Route both Gradle entry
    // points through pkgbuild so a manual build also includes the daemon.
    if (System.getProperty("os.name").startsWith("Mac", ignoreCase = true)) {
        val pkg = tasks.named<AbstractJPackageTask>("packagePkg")
        val macInstaller = tasks.register<Exec>("packageMacInstaller") {
            group = "compose desktop"
            description = "Builds the macOS package with the app and launch daemon"
            dependsOn("createDistributable")
            val image = pkg.get().appImage.get().asFile.resolve("ProtocolAlpha.app")
            val output = pkg.get().destinationDir.get().asFile.resolve("ProtocolAlpha-$workspaceVersion-macos-arm64.pkg")
            val service = rootDir.resolve("../target/release/alpha")
            val scripts = rootDir.resolve("../scripts/macos")
            inputs.dir(image)
            inputs.file(service)
            inputs.dir(scripts)
            inputs.property("version", workspaceVersion)
            outputs.file(output)
            commandLine("/bin/bash", scripts.resolve("package.sh"), image, service, workspaceVersion, output)
        }
        pkg.configure {
            enabled = false
            dependsOn(macInstaller)
        }
        tasks.named("packageDistributionForCurrentOS") { dependsOn(macInstaller) }
    }

    val onWindows = System.getProperty("os.name").startsWith("Windows")
    val packageMsi = tasks.named<AbstractJPackageTask>("packageMsi") { enabled = false }
    val packageWindowsInstaller = tasks.register<WindowsInstaller>("packageWindowsInstaller") {
        group = "compose desktop"
        description = "Builds the MSI with the app and the service"
        onlyIf("an MSI can be built only on Windows") { onWindows }
        dependsOn("createDistributable")
        val msi = packageMsi.get()
        appImage.set(msi.appImage.dir(msi.packageName))
        // Filled as docs/development.md says.
        serviceFiles.set(
            layout.projectDirectory.dir(
                providers.gradleProperty("alphaServiceDir").orElse("../../target/windows-service"),
            ),
        )
        wixSources.set(layout.projectDirectory.dir("windows"))
        javaHome.set(msi.javaHome)
        destinationDir.set(msi.destinationDir)
        packageArguments.set(
            provider {
                buildList {
                    fun option(name: String, value: Provider<String>) {
                        value.orNull?.let { addAll(listOf(name, it)) }
                    }
                    fun flag(name: String, value: Provider<Boolean>) {
                        if (value.getOrElse(false)) add(name)
                    }
                    option("--name", msi.packageName)
                    option("--app-version", msi.packageVersion)
                    option("--description", msi.packageDescription)
                    option("--vendor", msi.packageVendor)
                    option("--icon", msi.iconFile.map { it.asFile.path })
                    option("--win-upgrade-uuid", msi.winUpgradeUuid)
                    option("--win-menu-group", msi.winMenuGroup)
                    flag("--win-menu", msi.winMenu)
                    flag("--win-shortcut", msi.winShortcut)
                    flag("--win-dir-chooser", msi.winDirChooser)
                    check(!msi.winPerUserInstall.getOrElse(false)) { "a service needs an MSI per machine" }
                }
            },
        )
    }
    tasks.named("packageDistributionForCurrentOS") { dependsOn(packageWindowsInstaller) }
}

// The version for the About section.
val versionResource = tasks.register<WriteProperties>("versionResource") {
    destinationFile.set(layout.buildDirectory.file("generated/version/protocol-alpha.properties"))
    property("version", workspaceVersion)
}

// Use the Linux launcher artwork for the window and service screen too.
tasks.processResources {
    from("icons/protocol-alpha.png")
    from(versionResource)
}

tasks.test {
    useJUnitPlatform()
}
