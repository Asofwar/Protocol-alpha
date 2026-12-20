// Gradle project for the Protocol Alpha apps (ROADMAP.md T-16, T-20).
//
// :tunnel-api   plain Kotlin/JVM: the tunnel interface the UI talks to
// :tunnel       Android library: VpnService and the Rust core over JNI (T-16.4)
// :autotunnel   plain Kotlin/JVM: auto-tunneling rules shared by the apps (T-20)
// :ui           Compose Multiplatform: screens shared by Android and desktop (T-20)
// :app          Android application: :ui on top of :tunnel (T-20.3)
// :desktop      Compose Desktop app for Windows, macOS and Linux on top of the
//               `alpha service` (T-20.5)

pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "protocol-alpha-apps"

include(":tunnel-api")
include(":tunnel")
include(":autotunnel")
include(":ui")
include(":app")
include(":desktop")
