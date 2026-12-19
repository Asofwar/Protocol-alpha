// Gradle project for the Protocol Alpha apps (ROADMAP.md T-16, T-20).
//
// :tunnel-api   plain Kotlin/JVM: the tunnel interface the UI talks to
// :tunnel       Android library: VpnService and the Rust core over JNI (T-16.4)
// UI modules (:app, :desktop and friends) come with T-20.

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
