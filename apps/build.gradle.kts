// Plugins are declared here once and applied in the modules that need them.
//
// The Android plugin sits on the same classpath as the Kotlin plugin on
// purpose: AGP 9 compiles Kotlin itself ("built-in Kotlin") with the Kotlin
// Gradle plugin it finds there, so the catalog's Kotlin version wins over the
// older one AGP 9.5 pulls in (2.2.10). Loading the two in different
// subprojects would split them across class loaders.
plugins {
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.kotlin.multiplatform) apply false
    alias(libs.plugins.kotlin.compose) apply false
    alias(libs.plugins.kotlin.serialization) apply false
    alias(libs.plugins.compose.multiplatform) apply false
    alias(libs.plugins.android.kotlin.multiplatform.library) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.android.application) apply false
}
