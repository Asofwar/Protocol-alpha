package io.github.asofwar.protocolalpha.app

import io.github.asofwar.protocolalpha.ui.AppInfo
import java.text.Collator
import java.util.Locale
import kotlin.test.Test
import kotlin.test.assertEquals

class InstalledAppsTest {
    private val internet = listOf("android.permission.ACCESS_NETWORK_STATE", "android.permission.INTERNET")
    private val collator = Collator.getInstance(Locale.ENGLISH)

    private fun app(name: String, label: String?, permissions: List<String> = internet) =
        InstalledApps.Candidate(name, permissions) { label }

    @Test
    fun keepsAppsWithInternetSortedByLabel() {
        val apps = InstalledApps.select(
            listOf(
                app("org.telegram.messenger", "Telegram"),
                app("com.example.calculator", "Calculator", permissions = listOf("android.permission.VIBRATE")),
                app("org.mozilla.firefox", "firefox"),
                app("com.example.bank", "Bank"),
            ),
            ownPackage = "io.github.asofwar.protocolalpha",
            collator = collator,
        )
        assertEquals(
            listOf(
                AppInfo("com.example.bank", "Bank"),
                AppInfo("org.mozilla.firefox", "firefox"),
                AppInfo("org.telegram.messenger", "Telegram"),
            ),
            apps,
        )
    }

    @Test
    fun leavesOutThisApp() {
        val apps = InstalledApps.select(
            listOf(app("io.github.asofwar.protocolalpha", "Protocol Alpha"), app("org.example.mail", "Mail")),
            ownPackage = "io.github.asofwar.protocolalpha",
            collator = collator,
        )
        assertEquals(listOf("org.example.mail"), apps.map { it.packageName })
    }

    @Test
    fun usesThePackageNameWhenTheLabelIsMissing() {
        val apps = InstalledApps.select(
            listOf(app("com.example.nolabel", null), app("com.example.blank", "  ")),
            ownPackage = "own.app",
            collator = collator,
        )
        assertEquals(
            listOf(AppInfo("com.example.blank", "com.example.blank"), AppInfo("com.example.nolabel", "com.example.nolabel")),
            apps,
        )
    }

    @Test
    fun breaksTiesByPackageNameAndDropsDuplicates() {
        val apps = InstalledApps.select(
            listOf(app("com.b.notes", "Notes"), app("com.a.notes", "Notes"), app("com.a.notes", "Notes")),
            ownPackage = "own.app",
            collator = collator,
        )
        assertEquals(listOf("com.a.notes", "com.b.notes"), apps.map { it.packageName })
    }

    @Test
    fun loadsLabelsOnlyForKeptApps() {
        val offline = InstalledApps.Candidate("com.example.offline", emptyList()) { error("label loaded") }
        val own = InstalledApps.Candidate("own.app", internet) { error("label loaded") }
        val apps = InstalledApps.select(listOf(offline, own, app("com.example.web", "Web")), "own.app", collator)
        assertEquals(listOf("com.example.web"), apps.map { it.packageName })
    }
}
