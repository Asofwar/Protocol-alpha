package io.github.asofwar.protocolalpha.app

import android.Manifest
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import io.github.asofwar.protocolalpha.ui.AppInfo
import java.text.Collator

/**
 * Apps for split tunneling: every installed app that asks for the INTERNET
 * permission, since only those can send traffic, except this app, which
 * `:tunnel` always keeps out of the tunnel (docs/android.md §4).
 */
internal object InstalledApps {
    /** One installed package, with its label loaded only when needed. */
    class Candidate(
        val packageName: String,
        val permissions: List<String>,
        val label: () -> CharSequence?,
    )

    /** Reads the installed packages; slow, call it off the main thread. */
    fun load(context: Context): List<AppInfo> {
        val pm = context.packageManager
        val candidates = installedPackages(pm).mapNotNull { info ->
            // Fields of PackageInfo may be null; typed locals keep the checks
            // valid whatever nullability the SDK stubs declare.
            val name: String? = info.packageName
            val permissions: Array<String>? = info.requestedPermissions
            val app: ApplicationInfo? = info.applicationInfo
            Candidate(
                packageName = name ?: return@mapNotNull null,
                permissions = permissions?.toList().orEmpty(),
                label = { app?.loadLabel(pm) },
            )
        }
        return select(candidates, context.packageName, Collator.getInstance())
    }

    /**
     * Keeps the [candidates] that ask for INTERNET, drops [ownPackage], and
     * sorts by label with [collator], then by package name. A missing or blank
     * label becomes the package name.
     */
    fun select(candidates: List<Candidate>, ownPackage: String, collator: Collator): List<AppInfo> =
        candidates
            .asSequence()
            .filter { it.packageName != ownPackage && Manifest.permission.INTERNET in it.permissions }
            .distinctBy { it.packageName }
            .map { AppInfo(it.packageName, it.label()?.toString()?.trim()?.ifEmpty { null } ?: it.packageName) }
            .sortedWith(compareBy<AppInfo, String>(collator) { it.label }.thenBy { it.packageName })
            .toList()

    private fun installedPackages(pm: PackageManager): List<PackageInfo> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        } else {
            installedPackagesLegacy(pm)
        }

    // The int-flags overload, deprecated on Android 13 and the only one before it.
    @Suppress("DEPRECATION")
    private fun installedPackagesLegacy(pm: PackageManager): List<PackageInfo> =
        pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
}
