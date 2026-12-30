package io.github.asofwar.protocolalpha.desktop

import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertTrue

/** What the app knows about its own package. */
class PackageTest {
    @Test
    fun aboutShowsTheWorkspaceVersion() {
        val version = DesktopPlatformServices.APP_VERSION
        assertTrue(Regex("""\d+\.\d+\.\d+(-.+)?""").matches(version), version)
    }

    @Test
    fun aMissingServicePointsToTheInstallerThatCanRepairIt() {
        assertContains(DesktopStrings.installHint("Windows 11"), "Repair")
        for (os in listOf("Mac OS X", "macOS")) {
            assertContains(DesktopStrings.installHint(os), ".pkg")
        }
        assertContains(DesktopStrings.installHint("Linux"), "docs/desktop-service.md")
    }
}
