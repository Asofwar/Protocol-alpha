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
    fun aMissingServiceIsRepairedByTheInstallerOnlyOnWindows() {
        assertContains(DesktopStrings.installHint("Windows 11"), "Repair")
        for (os in listOf("Linux", "Mac OS X")) {
            assertContains(DesktopStrings.installHint(os), "docs/desktop-service.md")
        }
    }
}
