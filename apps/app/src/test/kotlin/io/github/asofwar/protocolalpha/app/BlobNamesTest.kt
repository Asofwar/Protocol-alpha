package io.github.asofwar.protocolalpha.app

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class BlobNamesTest {
    @Test
    fun acceptsTheNamesTheStoresUse() {
        for (name in listOf("tunnels.json", "settings.json", "0a1b2c3d4e5f60718293a4b5.profile", "tunnels.json.broken")) {
            assertEquals(name, BlobNames.checked(name))
        }
    }

    @Test
    fun rejectsNamesThatLeaveTheDirectoryOrHideFiles() {
        val bad = listOf(
            "", ".", "..", "../tunnels.json", "a/b", "a\\b", "/etc/passwd", ".hidden",
            "name with space", "ключ.profile", "tab\tname", "nul\u0000name", "x".repeat(129),
        )
        for (name in bad) {
            assertFailsWith<IllegalArgumentException>(name) { BlobNames.checked(name) }
        }
    }

    @Test
    fun rejectsTheTemporaryNamesOfAtomicFile() {
        assertFailsWith<IllegalArgumentException> { BlobNames.checked("tunnels.json.new") }
        assertFailsWith<IllegalArgumentException> { BlobNames.checked("tunnels.json.bak") }
    }
}
