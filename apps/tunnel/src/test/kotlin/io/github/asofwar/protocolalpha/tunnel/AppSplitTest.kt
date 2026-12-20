package io.github.asofwar.protocolalpha.tunnel

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class AppSplitTest {
    private val own = "io.github.asofwar.protocolalpha"

    @Test
    fun withoutListsOnlyTheAppItselfBypasses() {
        assertEquals(AppSplit.AllExcept(listOf(own)), AppSplit.of(emptyList(), emptyList(), own))
    }

    @Test
    fun excludedAppsBypassTogetherWithTheAppItself() {
        assertEquals(
            AppSplit.AllExcept(listOf("com.example.bank", "org.example.tv", own)),
            AppSplit.of(emptyList(), listOf("com.example.bank", "org.example.tv", "com.example.bank"), own),
        )
        // Listing the app itself changes nothing.
        assertEquals(AppSplit.AllExcept(listOf(own)), AppSplit.of(emptyList(), listOf(own), own))
    }

    @Test
    fun includedAppsNeverContainTheAppItself() {
        assertEquals(
            AppSplit.Only(listOf("org.example.browser")),
            AppSplit.of(listOf("org.example.browser", own, "org.example.browser"), emptyList(), own),
        )
    }

    @Test
    fun rejectsAnIncludedListOfOnlyTheAppItself() {
        val error = assertFailsWith<IllegalArgumentException> { AppSplit.of(listOf(own), emptyList(), own) }
        assertEquals(true, error.message?.contains("interface.included_apps"))
    }

    @Test
    fun rejectsBothLists() {
        assertFailsWith<IllegalArgumentException> {
            AppSplit.of(listOf("org.example.browser"), listOf("com.example.bank"), own)
        }
    }
}
