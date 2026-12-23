package io.github.asofwar.protocolalpha.tunnel

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class AppUpdateJsonTest {
    private val offer = """{"update":{"version":"0.2.0","automatic":true,"size":31457280}}"""

    @Test
    fun theAnswersOfTheCore() {
        assertEquals(AppUpdate("0.2.0", automatic = true, size = 31_457_280), AppUpdateJson.parse(offer))
        assertNull(AppUpdateJson.parse("{}"))
        for (problem in AppUpdateProblem.entries) {
            assertEquals(problem, problemOf("""{"problem":"${problem.name.lowercase()}"}"""))
        }
    }

    @Test
    fun anythingElseIsAProblem() {
        for (bad in listOf(
            "", "[]", """{"problem":"new_word"}""", """{"problem":1}""", """{"update":"0.2.0"}""",
            offer.replace("true", "\"true\""), offer.replace("31457280", "1.5"),
            offer.replace("\"0.2.0\"", "2"), offer.replace(",\"size\":31457280", ""),
        )) assertEquals(AppUpdateProblem.OTHER, problemOf(bad), bad)
    }

    private fun problemOf(json: String): AppUpdateProblem =
        assertFailsWith<AppUpdateException> { AppUpdateJson.parse(json) }.problem
}
