package com.bakobo.mdoc

import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * The bootstrap test: it proves the toolchain, and nothing about mdocs.
 *
 * It exists because `this.i` @oxixis makes this repo the estate's first JVM build, so "the
 * Gradle/Kotlin/JDK/Kover setup actually runs" is itself a claim worth a failing-then-passing
 * test rather than an assumption. Delete it once M1 lands real tests over real code.
 */
class ToolchainTest {
    @Test
    fun `the build targets the JDK this repo pinned`() {
        assertEquals(25, Runtime.version().feature())
    }
}
