package com.bakobo.mdoc

import java.io.File

/**
 * Where this repository's own sources are, for the two censuses that read them.
 *
 * Not `File("src/main/kotlin")`. That resolves against the JVM working directory, so a runner
 * launched from anywhere else would find no files, and both censuses would report clean because
 * they had nothing to look at — a guard that stops guarding without saying so. Each of them already
 * asserts it found a plausible number of files, which catches that; this removes the need to.
 *
 * The path is handed in by the build, and its absence is a hard failure rather than a fallback to
 * the working directory, because a fallback is the thing being removed.
 */
internal fun sourceRoot(relative: String): File {
    val projectDir = requireNotNull(System.getProperty("mdoc.projectDir")) {
        "mdoc.projectDir was not set. The build sets it (build.gradle.kts, tasks.test); a runner " +
            "that does not is a runner the censuses cannot trust, so they refuse rather than guess."
    }
    val root = File(projectDir, relative)
    require(root.isDirectory) { "$root is not a directory" }
    return root
}
