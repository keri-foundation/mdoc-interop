package com.bakobo.mdoc

import java.io.File

/**
 * The one place this library reads a file, and the fourth named door.
 *
 * It exists so the door census has something to point at. Every byte the CLI opens comes through
 * here, bounded before it is read rather than after — `File.readBytes` allocates the whole file,
 * so a length check performed on the result is the "bound that only exists downstream"
 * anti-pattern, and a 40 GB file named on a command line would have won already.
 */
internal object FileInput {

    fun readBounded(path: String, maxBytes: Int, what: String): ByteArray {
        val file = File(path)
        if (!file.isFile) throw MdocCodes.FILE_MISSING("what" to what, "path" to path)
        // Deliberately no `file.length()` pre-check. It would be an optimisation, not a guarantee --
        // the length is advisory and the file can grow between the two calls -- and having both
        // means the guard that actually holds is the one that never runs, which is how a defensive
        // branch ends up untested. One bound, reached by every oversized file.
        return file.inputStream().use { stream ->
            val buffer = ByteArray(maxBytes + 1)
            var read = 0
            while (read < buffer.size) {
                val n = stream.read(buffer, read, buffer.size - read)
                if (n < 0) break
                read += n
            }
            if (read > maxBytes) throw MdocCodes.FILE_TOO_LARGE("what" to what, "limit" to maxBytes)
            buffer.copyOf(read)
        }
    }
}
