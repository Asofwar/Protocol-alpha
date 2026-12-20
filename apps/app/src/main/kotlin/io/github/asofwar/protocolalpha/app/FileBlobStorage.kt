package io.github.asofwar.protocolalpha.app

import android.util.AtomicFile
import io.github.asofwar.protocolalpha.ui.BlobStorage
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException

/**
 * [BlobStorage] in [dir], a directory under `Context.noBackupFilesDir`: private
 * to the app (the data directory is mode 0700) and never part of a backup.
 * Writes go through [AtomicFile], so a crash leaves the old or the new file,
 * never half of one.
 */
internal class FileBlobStorage(private val dir: File) : BlobStorage {
    override fun read(name: String): ByteArray? {
        val file = atomic(name)
        return try {
            file.readFully()
        } catch (e: FileNotFoundException) {
            null
        }
    }

    override fun write(name: String, bytes: ByteArray) {
        val file = atomic(name)
        if (!dir.isDirectory && !dir.mkdirs()) throw IOException("cannot create the storage directory")
        val out = file.startWrite()
        try {
            out.write(bytes)
        } catch (e: Throwable) {
            file.failWrite(out)
            throw e
        }
        file.finishWrite(out)
    }

    override fun delete(name: String) {
        atomic(name).delete()
    }

    private fun atomic(name: String) = AtomicFile(File(dir, BlobNames.checked(name)))
}

/** Which file names [FileBlobStorage] accepts. */
internal object BlobNames {
    private const val MAX_LEN = 128

    // AtomicFile keeps its temporary and backup copies next to the file.
    private val reservedSuffixes = listOf(".new", ".bak")

    /**
     * Returns [name] if it is a plain file name: ASCII letters, digits, `.`,
     * `_` and `-`, not starting with a dot, and not ending like a temporary
     * file of [AtomicFile]. Throws [IllegalArgumentException] otherwise, so no
     * name can reach outside the directory.
     */
    fun checked(name: String): String {
        require(name.isNotEmpty() && name.length <= MAX_LEN) { "bad file name length" }
        require(name.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '.' || it == '_' || it == '-' }) {
            "bad character in a file name"
        }
        require(!name.startsWith('.')) { "file name starts with a dot" }
        require(reservedSuffixes.none { name.endsWith(it) }) { "reserved file name suffix" }
        return name
    }
}
