package org.nexus.shield.domain.engine.apk

import java.io.File
import java.io.InputStream
import java.security.MessageDigest
import java.util.zip.ZipFile

/** What was found inside an APK file. */
data class ApkFindings(
    val sha1: String = "",
    val sha256: String = "",
    /** Code that sends data to a Telegram bot: the usual way Indian OTP stealers pass on stolen SMS. */
    val sendsToTelegramBot: Boolean = false,
    /** Phone codes that silently forward the victim's calls. */
    val forwardsCalls: Boolean = false,
    /** Another app or program hidden inside this one. */
    val hiddenApp: String? = null,
    /** The archive is broken on purpose, a trick to stop security tools from reading it. */
    val isTampered: Boolean = false
)

/** Opens an APK and looks at its contents. No Android classes, so it can be unit tested. */
object ApkInspector {

    private val TELEGRAM_BOT = "api.telegram.org/bot".toByteArray()
    private val CALL_FORWARD = listOf("**21*", "*21*", "**61*", "*401*").map { it.toByteArray() }
    private const val MAX_DEX = 40 * 1024 * 1024

    fun inspect(file: File): ApkFindings {
        val (sha1, sha256) = hashes(file)
        var telegram = false
        var forwards = false
        var hidden: String? = null
        val tampered = try {
            ZipFile(file).use { zip ->
                for (entry in zip.entries()) {
                    if (entry.isDirectory) continue
                    val name = entry.name
                    val isOwnCode = name.matches(Regex("""classes\d*\.dex"""))
                    if (isOwnCode) {
                        val dex = zip.getInputStream(entry).use { it.readUpTo(MAX_DEX) }
                        telegram = telegram || dex.has(TELEGRAM_BOT)
                        forwards = forwards || CALL_FORWARD.any { dex.has(it) }
                    } else if (hidden == null && !name.startsWith("META-INF/") && !name.startsWith("lib/")) {
                        val head = zip.getInputStream(entry).use { it.readUpTo(4) }
                        val isDex = head.size == 4 && String(head, Charsets.ISO_8859_1) == "dex\n"
                        if (isDex || name.endsWith(".apk", ignoreCase = true)) hidden = name
                    }
                }
            }
            false
        } catch (e: Exception) {
            true
        }
        return ApkFindings(sha1, sha256, telegram, forwards, hidden, tampered)
    }

    private fun InputStream.readUpTo(limit: Int): ByteArray {
        var buffer = ByteArray(minOf(limit, 64 * 1024))
        var n = 0
        while (n < limit) {
            if (n == buffer.size) buffer = buffer.copyOf(minOf(limit.toLong(), buffer.size * 2L).toInt())
            val read = read(buffer, n, buffer.size - n)
            if (read < 0) break
            n += read
        }
        return buffer.copyOf(n)
    }

    private fun ByteArray.has(needle: ByteArray): Boolean {
        val first = needle[0]
        outer@ for (i in 0..size - needle.size) {
            if (this[i] != first) continue
            for (j in 1 until needle.size) if (this[i + j] != needle[j]) continue@outer
            return true
        }
        return false
    }

    private fun hashes(file: File): Pair<String, String> {
        val sha1 = MessageDigest.getInstance("SHA-1")
        val sha256 = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                sha1.update(buffer, 0, n)
                sha256.update(buffer, 0, n)
            }
        }
        return hex(sha1.digest()) to hex(sha256.digest())
    }

    fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }
}
