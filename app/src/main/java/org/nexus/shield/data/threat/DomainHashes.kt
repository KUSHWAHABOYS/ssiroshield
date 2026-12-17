package org.nexus.shield.data.threat

import java.io.InputStream
import java.nio.ByteBuffer

/** A compact set of domain names: sorted 64-bit hashes, about 3 MB for 400,000 domains. */
class DomainHashes private constructor(private val sorted: LongArray) {

    val size: Int get() = sorted.size

    operator fun contains(domain: String): Boolean = sorted.binarySearch(hash(domain)) >= 0

    fun toBytes(): ByteArray {
        val buffer = ByteBuffer.allocate(sorted.size * 8)
        buffer.asLongBuffer().put(sorted)
        return buffer.array()
    }

    companion object {
        val EMPTY = DomainHashes(LongArray(0))

        /** FNV-1a; must match scripts/build_threat_list.py */
        fun hash(text: String): Long {
            var h = -0x340d631b7bdddcdbL
            for (b in text.toByteArray(Charsets.UTF_8)) {
                h = (h xor (b.toLong() and 0xFF)) * 0x100000001b3L
            }
            return h
        }

        fun fromBytes(bytes: ByteArray): DomainHashes {
            val out = LongArray(bytes.size / 8)
            ByteBuffer.wrap(bytes).asLongBuffer().get(out)
            return DomainHashes(out)
        }

        /** Reads a plain text list, one domain per line. */
        fun fromText(input: InputStream): DomainHashes {
            var values = LongArray(450_000)
            var n = 0
            input.bufferedReader().forEachLine { raw ->
                // Plain lists hold "site"; hosts files hold "0.0.0.0 site"
                val line = raw.substringBefore('#').trim().lowercase(java.util.Locale.ROOT).substringAfterLast(' ')
                if (line.contains('.') && line != "0.0.0.0") {
                    if (n == values.size) values = values.copyOf(n + n / 2)
                    values[n++] = hash(line)
                }
            }
            return DomainHashes(values.copyOf(n).also { it.sort() })
        }
    }
}
