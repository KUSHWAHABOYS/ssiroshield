package org.nexus.shield.domain.engine.firewall

/** Reads and builds the IPv4/UDP packets that carry DNS. No Android classes, so it can be unit tested. */
object DnsPacket {

    private const val UDP = 17
    private const val DNS_PORT = 53
    private const val DNS_HEADER = 12

    /** A DNS question taken from a packet. [dns] is a copy, safe to use on another thread. */
    class Query(
        val sourceIp: ByteArray,
        val destIp: ByteArray,
        val sourcePort: Int,
        val dns: ByteArray,
        val domain: String,
        val questionEnd: Int
    )

    fun parse(packet: ByteArray, length: Int): Query? {
        if (length < 28 || (packet[0].toInt() shr 4) and 0xF != 4) return null
        val ipHeader = (packet[0].toInt() and 0xF) * 4
        if (ipHeader < 20 || u8(packet, 9) != UDP || length < ipHeader + 8 + DNS_HEADER) return null
        if (u16(packet, 6) and 0x3FFF != 0) return null // fragment
        if (u16(packet, ipHeader + 2) != DNS_PORT) return null

        val end = minOf(length, ipHeader + u16(packet, ipHeader + 4))
        val start = ipHeader + 8
        if (end - start <= DNS_HEADER) return null
        val dns = packet.copyOfRange(start, end)

        val name = StringBuilder()
        var pos = DNS_HEADER
        while (true) {
            if (pos >= dns.size) return null
            val label = u8(dns, pos++)
            if (label == 0) break
            if (label > 63 || pos + label > dns.size) return null
            if (name.isNotEmpty()) name.append('.')
            name.append(String(dns, pos, label, Charsets.US_ASCII))
            pos += label
        }
        val questionEnd = pos + 4 // type and class
        if (questionEnd > dns.size) return null

        return Query(
            sourceIp = packet.copyOfRange(12, 16),
            destIp = packet.copyOfRange(16, 20),
            sourcePort = u16(packet, ipHeader),
            dns = dns,
            domain = name.toString().lowercase(java.util.Locale.ROOT),
            questionEnd = questionEnd
        )
    }

    /** "This domain does not exist": used for blocked domains. */
    fun nxDomain(query: Query): ByteArray = errorReply(query, 3)

    /** "The server failed": used when no DNS server answered. */
    fun servFail(query: Query): ByteArray = errorReply(query, 2)

    private fun errorReply(query: Query, code: Int): ByteArray {
        val dns = query.dns.copyOf(query.questionEnd)
        dns[2] = (0x80 or (dns[2].toInt() and 0x01)).toByte() // response, keep "recursion desired"
        dns[3] = (0x80 or code).toByte()
        put16(dns, 4, 1) // one question, no other records
        put16(dns, 6, 0)
        put16(dns, 8, 0)
        put16(dns, 10, 0)
        return reply(query, dns)
    }

    /** Wraps a DNS answer in an IP packet addressed to the app that asked. */
    fun reply(query: Query, dns: ByteArray): ByteArray {
        val total = 28 + dns.size
        val out = ByteArray(total)
        out[0] = 0x45
        put16(out, 2, total)
        out[6] = 0x40 // don't fragment
        out[8] = 64
        out[9] = UDP.toByte()
        query.destIp.copyInto(out, 12)
        query.sourceIp.copyInto(out, 16)
        put16(out, 10, checksum(out, 0, 20, 0))

        put16(out, 20, DNS_PORT)
        put16(out, 22, query.sourcePort)
        put16(out, 24, 8 + dns.size)
        dns.copyInto(out, 28)

        var pseudo = UDP + 8 + dns.size
        for (i in 12 until 20 step 2) pseudo += u16(out, i)
        val sum = checksum(out, 20, total, pseudo)
        put16(out, 26, if (sum == 0) 0xFFFF else sum)
        return out
    }

    fun checksum(data: ByteArray, from: Int, to: Int, initial: Int): Int {
        var sum = initial.toLong()
        var i = from
        while (i < to) {
            sum += (u8(data, i) shl 8) or (if (i + 1 < to) u8(data, i + 1) else 0)
            i += 2
        }
        while (sum shr 16 != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum.toInt().inv() and 0xFFFF
    }

    private fun u8(b: ByteArray, i: Int) = b[i].toInt() and 0xFF
    private fun u16(b: ByteArray, i: Int) = (u8(b, i) shl 8) or u8(b, i + 1)
    private fun put16(b: ByteArray, i: Int, v: Int) {
        b[i] = (v shr 8).toByte()
        b[i + 1] = v.toByte()
    }
}
