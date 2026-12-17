package org.nexus.shield.domain.engine.firewall

import java.io.DataInputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedDeque
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** A public DNS server. [tlsName] is the name its certificate must carry. */
class DnsServer(val label: String, val ip: String, val tlsName: String?)

/**
 * Asks DNS servers that keep their own live lists of harmful sites.
 * Uses encrypted DNS first, because some networks rewrite ordinary DNS, which would defeat the filtering.
 */
object SafeDns {

    val QUAD9 = DnsServer("Quad9", "9.9.9.9", "dns.quad9.net")
    val CLOUDFLARE = DnsServer("Cloudflare", "1.1.1.2", "security.cloudflare-dns.com")
    private val UNFILTERED = DnsServer("Quad9 unfiltered", "9.9.9.10", "dns10.quad9.net")
    private val LAST_RESORT = DnsServer("Google", "8.8.8.8", "dns.google")

    /** Best first: on 297 fresh phishing links (Dec 2026) Cloudflare blocked 261 and Quad9 67. */
    val FILTERING = listOf(CLOUDFLARE, QUAD9)

    private const val TLS_PORT = 853
    private const val RETRY_TLS_AFTER = 5 * 60 * 1000L
    private val idle = ConcurrentHashMap<String, ConcurrentLinkedDeque<SSLSocket>>()
    private val tlsFailedAt = ConcurrentHashMap<String, Long>()

    // ---- Firewall ----

    class Answer(val dns: ByteArray, val blockedBy: String?)

    /** Resolves through [chosenIp]; if that fails, through the other filtering server, then through Google. */
    fun resolve(question: ByteArray, chosenIp: String): Answer? {
        val chosen = FILTERING.firstOrNull { it.ip == chosenIp } ?: CLOUDFLARE
        for (server in listOf(chosen) + FILTERING.filter { it !== chosen } + LAST_RESORT) {
            try {
                val dns = ask(server, question)
                return Answer(dns, if (isBlocked(server, dns)) server.label else null)
            } catch (e: IOException) {
                // Try the next server
            }
        }
        return null
    }

    // ---- Link check ----

    sealed class Verdict {
        class Harmful(val by: List<String>) : Verdict()
        object NotListed : Verdict()
        /** No such site: often a scam page that was already taken down. */
        object DoesNotExist : Verdict()
        object Offline : Verdict()
    }

    /** Sends only the site's name, never the full link. Call from a background thread. */
    fun check(host: String): Verdict {
        val question = try { question(host) } catch (e: IllegalArgumentException) { return Verdict.DoesNotExist }
        var answers = 0
        val harmful = mutableListOf<String>()
        for (server in FILTERING) {
            val dns = try { ask(server, question) } catch (e: IOException) { continue }
            answers++
            if (isBlocked(server, dns)) harmful.add(server.label)
        }
        val plain = try { ask(UNFILTERED, question) } catch (e: IOException) { null }
        return when {
            harmful.isNotEmpty() -> Verdict.Harmful(harmful)
            plain != null && rcode(plain) == 3 -> Verdict.DoesNotExist
            answers == 0 -> Verdict.Offline
            else -> Verdict.NotListed
        }
    }

    /** Quad9 says "does not exist" without the usual authority record; Cloudflare answers 0.0.0.0. */
    fun isBlocked(server: DnsServer, dns: ByteArray): Boolean = when (server) {
        QUAD9 -> rcode(dns) == 3 && u16(dns, 8) == 0
        CLOUDFLARE -> rcode(dns) == 0 && firstAddress(dns)?.all { it.toInt() == 0 } == true
        else -> false
    }

    fun question(host: String): ByteArray {
        val labels = host.trimEnd('.').split('.')
        require(labels.size >= 2 && labels.all { it.length in 1..63 && it.all { c -> c.code in 33..126 } } && host.length < 250)
        val id = (0..0xFFFF).random()
        return byteArrayOf((id shr 8).toByte(), id.toByte(), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0) +
            labels.flatMap { listOf(it.length.toByte()) + it.toByteArray().toList() }.toByteArray() +
            byteArrayOf(0, 0, 1, 0, 1)
    }

    /** Address bytes of the first A or AAAA record. */
    fun firstAddress(dns: ByteArray): ByteArray? = try {
        var pos = 12
        repeat(u16(dns, 4)) { pos = skipName(dns, pos) + 4 }
        var found: ByteArray? = null
        for (i in 0 until u16(dns, 6)) {
            pos = skipName(dns, pos)
            val type = u16(dns, pos)
            val length = u16(dns, pos + 8)
            if (type == 1 || type == 28) { found = dns.copyOfRange(pos + 10, pos + 10 + length); break }
            pos += 10 + length
        }
        found
    } catch (e: IndexOutOfBoundsException) {
        null
    }

    private fun skipName(dns: ByteArray, from: Int): Int {
        var pos = from
        while (true) {
            val n = dns[pos].toInt() and 0xFF
            if (n == 0) return pos + 1
            if (n >= 0xC0) return pos + 2
            pos += n + 1
        }
    }

    private fun rcode(dns: ByteArray) = dns[3].toInt() and 0xF
    private fun u16(b: ByteArray, i: Int) = ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)

    // ---- Transport ----

    private fun ask(server: DnsServer, question: ByteArray): ByteArray {
        val failed = tlsFailedAt[server.ip]
        if (server.tlsName != null && (failed == null || System.currentTimeMillis() - failed > RETRY_TLS_AFTER)) {
            try {
                return askTls(server, question).also { tlsFailedAt.remove(server.ip) }
            } catch (e: IOException) {
                tlsFailedAt[server.ip] = System.currentTimeMillis()
            }
        }
        val address = InetAddress.getByName(server.ip)
        val answer = askUdp(question, address)
        // "Truncated" means the full answer needs TCP
        return if (answer[2].toInt() and 0x02 != 0) {
            try {
                Socket().use { it.connect(InetSocketAddress(address, 53), 3000); it.soTimeout = 3000; exchange(it, question) }
            } catch (e: IOException) { answer }
        } else answer
    }

    private fun askTls(server: DnsServer, question: ByteArray): ByteArray {
        val pool = idle.getOrPut(server.ip) { ConcurrentLinkedDeque() }
        // A kept connection may have been closed by the server, so failure there just means opening a new one
        while (true) {
            val kept = pool.pollLast() ?: break
            try {
                return exchange(kept, question).also { pool.addLast(kept) }
            } catch (e: IOException) {
                kept.close()
            }
        }
        val socket = connectTls(server)
        try {
            val answer = exchange(socket, question)
            if (pool.size < 8) pool.addLast(socket) else socket.close()
            return answer
        } catch (e: IOException) {
            socket.close()
            throw e
        }
    }

    private fun connectTls(server: DnsServer): SSLSocket {
        val plain = Socket()
        try {
            plain.connect(InetSocketAddress(server.ip, TLS_PORT), 2000)
            plain.soTimeout = 3000
            val tls = (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(plain, server.tlsName, TLS_PORT, true) as SSLSocket
            tls.sslParameters = tls.sslParameters.apply {
                serverNames = listOf(SNIHostName(server.tlsName))
                endpointIdentificationAlgorithm = "HTTPS" // the certificate must match the name
            }
            tls.startHandshake()
            return tls
        } catch (e: IOException) {
            plain.close()
            throw e
        }
    }

    private fun exchange(socket: Socket, question: ByteArray): ByteArray {
        val out = socket.getOutputStream()
        out.write(byteArrayOf((question.size shr 8).toByte(), question.size.toByte()) + question)
        out.flush()
        val input = DataInputStream(socket.getInputStream())
        val answer = ByteArray(input.readUnsignedShort())
        input.readFully(answer)
        if (answer.size < 12 || answer[0] != question[0] || answer[1] != question[1]) throw IOException("Wrong answer")
        return answer
    }

    private fun askUdp(question: ByteArray, server: InetAddress): ByteArray =
        DatagramSocket().use { socket ->
            socket.soTimeout = 2000
            socket.connect(server, 53)
            socket.send(DatagramPacket(question, question.size))
            val reply = DatagramPacket(ByteArray(4096), 4096)
            do {
                socket.receive(reply)
            } while (reply.length < 12 || reply.data[0] != question[0] || reply.data[1] != question[1])
            reply.data.copyOf(reply.length)
        }
}
