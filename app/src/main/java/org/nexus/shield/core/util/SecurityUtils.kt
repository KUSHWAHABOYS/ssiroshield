package org.nexus.shield.core.util

import java.security.MessageDigest
import java.util.Locale
import java.util.regex.Pattern

object SecurityUtils {

    // Regex for URLs, Phone Numbers, and Indian UPI VPA addresses
    private val URL_REGEX = Pattern.compile(
        """(https?://[^\s<>"]+|\bwww\.[^\s<>"]+|(?<![@\w.])(?:[a-z0-9\-]+\.)+(?:com|org|net|in|co|me|ly|gl|xyz|top|click|info|biz|site|live|club|vip|online|shop|buzz|icu|cam|rest|app|link|sbs|cfd|cc)(?![\w.\-]*\w)(?:[/?#:][^\s<>"]*)?|(?<![@\w.])(?:[a-z0-9\-]+\.)+[a-z]{2,}/[^\s<>"]+)""",
        Pattern.CASE_INSENSITIVE
    )

    private val PHONE_REGEX = Pattern.compile(
        """(?<!\d)(?:\+?91[\-\s]?)?[6-9]\d{4}[\-\s]?\d{5}(?!\d)"""
    )

    private val UPI_VPA_REGEX = Pattern.compile(
        """[a-zA-Z0-9.\-_]{2,256}@(oksbi|okhdfcbank|okicici|okaxis|paytm|ybl|apl|upi|axl|ibl)""",
        Pattern.CASE_INSENSITIVE
    )

    // Homoglyphs mapping: Cyrillic / Greek characters commonly used to spoof Latin letters
    private val HOMOGLYPH_MAP = mapOf(
        'а' to 'a', 'с' to 'c', 'е' to 'e', 'о' to 'o', 'р' to 'p',
        'ѕ' to 's', 'х' to 'x', 'у' to 'y', 'і' to 'i', 'ј' to 'j',
        'ԁ' to 'd', 'ԛ' to 'q', 'Ԝ' to 'w', 'Α' to 'A', 'Β' to 'B',
        'Ε' to 'E', 'Ζ' to 'Z', 'Η' to 'H', 'Ι' to 'I', 'Κ' to 'K',
        'Μ' to 'M', 'Ν' to 'N', 'Ο' to 'O', 'Ρ' to 'P', 'Τ' to 'T',
        'Υ' to 'Y', 'Χ' to 'X'
    )

    fun computeSha256(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val hash = digest.digest(bytes)
        return hash.joinToString("") { "%02x".format(it) }
    }

    fun computeSha256(text: String): String {
        return computeSha256(text.toByteArray(Charsets.UTF_8))
    }

    /**
     * Detects homoglyphic characters in a domain.
     * Returns true if non-ASCII characters that resemble Latin letters are detected.
     */
    fun hasHomoglyphSpoofing(domain: String): Pair<Boolean, String?> {
        val lower = domain.lowercase(Locale.ROOT)
        val decoded = StringBuilder()
        var hasSpoof = false

        for (ch in lower) {
            if (HOMOGLYPH_MAP.containsKey(ch)) {
                hasSpoof = true
                decoded.append("[${HOMOGLYPH_MAP[ch]}]")
            } else {
                decoded.append(ch)
            }
        }

        return if (hasSpoof) Pair(true, decoded.toString()) else Pair(false, null)
    }

    /**
     * True when a name mixes scripts or uses accents so that it can pass for an English name,
     * such as "sbі.co.in" with a Cyrillic letter. Names fully in another script are not flagged.
     */
    fun looksLikeLatin(host: String): Boolean = host.lowercase(Locale.ROOT).split('.').any { label ->
        val foreign = label.filter { it.code > 127 }
        if (foreign.isEmpty()) return@any false
        val hasLatin = label.any { it in 'a'..'z' }
        val isLatinWithAccents = foreign.all { Character.UnicodeScript.of(it.code) == Character.UnicodeScript.LATIN }
        val allConfusable = foreign.all { HOMOGLYPH_MAP.containsKey(it) }
        (hasLatin && (allConfusable || isLatinWithAccents)) || (allConfusable && foreign.length == label.length)
    }

    fun extractUrls(text: String): List<String> {
        val urls = mutableListOf<String>()
        val matcher = URL_REGEX.matcher(text)
        while (matcher.find()) {
            val url = matcher.group().trimEnd('.', ',', ')', ']', '!', '?', ';', ':', '\'', '"', '।')
            if (url.isNotEmpty()) urls.add(url)
        }
        return urls
    }

    fun extractPhoneNumbers(text: String): List<String> {
        val phones = mutableListOf<String>()
        val matcher = PHONE_REGEX.matcher(text)
        while (matcher.find()) {
            phones.add(matcher.group())
        }
        return phones
    }

    fun extractUpiVpas(text: String): List<String> {
        val upis = mutableListOf<String>()
        val matcher = UPI_VPA_REGEX.matcher(text)
        while (matcher.find()) {
            upis.add(matcher.group())
        }
        return upis
    }

    /**
     * Sanitizes sensitive private data (OTPs, PINs, card numbers) from text
     * before any logging or cloud query.
     */
    fun sanitizeSensitiveData(input: String): String {
        var clean = input
        // Longest first, so a card number is not cut into pieces
        clean = clean.replace(Regex("""\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b"""), "[MASKED_CARD]")
        clean = clean.replace(Regex("""\b\d{4}[ -]?\d{4}[ -]?\d{4}\b"""), "[MASKED_AADHAAR]")
        clean = clean.replace(Regex("""\b\d{4,8}\b"""), "[MASKED_CODE]")
        return clean
    }

    /** The host a browser would really open. Handles "https://sbi.co.in@evil.com" and similar tricks. */
    fun extractHostname(rawUrl: String): String {
        val authority = rawUrl.trim()
            .replace('\\', '/')
            .replace(Regex("""^[a-zA-Z][a-zA-Z0-9+.\-]*:/+"""), "")
            .removePrefix("//")
            .substringBefore("/")
            .substringBefore("?")
            .substringBefore("#")
            .substringAfterLast("@")
        if (authority.startsWith("[")) return authority.substringAfter("[").substringBefore("]")
        return authority.substringBefore(":").trimEnd('.')
    }

    /** True when [domain] or any parent of it is in [rules]. */
    fun matchesDomain(domain: String, rules: Set<String>): Boolean = domainAndParents(domain).any { it in rules }

    fun domainAndParents(domain: String): Sequence<String> =
        generateSequence(domain.lowercase(Locale.ROOT).trimEnd('.')) { d ->
            d.substringAfter('.', "").takeIf { it.contains('.') }
        }

    /** Turns user input such as "https://www.Example.com/page" into "example.com", or null if it is not a domain. */
    fun cleanDomain(input: String): String? {
        val host = extractHostname(input).lowercase(Locale.ROOT).removePrefix("www.")
        val ascii = try { java.net.IDN.toASCII(host) } catch (e: Exception) { return null }
        return ascii.takeIf { it.matches(Regex("""([a-z0-9_]([a-z0-9_\-]*[a-z0-9_])?\.)+[a-z][a-z0-9\-]*[a-z0-9]""")) }
    }
}
