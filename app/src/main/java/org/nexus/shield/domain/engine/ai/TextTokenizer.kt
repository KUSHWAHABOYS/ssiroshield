package org.nexus.shield.domain.engine.ai

import android.content.Context
import java.io.BufferedReader
import java.io.InputStreamReader
import java.util.Locale
import java.util.regex.Pattern

class TextTokenizer(
    private val vocabList: List<String>
) {

    private val wordToId: Map<String, Int> = vocabList.mapIndexed { index, word -> word to index }.toMap()
    val vocabSize: Int = vocabList.size

    companion object {
        private val WORD_PATTERN = Pattern.compile("""[\p{L}\p{M}\p{N}_]+""") // must match scripts/train_ai_engine.py

        /** Links, addresses and numbers are judged by other rules. */
        private val SKIP = Regex("""(https?://|www\.)\S+|\S+@\S+|<[^>]*>""")

        fun loadFromAssets(context: Context, filename: String = "vocab.txt"): TextTokenizer {
            return try {
                val inputStream = context.assets.open(filename)
                val reader = BufferedReader(InputStreamReader(inputStream, Charsets.UTF_8))
                val words = reader.readLines().filter { it.isNotEmpty() }
                reader.close()
                TextTokenizer(words)
            } catch (e: Exception) {
                // Fallback default minimal vocabulary
                TextTokenizer(listOf("kyc", "bank", "account", "block", "electricity", "bill", "upi", "pin", "cashback", "lottery"))
            }
        }
    }

    fun encodeToVector(text: String): FloatArray {
        val vector = FloatArray(vocabSize)
        val lower = SKIP.replace(text.lowercase(Locale.ROOT), " ")
        val matcher = WORD_PATTERN.matcher(lower)
        while (matcher.find()) {
            val token = matcher.group()
            if (token.any { it.isDigit() }) continue
            val id = wordToId[token]
            if (id != null && id < vocabSize) {
                vector[id] = 1.0f
            }
        }
        return vector
    }
}
