package org.nexus.shield

import org.junit.Assert.*
import org.junit.Test
import org.nexus.shield.domain.engine.ai.TextTokenizer

class AiEngineComponentsTest {

    @Test
    fun testTextTokenizerEncoding() {
        val vocab = listOf("kyc", "bank", "account", "block", "electricity", "bill", "upi", "pin", "cashback")
        val tokenizer = TextTokenizer(vocab)

        assertEquals(9, tokenizer.vocabSize)

        val scamText = "Your bank account is on block due to pending KYC"
        val vector = tokenizer.encodeToVector(scamText)

        assertEquals(9, vector.size)
        // "kyc", "bank", "account", "block" should be 1.0
        assertEquals(1.0f, vector[0], 0.001f) // kyc
        assertEquals(1.0f, vector[1], 0.001f) // bank
        assertEquals(1.0f, vector[2], 0.001f) // account
        assertEquals(1.0f, vector[3], 0.001f) // block
        // "electricity", "upi" should be 0.0
        assertEquals(0.0f, vector[4], 0.001f) // electricity
        assertEquals(0.0f, vector[6], 0.001f) // upi
    }

    @Test
    fun hindiWordsStayWhole() {
        val tokenizer = TextTokenizer(listOf("बिजली", "खाता"))
        assertArrayEquals(floatArrayOf(1f, 1f), tokenizer.encodeToVector("आपकी बिजली और खाता"), 0f)
    }
}
