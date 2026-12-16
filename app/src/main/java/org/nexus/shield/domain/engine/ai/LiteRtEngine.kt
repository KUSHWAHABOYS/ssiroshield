package org.nexus.shield.domain.engine.ai

import android.content.Context
import org.tensorflow.lite.Interpreter
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Runs the on-device scam-message model. Returns null when the model cannot run. */
class LiteRtEngine(private val context: Context, private val tokenizer: TextTokenizer) {

    private val interpreter: Interpreter? by lazy {
        try {
            val bytes = context.assets.open("scam_text_classifier.tflite").use { it.readBytes() }
            val model = ByteBuffer.allocateDirect(bytes.size).order(ByteOrder.nativeOrder())
            model.put(bytes).rewind()
            Interpreter(model, Interpreter.Options().setNumThreads(1)).also {
                check(it.getInputTensor(0).shape()[1] == tokenizer.vocabSize) { "Model and vocabulary differ" }
            }
        } catch (e: Throwable) { // also covers a missing native library
            android.util.Log.e("NexusShield", "AI model unavailable", e)
            null
        }
    }

    val isReady: Boolean get() = interpreter != null

    @Synchronized
    fun scoreMessage(text: String): Float? {
        val model = interpreter ?: return null
        return try {
            val output = Array(1) { FloatArray(1) }
            model.run(arrayOf(tokenizer.encodeToVector(text)), output)
            output[0][0]
        } catch (e: Exception) {
            null
        }
    }
}
