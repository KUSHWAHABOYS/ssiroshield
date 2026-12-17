package org.nexus.shield

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.core.content.IntentCompat
import androidx.navigation.compose.rememberNavController
import org.nexus.shield.core.util.SecurityUtils
import org.nexus.shield.ui.navigation.Destinations
import org.nexus.shield.ui.navigation.NexusNavGraph
import org.nexus.shield.ui.theme.CyberBackground
import org.nexus.shield.ui.theme.NexusShieldTheme

class MainActivity : ComponentActivity() {

    companion object {
        const val EXTRA_OPEN_HISTORY = "open_history"
        const val EXTRA_OPEN_APP = "open_app"
        private const val APK_TYPE = "application/vnd.android.package-archive"
        private const val MAX_SHARED_TEXT = 5000
    }

    /** Screen asked for by a share or a notification; cleared once opened. */
    private var pendingRoute by mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // After a rotation the screen is restored, so the same share is not opened again
        if (savedInstanceState == null) pendingRoute = routeFor(intent)

        setContent {
            NexusShieldTheme {
                Surface(modifier = Modifier.fillMaxSize(), color = CyberBackground) {
                    val navController = rememberNavController()
                    NexusNavGraph(navController = navController)

                    LaunchedEffect(pendingRoute) {
                        pendingRoute?.let {
                            navController.navigate(it)
                            pendingRoute = null
                        }
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        pendingRoute = routeFor(intent)
    }

    private fun routeFor(intent: Intent?): String? {
        if (intent?.getBooleanExtra(EXTRA_OPEN_HISTORY, false) == true) return Destinations.HISTORY
        intent?.getStringExtra(EXTRA_OPEN_APP)?.let { return "${Destinations.APK_SCAN}?app=${Uri.encode(it)}" }
        // An APK shared from WhatsApp, or opened with this app
        val apk = when (intent?.action) {
            Intent.ACTION_VIEW -> intent.data
            Intent.ACTION_SEND -> if (intent.type == APK_TYPE || intent.type == "application/octet-stream")
                IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri::class.java) else null
            else -> null
        }
        // Only content links: a file path from another app could point into this app's own data
        if (apk?.scheme == "content") return "${Destinations.APK_SCAN}?file=${Uri.encode(apk.toString())}"
        if (intent?.action != Intent.ACTION_SEND || intent.type != "text/plain") return null
        val text = intent.getStringExtra(Intent.EXTRA_TEXT)?.trim()?.take(MAX_SHARED_TEXT)
        if (text.isNullOrEmpty()) return null
        // A bare link goes to the link scanner; anything with words around it is checked as a message
        val isOnlyLink = SecurityUtils.extractUrls(text).firstOrNull()?.trimEnd('/') == text.trimEnd('/')
        return if (isOnlyLink) "${Destinations.LINK_SCAN}?url=${Uri.encode(text)}"
        else "${Destinations.MESSAGE_SCAN}?text=${Uri.encode(text)}"
    }
}
