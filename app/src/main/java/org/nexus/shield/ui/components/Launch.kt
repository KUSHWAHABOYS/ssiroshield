package org.nexus.shield.ui.components

import android.content.Context
import android.content.Intent
import android.widget.Toast

/** Opens another screen or app, and says so instead of crashing when the phone has none. */
fun Context.open(intent: Intent) {
    try {
        startActivity(intent)
    } catch (e: Exception) {
        Toast.makeText(this, "This phone cannot open that screen", Toast.LENGTH_LONG).show()
    }
}
