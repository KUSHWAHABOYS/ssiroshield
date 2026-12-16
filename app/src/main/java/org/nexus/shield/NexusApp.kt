package org.nexus.shield

import android.app.Application
import org.nexus.shield.core.Protection

class NexusApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Protection.init(this)
    }
}
