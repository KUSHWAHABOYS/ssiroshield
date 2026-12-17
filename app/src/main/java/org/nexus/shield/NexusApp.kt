package org.nexus.shield

import android.app.Application
import org.nexus.shield.core.Protection
import org.nexus.shield.service.guard.AppGuard
import org.nexus.shield.service.notification.NotificationScamListener

class NexusApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Protection.init(this)
        NotificationScamListener.init(this)
        AppGuard.start(this)
    }
}
