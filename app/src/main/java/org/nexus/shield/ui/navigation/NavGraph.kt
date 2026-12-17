package org.nexus.shield.ui.navigation

import androidx.compose.runtime.Composable
import androidx.navigation.NavHostController
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.navArgument
import org.nexus.shield.ui.screens.apk.ApkScannerScreen
import org.nexus.shield.ui.screens.dashboard.DashboardScreen
import org.nexus.shield.ui.screens.emergency.EmergencyScreen
import org.nexus.shield.ui.screens.firewall.FirewallScreen
import org.nexus.shield.ui.screens.history.ThreatHistoryScreen
import org.nexus.shield.ui.screens.link.LinkScannerScreen
import org.nexus.shield.ui.screens.message.MessageScannerScreen
import org.nexus.shield.ui.screens.privacy.PrivacyScreen
import org.nexus.shield.ui.screens.settings.SettingsScreen

object Destinations {
    const val DASHBOARD = "dashboard"
    const val LINK_SCAN = "link_scan"
    const val MESSAGE_SCAN = "message_scan"
    const val APK_SCAN = "apk_scan"
    const val FIREWALL = "firewall"
    const val PRIVACY = "privacy"
    const val HISTORY = "history"
    const val SETTINGS = "settings"
    const val EMERGENCY = "emergency"
}

@Composable
fun NexusNavGraph(
    navController: NavHostController,
    startDestination: String = Destinations.DASHBOARD
) {
    NavHost(
        navController = navController,
        startDestination = startDestination
    ) {
        composable(Destinations.DASHBOARD) {
            DashboardScreen(
                onNavigateToLinkScan = { navController.navigate(Destinations.LINK_SCAN) },
                onNavigateToMessageScan = { navController.navigate(Destinations.MESSAGE_SCAN) },
                onNavigateToApkScan = { navController.navigate(Destinations.APK_SCAN) },
                onNavigateToFirewall = { navController.navigate(Destinations.FIREWALL) },
                onNavigateToPrivacy = { navController.navigate(Destinations.PRIVACY) },
                onNavigateToHistory = { navController.navigate(Destinations.HISTORY) },
                onNavigateToSettings = { navController.navigate(Destinations.SETTINGS) },
                onNavigateToEmergency = { navController.navigate(Destinations.EMERGENCY) }
            )
        }

        composable(
            route = "${Destinations.LINK_SCAN}?url={url}",
            arguments = listOf(
                navArgument("url") {
                    type = NavType.StringType
                    nullable = true
                    defaultValue = null
                }
            )
        ) { backStackEntry ->
            LinkScannerScreen(
                initialUrl = backStackEntry.arguments?.getString("url"), // already decoded by Navigation
                onBack = { navController.popBackStack() }
            )
        }

        composable(
            route = "${Destinations.MESSAGE_SCAN}?text={text}",
            arguments = listOf(
                navArgument("text") {
                    type = NavType.StringType
                    nullable = true
                    defaultValue = null
                }
            )
        ) { backStackEntry ->
            MessageScannerScreen(
                initialText = backStackEntry.arguments?.getString("text"),
                onBack = { navController.popBackStack() }
            )
        }

        composable(
            route = "${Destinations.APK_SCAN}?app={app}&file={file}",
            arguments = listOf("app", "file").map {
                navArgument(it) {
                    type = NavType.StringType
                    nullable = true
                    defaultValue = null
                }
            }
        ) { backStackEntry ->
            ApkScannerScreen(
                initialPackage = backStackEntry.arguments?.getString("app"),
                initialFile = backStackEntry.arguments?.getString("file"),
                onBack = { navController.popBackStack() }
            )
        }

        composable(Destinations.FIREWALL) {
            FirewallScreen(
                onBack = { navController.popBackStack() }
            )
        }

        composable(Destinations.PRIVACY) {
            PrivacyScreen(
                onBack = { navController.popBackStack() }
            )
        }

        composable(Destinations.HISTORY) {
            ThreatHistoryScreen(
                onBack = { navController.popBackStack() }
            )
        }

        composable(Destinations.SETTINGS) {
            SettingsScreen(
                onBack = { navController.popBackStack() }
            )
        }

        composable(Destinations.EMERGENCY) {
            EmergencyScreen(
                onBack = { navController.popBackStack() }
            )
        }
    }
}
