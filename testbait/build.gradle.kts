// A harmless empty app that looks like a fraud app. Used only to test the alerts; never published.
plugins { id("com.android.application") }

android {
    namespace = "org.nexus.testbait"
    compileSdk = 34
    defaultConfig {
        applicationId = "org.nexus.testbait"
        minSdk = 26
        targetSdk = 34
        versionCode = 1
        versionName = "1"
    }
}
