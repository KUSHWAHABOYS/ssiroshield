#!/bin/bash
# Runs on the emulator started by build.yml
P=org.nexus.shield.debug
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb install -r app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
adb shell appops set $P ACTIVATE_VPN allow
adb shell pm grant $P android.permission.POST_NOTIFICATIONS
adb shell settings put global hide_error_dialogs 1
adb shell settings put global window_animation_scale 0
adb shell settings put global transition_animation_scale 0
sleep 60 # let the new emulator settle
adb shell input keyevent HOME
adb shell am broadcast -a android.intent.action.CLOSE_SYSTEM_DIALOGS >/dev/null
adb logcat -c
adb shell am instrument -w $P.test/androidx.test.runner.AndroidJUnitRunner | tee device.log
adb pull /sdcard/Android/data/$P/files/shots shots || true

# The release build is shrunk, so start it too and look for a crash
K=/tmp/test.jks
keytool -genkeypair -keystore $K -storepass android -alias t -keyalg RSA -keysize 2048 -dname CN=test 2>/dev/null
BT=$(ls -d $ANDROID_HOME/build-tools/34* | tail -1)
$BT/zipalign -f 4 app/build/outputs/apk/release/app-release-unsigned.apk /tmp/r.apk
$BT/apksigner sign --ks $K --ks-pass pass:android /tmp/r.apk
adb install -r /tmp/r.apk
adb shell am start -W -a android.intent.action.SEND -t text/plain --es android.intent.extra.TEXT "'Turant KYC karein account band ho jayega'" org.nexus.shield/org.nexus.shield.MainActivity
sleep 8
mkdir -p shots; adb exec-out screencap -p > shots/10_release.png
echo "release pid: $(adb shell pidof org.nexus.shield)" | tee -a device.log
adb logcat -d -s NexusShield AndroidRuntime:E | tee -a device.log
grep -q "^OK (" device.log && adb shell pidof org.nexus.shield
