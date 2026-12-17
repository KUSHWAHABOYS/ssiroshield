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
adb shell am instrument -w -e class org.nexus.shield.DeviceTest $P.test/androidx.test.runner.AndroidJUnitRunner | tee device.log
adb pull /sdcard/Android/data/$P/files/shots shots || true

# Background protection, checked from outside the app
FAILED=0
want() { # name, command that prints something, pattern
  for i in $(seq 1 15); do adb shell "$2" | grep -qE "$3" && { echo "PASS $1" | tee -a device.log; return; }; sleep 2; done
  echo "FAIL $1" | tee -a device.log; FAILED=1
}
adb shell cmd notification allow_listener $P/org.nexus.shield.service.notification.NotificationScamListener
adb shell am instrument -w -e class org.nexus.shield.BackgroundSetup $P.test/androidx.test.runner.AndroidJUnitRunner | tee -a device.log
adb install -r app/build/outputs/apk/debug/app-debug.apk
want "firewall returns by itself after an update" "ip addr" "10.111.222.1"
sleep 5
adb shell "cmd notification post -S bigtext -t VM-SBIBNK t1 'Dear customer your SBI account will be blocked today. Update KYC now http://sbi-kyc-update.xyz'"
want "scam message alert" "dumpsys notification --noredact" "android.title=.*Fraud alert"
gone() { adb shell dumpsys notification --noredact | sed -n '/Notification List/,/^  mArchive/p' | grep -q "android.title=String ($1)" && { echo "FAIL $1 is still shown" | tee -a device.log; FAILED=1; } || echo "PASS $1 was hidden" | tee -a device.log; }
gone VM-SBIBNK
adb shell "cmd notification post -S bigtext -t Maa t2 'Beta ghar kab aa rahe ho, khana bana diya hai'"
sleep 4; adb shell dumpsys notification --noredact | sed -n '/Notification List/,/^  mArchive/p' | grep -q "android.title=String (Maa)" && echo "PASS ordinary message kept" | tee -a device.log || { echo "FAIL ordinary message lost" | tee -a device.log; FAILED=1; }
adb install -r testbait/build/outputs/apk/debug/testbait-debug.apk
want "new dangerous app alert" "dumpsys notification --noredact" "android.title=.*Dangerous app"
adb shell dumpsys notification --noredact | grep -E "android.(title|text)=.*(alert|app|सावधान|SBI)" | sort -u | head | tee -a device.log
ALERTS=$(adb shell dumpsys notification --noredact | grep -c "android.title=.*Fraud alert"); echo "fraud alerts shown: $ALERTS" | tee -a device.log
adb shell cmd statusbar expand-notifications; sleep 3; adb exec-out screencap -p > shots/13_alerts.png; adb shell cmd statusbar collapse
adb shell am start -W -n $P/org.nexus.shield.MainActivity --es open_app org.nexus.testbait; sleep 8; adb exec-out screencap -p > shots/14_bait.png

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
[ $FAILED = 0 ] && ! grep -q "^FAILURES" device.log && grep -q "^OK (3" device.log && adb shell pidof org.nexus.shield
