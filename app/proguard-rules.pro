-keepattributes *Annotation*
# Called from native code
-keep class org.tensorflow.lite.** { *; }
-dontwarn org.tensorflow.lite.**
