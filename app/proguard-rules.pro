# Keep libv2ray / gobind bindings
-keep class libv2ray.** { *; }
-keep class go.** { *; }

# Gson models are stored in SharedPreferences as JSON by field name (Repo.kt): keep them intact.
-keep class com.reza.vpn.data.** { *; }
-keep class * extends com.google.gson.reflect.TypeToken
-keepattributes Signature,InnerClasses,EnclosingMethod,*Annotation*

# v1.0.2: shrink (R8) to fit the universal 4-ABI APK under 64 MiB, but keep names
# so nothing that touches reflection/libv2ray JNI can break.
-dontobfuscate
