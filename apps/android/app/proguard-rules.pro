# AsterWarden Android Release R8 / ProGuard Rules

# Preserve JNI NativeBridge class and all native entrypoints
-keep class dev.asterwarden.android.core.NativeBridge { *; }
-keepclassmembers class dev.asterwarden.android.core.NativeBridge {
    native <methods>;
}

# Preserve kotlinx.serialization metadata, companions, and generated serializers
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod

-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}

-keep,includedescriptorclasses class dev.asterwarden.android.core.**$$serializer { *; }
-keepclassmembers class dev.asterwarden.android.core.** {
    *** Companion;
}
-keepclasseswithmembers class dev.asterwarden.android.core.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# Strip verbose/debug/info logs from release builds
-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int d(...);
    public static int i(...);
}
