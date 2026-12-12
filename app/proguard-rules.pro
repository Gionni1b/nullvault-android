# Preserve native JNI bindings for Argon2id (argon2kt)
-keep class com.lambdapioneer.argon2kt.** { *; }
-keepclassmembers class com.lambdapioneer.argon2kt.** { *; }

# Keep kotlinx.serialization serializers & companions
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.SerializationKt
-keep,includedescriptorclasses class com.keyguard.data.**$$serializer { *; }
-keepclassmembers class com.keyguard.data.** {
    *** Companion;
}
-keepclasseswithmembers class com.keyguard.data.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.example.**$$serializer { *; }
-keepclassmembers class com.example.** {
    *** Companion;
}

# Keep Room database & entities
-keep class * extends androidx.room.RoomDatabase
-keep @androidx.room.Entity class *
-dontwarn androidx.room.paging.**

# Keep system AutofillService & Biometric components
-keep class com.keyguard.autofill.KeyGuardAutofillService { *; }
-keep class com.keyguard.autofill.AutofillUnlockActivity { *; }
-keep class androidx.biometric.** { *; }

# Strip verbose/debug/info/warning logs in release R8 builds
-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int d(...);
    public static int i(...);
    public static int w(...);
}
