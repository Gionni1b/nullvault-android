# Preserve native JNI bindings for Argon2id (argon2kt)
-keep class com.lambdapioneer.argon2kt.** { *; }
-keepclassmembers class com.lambdapioneer.argon2kt.** { *; }

# Keep kotlinx.serialization serializers & companions
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.SerializationKt
-keep,includedescriptorclasses class com.visepass.data.**$$serializer { *; }
-keepclassmembers class com.visepass.data.** {
    *** Companion;
}
-keepclasseswithmembers class com.visepass.data.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.visepass.**$$serializer { *; }
-keepclassmembers class com.visepass.** {
    *** Companion;
}

# Keep Room database & entities
-keep class * extends androidx.room.RoomDatabase
-keep @androidx.room.Entity class *
-dontwarn androidx.room.paging.**

# Keep system AutofillService & Biometric components
-keep class com.visepass.autofill.VisePassAutofillService { *; }
-keep class com.visepass.autofill.AutofillUnlockActivity { *; }
-keep class androidx.biometric.** { *; }

# Strip verbose/debug/info/warning logs in release R8 builds
-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int d(...);
    public static int i(...);
    public static int w(...);
}
