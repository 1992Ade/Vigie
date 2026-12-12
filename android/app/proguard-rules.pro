# Point d'entrée Xposed chargé par réflexion depuis assets/xposed_init
-keep class app.vigie.xposed.HookEntry { *; }
# SQLCipher (JNI)
-keep class net.zetetic.database.** { *; }
-keep class net.zetetic.database.sqlcipher.** { *; }
# kotlinx.serialization
-keepattributes *Annotation*, InnerClasses
-keepclassmembers class app.vigie.** {
    *** Companion;
    kotlinx.serialization.KSerializer serializer(...);
}
