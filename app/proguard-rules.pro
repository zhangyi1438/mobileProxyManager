# Keep Kotlin serialization models
-keepattributes *Annotation*, InnerClasses, Signature
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.portguard.app.model.**$$serializer { *; }
-keepclassmembers class com.portguard.app.model.** {
    *** Companion;
}
-keepclasseswithmembers class com.portguard.app.model.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# Keep Room entities & DAOs
-keep class com.portguard.app.data.local.** { *; }
