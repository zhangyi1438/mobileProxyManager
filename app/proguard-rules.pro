# Keep Kotlin serialization models
-keepattributes *Annotation*, InnerClasses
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
