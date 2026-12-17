# 保留 hev-socks5-tunnel JNI 入口类与全部 native 方法（与 C 层 JNI_OnLoad FindClass("hev/htproxy/TProxyService") 强绑定）
-keep class hev.htproxy.** { *; }

# 保留 kotlinx.serialization 生成的序列化器、伴生对象与全部 @Serializable 枚举常量
-keepattributes *Annotation*, InnerClasses, Signature
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.jingchuang.**$$serializer { *; }
-keepclassmembers class com.jingchuang.** {
    *** Companion;
}
-keepclasseswithmembers class com.jingchuang.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keepclassmembers enum com.jingchuang.** {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}
-keep @kotlinx.serialization.Serializable class com.jingchuang.** { *; }

# 保留 WebView JS 交互桥接方法（若未来扩展 JavascriptInterface）
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}
