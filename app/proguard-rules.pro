# PocketMCP v2.0.0 ProGuard / R8 rules
-keepattributes Signature,InnerClasses,EnclosingMethod,RuntimeVisibleAnnotations

# Keep PocketMCP package entry points, models, and MCP tool registries
-keep class cc.limuyo.pocketmcp.** { *; }

# Keep org.json & AndroidX Security Crypto / Tink classes
-keep class com.google.crypto.tink.** { *; }
-dontwarn com.google.crypto.tink.**
-dontwarn org.bouncycastle.**
-dontwarn javax.annotation.**
