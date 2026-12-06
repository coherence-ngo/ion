# Add project specific ProGuard rules here.
# You can control the set of applied configuration files using the
# proguardFiles setting in build.gradle.
#
# For more details, see
#   http://developer.android.com/guide/developing/tools/proguard.html

# If your project uses WebView with JS, uncomment the following
# and specify the fully qualified class name to the JavaScript interface
# class:
#-keepclassmembers class fqcn.of.javascript.interface.for.webview {
#   public *;
#}

# Uncomment this to preserve the line number information for
# debugging stack traces.
#-keepattributes SourceFile,LineNumberTable

# If you keep the line number information, uncomment this to
# hide the original source file name.
#-renamesourcefileattribute SourceFile

# Tauri discovers this application plugin and its commands reflectively. Its
# exact class and instance-native method names are also the frozen JNI ABI.
-keepattributes RuntimeVisibleAnnotations,RuntimeInvisibleAnnotations,AnnotationDefault
-keep class org.ionprotocol.community_client.VaultCredentialPlugin { *; }
-keep class org.ionprotocol.community_client.PairingDocumentPlugin { *; }

# Rust resolves this single bootstrap method by its exact JNI symbol. The
# method returns only success/failure; the private directory stays native.
-keep class org.ionprotocol.community_client.AndroidStorageBootstrap { *; }
