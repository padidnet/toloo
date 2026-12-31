# Toloo's Android host is a native Rust application hosted by GpuiActivity.
# Keep NativeActivity and the gpui-mobile helper classes referenced by JNI.
-keep class android.app.NativeActivity { *; }
-keep class dev.gpui.mobile.** { *; }
