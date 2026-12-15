package com.acorigins.port;

import android.view.Surface;

/**
 * Thin JNI surface for the Phase 4 bootstrap APK.
 * Class path is locked to com/acorigins/port/NativeBridge (see JNI_OnLoad).
 * Only RegisterNatives methods are used; exports.map keeps the .so at 5 symbols.
 */
public final class NativeBridge {
    static {
        System.loadLibrary("acorigins");
    }

    private NativeBridge() {}

    /** /sdcard/Android/data/com.acorigins.port/files/ by default. */
    public static native String nativeGetAssetRoot();

    /** Override the asset root (typically getExternalFilesDir(null)). */
    public static native void nativeSetAssetRoot(String path);

    /** Hardware-gate result. Returns zeroed fields when the device is unsupported. */
    public static native void nativeGetProfileConfig(ProfileConfig out);

    /** Hand the ANativeWindow to the Vulkan backend (null on surfaceDestroyed). */
    public static native void nativeSetSurface(Surface surface);

    /** Launch ac_host_main on a detached engine thread. Idempotent. */
    public static native void nativeStart();
}
