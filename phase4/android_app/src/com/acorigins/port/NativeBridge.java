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

    /** Forward Android KeyEvent (keyboard + gamepad buttons) to input_bridge. */
    public static native void nativeKeyEvent(int action, int keyCode, int repeatCount, int source);

    /** Forward Android MotionEvent joystick/trigger/hat axes to XInput slot 0. */
    public static native void nativeMotionEvent(float lx, float ly, float rx, float ry,
                                                float lt, float rt, float hatX, float hatY);

    /** Forward touchscreen MotionEvent (letterbox-mapped to 1920x1080 cursor + LMB). */
    public static native void nativeTouchEvent(int action, float x, float y, float viewW, float viewH);

    /** Clear all pressed keys/buttons/axes on pause or focus loss. */
    public static native void nativeClearInput();
}
