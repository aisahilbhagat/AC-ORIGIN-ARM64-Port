package com.acorigins.port;

/** Mirrors the native ProfileConfig struct populated by nativeGetProfileConfig. */
public final class ProfileConfig {
    public int targetFps;
    public int renderWidth;
    public int renderHeight;
    public int dynamicScalePercent;
    public long ramCeilingBytes;
    public boolean mip01Stripped;
    public int shadowCascades;
    public boolean aoEnabled;
    public String gpuVendor;

    public boolean supported() {
        return gpuVendor != null && renderWidth > 0 && renderHeight > 0;
    }

    @Override
    public String toString() {
        if (!supported()) return "unsupported device";
        return gpuVendor + " " + renderWidth + "x" + renderHeight + " @ " + targetFps + " FPS"
                + ", RAM ceiling " + (ramCeilingBytes >> 20) + " MiB"
                + (mip01Stripped ? ", mip0/1 stripped" : "")
                + ", cascades " + shadowCascades
                + (aoEnabled ? ", AO on" : ", AO off");
    }
}
