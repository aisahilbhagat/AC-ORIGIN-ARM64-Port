// Phase 2.5/3 Android host gate: strict hardware gate, NDK input bridge, asset root, entry point.
#include "host_internal.hpp"
#include "ac_build_info.hpp"
#include "ac_input_bridge.h"
#include "hardware_gate.h"
#include <jni.h>
#include <android/native_activity.h>
#include <android/asset_manager_jni.h>
#include <string>
#include <mutex>

namespace acshim {

// ---------------------------------------------------------------------
// External asset root path registry (POSIX path under app-specific storage)
static std::string g_asset_root = "/sdcard/Android/data/com.acorigins.port/files/";
static std::mutex g_asset_root_mutex;

void set_asset_root(const char* path) {
    if (!path) return;
    std::lock_guard<std::mutex> lk(g_asset_root_mutex);
    g_asset_root = path;
    // Ensure trailing slash
    if (!g_asset_root.empty() && g_asset_root.back() != '/') {
        g_asset_root.push_back('/');
    }
#if defined(__ANDROID__)
    __android_log_print(ANDROID_LOG_INFO, "ACOrigins", "Asset root set to: %s", g_asset_root.c_str());
#endif
}

const char* asset_root() {
    std::lock_guard<std::mutex> lk(g_asset_root_mutex);
    // Return static buffer to avoid lifetime issues
    static thread_local std::string cached;
    cached = g_asset_root;
    return cached.c_str();
}

// ---------------------------------------------------------------------
// Input pump delegates to NDK input bridge
void host_pump() {
    ac_input_poll();
}

// ---------------------------------------------------------------------
// JNI Native Method registration for external asset root control
static jstring JNI_GetAssetRoot(JNIEnv* env, jclass) {
    const char* root = asset_root();
    return env->NewStringUTF(root);
}

static void JNI_SetAssetRoot(JNIEnv* env, jclass, jstring path) {
    if (!path) return;
    const char* cpath = env->GetStringUTFChars(path, nullptr);
    set_asset_root(cpath);
    env->ReleaseStringUTFChars(path, cpath);
}

static void JNI_GetProfileConfig(JNIEnv* env, jclass, jobject configObj) {
    const ProfileConfig* cfg = ac_hardware_get_profile_config();
    if (!cfg) return;
    jclass cls = env->GetObjectClass(configObj);
    if (!cls) return;
    env->SetIntField(configObj, env->GetFieldID(cls, "targetFps", "I"), cfg->target_fps);
    env->SetIntField(configObj, env->GetFieldID(cls, "renderWidth", "I"), cfg->render_width);
    env->SetIntField(configObj, env->GetFieldID(cls, "renderHeight", "I"), cfg->render_height);
    env->SetIntField(configObj, env->GetFieldID(cls, "dynamicScalePercent", "I"), cfg->dynamic_scale_percent);
    env->SetLongField(configObj, env->GetFieldID(cls, "ramCeilingBytes", "J"), (jlong)cfg->ram_ceiling_bytes);
    env->SetBooleanField(configObj, env->GetFieldID(cls, "mip01Stripped", "Z"), cfg->mip_01_stripped);
    env->SetIntField(configObj, env->GetFieldID(cls, "shadowCascades", "I"), cfg->shadow_cascades);
    env->SetBooleanField(configObj, env->GetFieldID(cls, "aoEnabled", "Z"), cfg->ao_enabled);
    env->SetObjectField(configObj, env->GetFieldID(cls, "gpuVendor", "Ljava/lang/String;"),
                        env->NewStringUTF(cfg->gpu_vendor));
}

static JNINativeMethod g_native_methods[] = {
    {"nativeGetAssetRoot", "()Ljava/lang/String;", (void*)JNI_GetAssetRoot},
    {"nativeSetAssetRoot", "(Ljava/lang/String;)V", (void*)JNI_SetAssetRoot},
    {"nativeGetProfileConfig", "(Lcom/acorigins/ProfileConfig;)V", (void*)JNI_GetProfileConfig},
};

// ---------------------------------------------------------------------
// Engine entry point with hardware gate enforcement
extern "C" int ac_host_main(int argc, char** argv) {
    (void)argc;
    (void)argv;

    // 1. Strict hardware gate — blocks unsupported SoCs / RAM configs
    if (!ac_hardware_is_allowed()) {
#if defined(__ANDROID__)
        __android_log_print(ANDROID_LOG_FATAL, "ACOrigins",
            "Hardware gate failed: unsupported SoC or insufficient RAM. "
            "Supported: Snapdragon 8+ Gen 1 (SM8475+) 12GB+, "
            "Dimensity 8350 Apex (MT6897) 7-8.5GB, Dimensity 7300 Energy (MT6878) 5.2-6.5GB.");
#else
        fprintf(stderr, "[ACOrigins] Hardware gate failed: unsupported SoC/RAM\n");
#endif
        return -1;
    }

    // 2. Initialize host subsystems
    acshim::host_init();

    // 3. Attach AInputQueue if provided by Java side (see JNI_OnLoad)
    // The queue is set by Java via JNI when native activity starts.

    // 4. Run engine
    uint64_t rc = ac_run(ac::kEntryRva);

    // 5. Cleanup
    acshim::host_shutdown();

    return (int)(uint32_t)rc;
}

// ---------------------------------------------------------------------
// JNI glue — called by Java NativeActivity onCreate
#if defined(__ANDROID__)
extern "C" JNIEXPORT void JNICALL
Java_com_acorigins_NativeBridge_setInputQueue(JNIEnv* env, jclass, jobject inputQueueObj) {
    if (!inputQueueObj) return;
    // For API 29, we can't use AInputQueue_fromJava (API 33+).
    // Instead, the Java side should pass the native activity's input queue
    // via a different mechanism, or we use the android_app struct.
    // For now, store a placeholder - the actual queue attachment happens
    // via the android_app->onInputQueueCreated callback in the native activity.
    (void)env; (void)inputQueueObj;
}

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    JNIEnv* env;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }
    // Register native methods for asset root and profile config
    jclass cls = env->FindClass("com/acorigins/NativeBridge");
    if (cls) {
        env->RegisterNatives(cls, g_native_methods, sizeof(g_native_methods) / sizeof(g_native_methods[0]));
    }
    return JNI_VERSION_1_6;
}
#endif

} // namespace acshim