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
#include <thread>
#include <atomic>
#include <android/native_window.h>
#include <android/native_window_jni.h>
#include "vk_backend.hpp"

namespace acshim {

extern "C" int ac_host_main(int argc, char** argv);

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

// Phase 4: unified asset path resolver with mods/ override
// Normalizes Windows \ separators, strips drive prefixes/./, rejects .. traversal
// Checks <asset_root>/mods/<norm_path> first, then <asset_root>/<norm_path>
std::string resolve_asset_path(std::string_view rel_path) {
    if (rel_path.empty()) return "";
    
    std::string norm(rel_path);
    // Normalize separators
    for (char& c : norm) {
        if (c == '\\') c = '/';
    }
    // Strip leading drive prefix (e.g., "C:/")
    if (norm.size() >= 3 && norm[1] == ':' && norm[2] == '/') {
        norm = norm.substr(3);
    }
    // Strip leading ./
    if (norm.rfind("./", 0) == 0) {
        norm = norm.substr(2);
    }
    // Reject .. traversal
    if (norm.find("..") != std::string::npos) {
        return "";
    }
    
    std::string root = asset_root();
    if (root.empty()) return "";
    
    // Check mods/ override first
    std::string mod_path = root + "mods/" + norm;
    struct stat st;
    if (stat(mod_path.c_str(), &st) == 0) {
        return mod_path;
    }
    
    // Fall back to base asset root
    return root + norm;
}

// ---------------------------------------------------------------------
// Input pump delegates to NDK input bridge
void host_pump() {
    ac_input_poll();
}

// ---------------------------------------------------------------------
// Surface + engine-thread bridge. Reconstructed from the validated 15:35
// build after the 16:15 source revert (behavior verified on TB320FC).
static std::mutex g_window_mutex;
static ANativeWindow* g_native_window = nullptr;
static std::atomic<bool> g_engine_started{false};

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

// Profile selection mirrors the validated build: derived from the RAM
// ceiling so the gate config, not a hardcoded device check, drives it.
//   >=7 GiB ceiling -> Profile A (0); >=4 GiB -> B (1); else C (2).
static int profile_from_ram(uint64_t ram_ceiling_bytes) {
    if ((ram_ceiling_bytes >> 30) > 6) return 0;
    if ((ram_ceiling_bytes >> 32) != 0) return 1;
    return 2;
}

static void JNI_SetSurface(JNIEnv* env, jclass, jobject surface) {
    ANativeWindow* window = nullptr;
    if (surface) window = ANativeWindow_fromSurface(env, surface);

    std::lock_guard<std::mutex> lk(g_window_mutex);
    if (!window) {
        if (vk_backend_is_initialized()) vk_backend_set_window(nullptr);
    }
    if (g_native_window) {
        ANativeWindow_release(g_native_window);
    }
    g_native_window = window;
    if (!window) return;

    if (vk_backend_is_initialized()) {
        // Surface replaced (rotation/resize): hand the live backend the new one.
        vk_backend_set_window(window);
        return;
    }
    const ProfileConfig* cfg = ac_hardware_get_profile_config();
    int profile = cfg ? profile_from_ram(cfg->ram_ceiling_bytes) : 0;
    vk_backend_init(window, profile);
}

static void JNI_NativeStart(JNIEnv*, jclass) {
    bool expected = false;
    if (!g_engine_started.compare_exchange_strong(expected, true)) {
        return;  // Idempotent: engine thread already running.
    }
    std::thread([] {
#if defined(__ANDROID__)
        __android_log_print(ANDROID_LOG_INFO, "ACOrigins", "engine thread enter");
#endif
        ac_host_main(0, nullptr);
#if defined(__ANDROID__)
        __android_log_print(ANDROID_LOG_INFO, "ACOrigins", "engine thread exit rc-void");
#endif
    }).detach();
}

static void JNI_KeyEvent(JNIEnv*, jclass, jint action, jint keyCode, jint repeatCount, jint source) {
    ac_input_on_key_event((int32_t)action, (int32_t)keyCode, (int32_t)repeatCount, (int32_t)source);
}

static void JNI_MotionEvent(JNIEnv*, jclass, jfloat lx, jfloat ly, jfloat rx, jfloat ry,
                            jfloat lt, jfloat rt, jfloat hatX, jfloat hatY) {
    ac_input_on_motion_event((float)lx, (float)ly, (float)rx, (float)ry,
                             (float)lt, (float)rt, (float)hatX, (float)hatY);
}

static void JNI_ClearInput(JNIEnv*, jclass) {
    ac_input_clear_all();
}

static void JNI_TouchEvent(JNIEnv*, jclass, jint action, jfloat x, jfloat y, jfloat viewW, jfloat viewH) {
    ac_input_on_touch_event((int32_t)action, (float)x, (float)y, (float)viewW, (float)viewH);
}

static JNINativeMethod g_native_methods[] = {
    {"nativeGetAssetRoot", "()Ljava/lang/String;", (void*)JNI_GetAssetRoot},
    {"nativeSetAssetRoot", "(Ljava/lang/String;)V", (void*)JNI_SetAssetRoot},
    {"nativeGetProfileConfig", "(Lcom/acorigins/port/ProfileConfig;)V", (void*)JNI_GetProfileConfig},
    {"nativeSetSurface", "(Landroid/view/Surface;)V", (void*)JNI_SetSurface},
    {"nativeStart", "()V", (void*)JNI_NativeStart},
    {"nativeKeyEvent", "(IIII)V", (void*)JNI_KeyEvent},
    {"nativeMotionEvent", "(FFFFFFFF)V", (void*)JNI_MotionEvent},
    {"nativeTouchEvent", "(IFFFF)V", (void*)JNI_TouchEvent},
    {"nativeClearInput", "()V", (void*)JNI_ClearInput},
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
    acshim::vk_backend_shutdown();
    {
        std::lock_guard<std::mutex> lk(g_window_mutex);
        if (g_native_window) {
            ANativeWindow_release(g_native_window);
            g_native_window = nullptr;
        }
    }

    return (int)(uint32_t)rc;
}

// ---------------------------------------------------------------------
// JNI glue — called by Java NativeActivity onCreate
#if defined(__ANDROID__)
extern "C" JNIEXPORT void JNICALL
Java_com_acorigins_port_NativeBridge_setInputQueue(JNIEnv* env, jclass, jobject inputQueueObj) {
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
    // Standardized class path matching phase4/android_app/
    jclass cls = env->FindClass("com/acorigins/port/NativeBridge");
    if (!cls) {
        // Clear pending ClassNotFoundException so JNI_OnLoad doesn't abort
        env->ExceptionClear();
        return JNI_VERSION_1_6;
    }
    jint rc = env->RegisterNatives(cls, g_native_methods,
                                   sizeof(g_native_methods) / sizeof(g_native_methods[0]));
    if (rc != JNI_OK) {
        env->ExceptionClear();
        __android_log_print(ANDROID_LOG_ERROR, "ACOrigins",
                            "RegisterNatives failed: %d", (int)rc);
    }
    return JNI_VERSION_1_6;
}
#endif

} // namespace acshim