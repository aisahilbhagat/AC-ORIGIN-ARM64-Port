// Phase 2.5/3 — Strict 3-Tier Console Hardware Gate for Android
// Queries SoC model + MemTotal inside ac_host_main / android_main() BEFORE
// launching the engine. Blocks any device that doesn't match the console SKUs.

#include "ac_build_info.hpp"
#include "ac_runtime.hpp"
#include <sys/system_properties.h>
#include <sys/sysinfo.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>

namespace acshim {

// ---------------------------------------------------------------------
// Hardware profiles (immutable at runtime once selected)
enum class HardwareProfile : uint8_t {
    UNKNOWN = 0,
    // Profile A: Qualcomm Snapdragon Flagship Floor (SM8475+ / 12 GB+)
    A_SM8475_12GB,   // Snapdragon 8+ Gen 1, 12 GB — 7.2 GB RAM ceiling, 40/60 FPS toggle
    A_SM8550_12GB,   // Snapdragon 8 Gen 2, 12 GB
    A_SM8650_12GB,   // Snapdragon 8 Gen 3, 12 GB
    A_SM8750_12GB,   // Snapdragon 8 Elite, 12 GB
    A_SM88XX_12GB,   // Snapdragon 8 Gen 4+, 12 GB
    // Profile B: MediaTek Dimensity 8350 Apex (MT6897) + 7–8.5 GB
    B_MT6897_8GB,    // 30 FPS @ 720p, 90% scale, Mali TBDR DONT_CARE, 4.6 GB RAM
    // Profile C: MediaTek Dimensity 7300 Energy (MT6878) + 5.2–6.5 GB
    C_MT6878_6GB,    // 30 FPS @ 720p, 75-85% scale, Mip 0/1 stripped, 2 cascades, AO off, 3.2 GB RAM
};

// ---------------------------------------------------------------------
// Parsed hardware info
struct HardwareInfo {
    char soc_model[64] = {};      // ro.soc.model (e.g., "SM8475", "MT6897")
    uint64_t mem_total_kb = 0;    // MemTotal from /proc/meminfo
    HardwareProfile profile = HardwareProfile::UNKNOWN;
    bool allowed = false;
};

// ---------------------------------------------------------------------
// Parse /proc/meminfo for MemTotal (in kB)
static uint64_t read_mem_total_kb() {
    FILE* f = fopen("/proc/meminfo", "r");
    if (!f) return 0;
    char line[256];
    uint64_t kb = 0;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, "MemTotal:", 9) == 0) {
            sscanf(line + 9, "%lu", &kb);
            break;
        }
    }
    fclose(f);
    return kb;
}

// Parse ro.soc.model via __system_property_get
static void read_soc_model(char* out, size_t out_sz) {
    __system_property_get("ro.soc.model", out);
    // Also try ro.board.platform as fallback
    if (out[0] == '\0') {
        __system_property_get("ro.board.platform", out);
    }
    // Also try ro.hardware.chipname
    if (out[0] == '\0') {
        __system_property_get("ro.hardware.chipname", out);
    }
}

// Normalize SoC string: uppercase, trim, strip binned suffixes (-AB, -AC, etc.)
static void normalize_soc(char* soc) {
    size_t len = strlen(soc);
    for (size_t i = 0; i < len; ++i) soc[i] = (char)toupper((unsigned char)soc[i]);
    // Remove binned suffixes like -AB, -AC, -V1, etc.
    char* dash = strchr(soc, '-');
    if (dash) *dash = '\0';
}

// Check if Qualcomm SM8xxx meets flagship floor (SM8475 = 8+ Gen 1)
// Requires >= SM8475 AND >= 12 GB (10,500,000 kB with margin)
static bool is_qualcomm_flagship(const char* soc, uint64_t mem_kb) {
    if (strncmp(soc, "SM8", 3) != 0) return false;
    // Parse 4-digit model number
    int model = 0;
    if (sscanf(soc + 2, "%d", &model) != 1) return false;
    // Flagship floor: SM8475 (8+ Gen 1) or higher
    if (model < 8475) return false;
    // Require >= 12 GB (10,500,000 kB with margin)
    if (mem_kb < 10500000ull) return false;
    return true;
}

// Check MediaTek Dimensity 8350 Apex (MT6897) + 7-8.5 GB
static bool is_mtk_8350(const char* soc, uint64_t mem_kb) {
    if (strcmp(soc, "MT6897") != 0) return false;
    if (mem_kb < 7000000ull || mem_kb > 8500000ull) return false;
    return true;
}

// Check MediaTek Dimensity 7300 Energy (MT6878) + 5.2-6.5 GB
static bool is_mtk_7300(const char* soc, uint64_t mem_kb) {
    if (strcmp(soc, "MT6878") != 0) return false;
    if (mem_kb < 5200000ull || mem_kb > 6500000ull) return false;
    return true;
}

// ---------------------------------------------------------------------
// Public: detect hardware and select profile (call once in ac_host_main)
HardwareProfile detect_hardware_profile(HardwareInfo* out_info = nullptr) {
    HardwareInfo info;
    read_soc_model(info.soc_model, sizeof info.soc_model);
    normalize_soc(info.soc_model);
    info.mem_total_kb = read_mem_total_kb();

    // Default deny
    info.allowed = false;
    info.profile = HardwareProfile::UNKNOWN;

    if (is_qualcomm_flagship(info.soc_model, info.mem_total_kb)) {
        // Map to specific sub-profile based on model (all forced to Profile A config)
        int model = 0;
        sscanf(info.soc_model + 2, "%d", &model);
        if (model >= 8800)       info.profile = HardwareProfile::A_SM88XX_12GB;
        else if (model >= 8750)  info.profile = HardwareProfile::A_SM8750_12GB;
        else if (model >= 8650)  info.profile = HardwareProfile::A_SM8650_12GB;
        else if (model >= 8550)  info.profile = HardwareProfile::A_SM8550_12GB;
        else                     info.profile = HardwareProfile::A_SM8475_12GB;
        info.allowed = true;
    }
    else if (is_mtk_8350(info.soc_model, info.mem_total_kb)) {
        info.profile = HardwareProfile::B_MT6897_8GB;
        info.allowed = true;
    }
    else if (is_mtk_7300(info.soc_model, info.mem_total_kb)) {
        info.profile = HardwareProfile::C_MT6878_6GB;
        info.allowed = true;
    }

    if (out_info) *out_info = info;

    // Log for debugging
#if defined(__ANDROID__)
    __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
        "HW Gate: SoC=%s MemTotal=%llu kB Profile=%d Allowed=%d",
        info.soc_model, (unsigned long long)info.mem_total_kb,
        (int)info.profile, info.allowed);
#else
    fprintf(stderr, "[ACOrigins HW] SoC=%s MemTotal=%llu kB Profile=%d Allowed=%d\n",
            info.soc_model, (unsigned long long)info.mem_total_kb,
            (int)info.profile, info.allowed);
#endif

    return info.profile;
}

// ---------------------------------------------------------------------
// Profile configuration getters (used by engine for rendering budgets)
struct ProfileConfig {
    int target_fps;
    int render_width;
    int render_height;
    int dynamic_scale_percent;  // 100 = native
    uint64_t ram_ceiling_bytes;
    bool mip_01_stripped;
    int shadow_cascades;
    bool ao_enabled;
    const char* gpu_vendor;  // "Adreno", "Mali"
};

static const ProfileConfig* get_profile_config(HardwareProfile p) {
    static const ProfileConfig kProfileA = { // Snapdragon flagship (locked SM8475 12GB console preset)
        40, 1600, 900, 100, 7200ull * 1024 * 1024, false, 4, true, "Adreno"
    };
    static const ProfileConfig kProfileB = { // Dimensity 8350 Apex (MT6897)
        30, 1280, 720, 90, 4600ull * 1024 * 1024, false, 4, false, "Mali"
    };
    static const ProfileConfig kProfileC = { // Dimensity 7300 Energy (MT6878)
        30, 1280, 720, 80, 3200ull * 1024 * 1024, true, 2, false, "Mali"
    };

    switch (p) {
        case HardwareProfile::A_SM8475_12GB:
        case HardwareProfile::A_SM8550_12GB:
        case HardwareProfile::A_SM8650_12GB:
        case HardwareProfile::A_SM8750_12GB:
        case HardwareProfile::A_SM88XX_12GB:
            return &kProfileA;
        case HardwareProfile::B_MT6897_8GB:
            return &kProfileB;
        case HardwareProfile::C_MT6878_6GB:
            return &kProfileC;
        default:
            return nullptr; // Blocked
    }
}

// Exported C ABI for engine to query profile at runtime
extern "C" {

const ProfileConfig* ac_hardware_get_profile_config() {
    static HardwareInfo g_info;
    static HardwareProfile g_profile = HardwareProfile::UNKNOWN;
    if (g_profile == HardwareProfile::UNKNOWN) {
        g_profile = detect_hardware_profile(&g_info);
    }
    return get_profile_config(g_profile);
}

bool ac_hardware_is_allowed() {
    static HardwareInfo g_info;
    static HardwareProfile g_profile = HardwareProfile::UNKNOWN;
    if (g_profile == HardwareProfile::UNKNOWN) {
        g_profile = detect_hardware_profile(&g_info);
    }
    return g_info.allowed;
}

} // extern "C"

} // namespace acshim