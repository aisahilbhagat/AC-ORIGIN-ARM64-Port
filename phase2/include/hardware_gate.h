// Phase 2.5 — Hardware Gate C ABI Header
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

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

const ProfileConfig* ac_hardware_get_profile_config();
bool ac_hardware_is_allowed();

#ifdef __cplusplus
}
#endif
