// Phase 4 — Graphics bridge between Win32 shims/JNI and the Vulkan backend.
// Deliberately Vulkan-free so host shim translation units stay light.
#pragma once
#include <cstdint>
#include <android/native_window.h>

namespace acshim {

// profile: 0 = A (SM8475+/12GB), 1 = B (MT6897), 2 = C (MT6878)
void vk_backend_init(ANativeWindow* window, int profile);
void vk_backend_shutdown();
bool vk_backend_is_initialized();
bool vk_backend_set_window(ANativeWindow* window);

bool d3d11_create_device_objects(uint64_t* out_device, uint64_t* out_context);
bool dxgi_create_factory_object(uint64_t* out_factory);
bool dxgi_factory_create_swapchain(uint64_t pdesc, uint64_t* out_swapchain);
void vk_backend_present();

} // namespace acshim
