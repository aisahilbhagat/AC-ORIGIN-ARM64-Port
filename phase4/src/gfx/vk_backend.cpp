// Phase 4 — Static ARM64 D3D11 → Vulkan 1.1 Backend Implementation.
// Real Vulkan 1.1 instance/device/swapchain/classic VkRenderPass frame loop,
// vendor/device/driver/UUID-keyed pipeline cache, SPAK shader lookup with
// builtin SPIR-V fallback, texture upload with format probing, and MS x64
// guest COM trampolines routed via the runtime host-trampoline registry.

#include "vk_backend.hpp"
#include "gfx_bridge.h"
#include "host_internal.hpp"
#include "ac_host_dispatch.h"

#include <android/log.h>
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <functional>
#include <mutex>
#include <string>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <sys/stat.h>

#define VKLOG(...) __android_log_print(ANDROID_LOG_INFO, "ACOrigins-VK", __VA_ARGS__)
#define VKWARN(...) __android_log_print(ANDROID_LOG_WARN, "ACOrigins-VK", __VA_ARGS__)
#define VKERR(...) __android_log_print(ANDROID_LOG_ERROR, "ACOrigins-VK", __VA_ARGS__)

namespace acshim {

// Shared 10 MHz monotonic QPC clock (matches host_core.cpp sh_QueryPerformanceCounter).
uint64_t now_qpc();

namespace {

// ---------------------------------------------------------------------
// Host-side state
struct TextureMeta {
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t depth = 1;
    uint32_t array_layers = 1;
    uint32_t mip_levels = 1;
    uint32_t alloc_mips = 1;
    bool is_3d = false;
    bool is_cube = false;
    int dxgi_format = 0;
    VkFormat vk_format = VK_FORMAT_UNDEFINED;
    VkImage image = VK_NULL_HANDLE;
    VkDeviceMemory memory = VK_NULL_HANDLE;
    bool swapchain_owned = false;
    uint64_t bytes = 0;
    uint32_t bind_flags = 0;
    VkImageUsageFlags usage = 0;
    VkImageLayout layout = VK_IMAGE_LAYOUT_UNDEFINED;
    VkImageView srv_view = VK_NULL_HANDLE;
    VkImageView srv_view_2d_arr = VK_NULL_HANDLE;
    VkImageView srv_view_cube = VK_NULL_HANDLE;
    VkImageView srv_view_cube_arr = VK_NULL_HANDLE;
    VkImageView srv_view_stencil = VK_NULL_HANDLE;
    VkImageView srv_view_a8 = VK_NULL_HANDLE;
    VkImageView rtv_view = VK_NULL_HANDLE;
    VkImageView dsv_view = VK_NULL_HANDLE;
    VkImageView uav_view = VK_NULL_HANDLE;
    std::unordered_map<uint64_t, VkImageView> sub_views; // keyed by (kind, mip, mip_cnt, slice, slice_cnt, fmt, flags)
    uint8_t desc_bytes[44]{}; // D3D11_TEXTURE2D_DESC
    bool has_desc = false;
    std::unordered_map<uint32_t, std::vector<uint8_t>> cpu_staging;
};

struct InputElementMeta {
    std::string semantic_name;
    uint32_t semantic_index = 0;
    uint32_t dxgi_format = 0;
    uint32_t input_slot = 0;
    uint32_t aligned_byte_offset = 0;
    uint32_t input_slot_class = 0;
    uint32_t instance_step_rate = 0;
    int32_t location = -1; // matched from ISGN signature
};

struct InputLayoutMeta {
    std::vector<InputElementMeta> elements;
};

struct ReflectedBinding {
    uint32_t set = 0;
    uint32_t binding = 0;
    VkDescriptorType type = VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER;
    uint32_t dim = 0;     // OpTypeImage Dim (5 = Buffer)
    uint32_t img_sampled_type = 0; // 0=float, 1=sint, 2=uint
    bool arrayed = false;
};

struct ReflectedInput {
    uint32_t location = 0;
    uint32_t component_type = 0; // 0=float, 1=sint, 2=uint
    uint32_t components = 4;
};

struct ShaderReflection {
    std::vector<ReflectedBinding> bindings;
    std::vector<ReflectedInput> inputs;
};

struct IsgnParam {
    std::string semantic_name;
    uint32_t semantic_index = 0;
    uint32_t reg = 0;
};

struct ShaderMeta {
    uint32_t stage = 0;
    bool is_real = false;
    bool pack_attempted = false;
    ShaderReflection refl;
    std::vector<IsgnParam> isgn;
};

struct SnapBuf {
    uint8_t* ptr = nullptr;
    size_t len = 0;
    size_t cap = 0;
    SnapBuf() = default;
    SnapBuf(const SnapBuf&) = delete;
    SnapBuf& operator=(const SnapBuf&) = delete;
    SnapBuf(SnapBuf&& o) noexcept : ptr(o.ptr), len(o.len), cap(o.cap) {
        o.ptr = nullptr; o.len = o.cap = 0;
    }
    SnapBuf& operator=(SnapBuf&& o) noexcept {
        if (this != &o) {
            reset();
            ptr = o.ptr; len = o.len; cap = o.cap;
            o.ptr = nullptr; o.len = o.cap = 0;
        }
        return *this;
    }
    ~SnapBuf() { reset(); }
    void reset() { if (ptr) std::free(ptr); ptr = nullptr; len = cap = 0; }
    bool empty() const { return len == 0 || !ptr; }
    void ensure_nozero(size_t n) {
        if (n > cap) {
            const size_t alloc_n = n ? n : 1u;
            void* np = std::malloc(alloc_n);
            if (!np) { len = 0; return; }
            if (ptr) std::free(ptr);
            ptr = static_cast<uint8_t*>(np);
            cap = alloc_n;
        }
        len = n;
    }
};

struct TexelViewKey {
    uint64_t offset = 0;
    uint64_t range = 0;
    uint32_t eff_dxgi = 0;
    uint32_t is_storage = 0;
    bool operator==(const TexelViewKey& o) const {
        return offset == o.offset && range == o.range &&
               eff_dxgi == o.eff_dxgi && is_storage == o.is_storage;
    }
};
struct TexelViewKeyHash {
    size_t operator()(const TexelViewKey& k) const {
        uint64_t h = 1469598103934665603ull;
        auto mix = [&](uint64_t v) { h ^= v; h *= 1099511628211ull; };
        mix(k.offset); mix(k.range); mix(k.eff_dxgi); mix(k.is_storage);
        return (size_t)h;
    }
};

struct BufferMeta {
    uint64_t size = 0;
    uint64_t bind_flags = 0;
    VkBuffer buffer = VK_NULL_HANDLE;
    VkDeviceMemory memory = VK_NULL_HANDLE;
    void* mapped = nullptr;
    uint8_t desc_bytes[24]{}; // D3D11_BUFFER_DESC
    bool has_desc = false;
    bool has_cpu_mirror = false;
    bool m5_shadow_synced = false;
    SnapBuf cpu_mirror;
    SnapBuf m5_shadow;
    std::unordered_map<TexelViewKey, VkBufferView, TexelViewKeyHash> texel_views;
};

struct ManifestTier {
    int astc_block = 4;      // 4 / 5 / 6 / 8
    int stripped_mips = 1;   // 0, 1, 2
};

struct RtvMeta {
    uint64_t resource = 0;
    uint32_t dxgi_format = 0;
    uint32_t view_dim = 0;
    uint32_t mip = 0;
    uint32_t first_slice = 0;
    uint32_t slice_cnt = 1;
    bool is_swapchain = false;
    uint32_t sc_index = 0;
};
struct DsvMeta {
    uint64_t resource = 0;
    uint32_t dxgi_format = 0;
    uint32_t view_dim = 0;
    uint32_t mip = 0;
    uint32_t first_slice = 0;
    uint32_t slice_cnt = 1;
};
struct SrvMeta {
    uint64_t resource = 0;
    uint32_t dxgi_format = 0;
    uint32_t view_dim = 0;
    uint32_t base_mip = 0;
    uint32_t mip_cnt = 0; // 0 or 0xFFFFFFFF = all remaining
    uint32_t first_slice = 0;
    uint32_t slice_cnt = 0; // 0 = default/all
    uint32_t first_elem = 0;
    uint32_t num_elems = 0;
    uint32_t buf_flags = 0;
};
struct UavMeta {
    uint64_t resource = 0;
    uint32_t dxgi_format = 0;
    uint32_t view_dim = 0;
    uint32_t first_elem = 0;
    uint32_t num_elems = 0;
    uint32_t buf_flags = 0;
};

struct D3D11Viewport {
    float x = 0, y = 0, w = 0, h = 0, min_z = 0, max_z = 1;
};

struct D3D11Rect {
    int32_t left = 0, top = 0, right = 0, bottom = 0;
};

enum CmdOpKind : uint32_t {
    kCmdClearRTV = 1,
    kCmdClearDSV,
    kCmdOMSetRT,
    kCmdOMSetRTSlot,
    kCmdOMSetBlend,
    kCmdOMSetDepthStencil,
    kCmdRSSetState,
    kCmdRSSetViewports,
    kCmdRSSetScissors,
    kCmdVSSetShader,
    kCmdPSSetShader,
    kCmdCSSetShader,
    kCmdIASetInputLayout,
    kCmdIASetTopology,
    kCmdIASetIndexBuffer,
    kCmdIASetVertexBuffer,
    kCmdVSSetCB,
    kCmdPSSetCB,
    kCmdCSSetCB,
    kCmdVSSetSRV,
    kCmdPSSetSRV,
    kCmdCSSetSRV,
    kCmdVSSetSampler,
    kCmdPSSetSampler,
    kCmdCSSetSampler,
    kCmdCSSetUAV,
    kCmdOMSetUAV,
    kCmdDraw,
    kCmdDrawIndexed,
    kCmdDrawInstanced,
    kCmdDrawIndexedInstanced,
    kCmdDrawIndirect,
    kCmdDrawIndexedIndirect,
    kCmdDispatch,
    kCmdDispatchIndirect,
    kCmdCopyResource,
    kCmdCopySubresourceRegion,
    kCmdClearUAVUint,
    kCmdClearUAVFloat,
    kCmdCopyBufRegion,
    kCmdGenerateMips,
};

struct CmdOp {
    CmdOpKind kind = kCmdDraw;
    uint64_t obj0 = 0;
    uint64_t obj1 = 0;
    uint32_t u0 = 0, u1 = 0, u2 = 0, u3 = 0;
    uint32_t extra[8]{};
    float f[6]{};
};

struct ContextState {
    bool is_deferred = false;
    uint64_t bound_rtvs[8]{};
    uint32_t num_rtvs = 0;
    uint64_t bound_dsv = 0;
    uint64_t blend_state = 0;
    float blend_factor[4] = {1.0f, 1.0f, 1.0f, 1.0f};
    uint32_t sample_mask = 0xFFFFFFFFu;
    uint64_t ds_state = 0;
    uint32_t stencil_ref = 0;
    uint64_t rs_state = 0;
    D3D11Viewport viewports[8]{};
    uint32_t num_viewports = 0;
    D3D11Rect scissors[8]{};
    uint32_t num_scissors = 0;
    uint64_t vs = 0, ps = 0, cs = 0;
    uint64_t input_layout = 0;
    uint32_t topology = 0;
    uint64_t index_buf = 0;
    uint32_t index_fmt = 0, index_off = 0;
    uint64_t vertex_bufs[8]{};
    uint32_t vb_strides[8]{}, vb_offsets[8]{};
    uint64_t vs_cb[16]{}, ps_cb[16]{}, cs_cb[16]{};
    uint64_t vs_srv[128]{}, ps_srv[128]{}, cs_srv[128]{};
    uint64_t vs_samp[16]{}, ps_samp[16]{}, cs_samp[16]{};
    uint64_t cs_uav[64]{};
    uint64_t om_uav[8]{};
    std::vector<CmdOp> recorded;
};

struct SamplerMeta {
    uint8_t desc_bytes[52]{};
    VkSampler sampler = VK_NULL_HANDLE;
};
struct BlendStateMeta {
    uint8_t desc_bytes[264]{};
};
struct RasterStateMeta {
    uint8_t desc_bytes[40]{};
};
struct DepthStencilMeta {
    uint8_t desc_bytes[56]{};
};
struct QueryMeta {
    uint32_t query_type = 0;
    uint32_t misc_flags = 0;
    bool is_predicate = false;
    bool is_counter = false;
    uint32_t begin_count = 0;
    uint64_t end_qpc = 0;
};
struct PipeLayoutKey {
    VkDescriptorSetLayout dsl0 = VK_NULL_HANDLE;
    VkDescriptorSetLayout dsl1 = VK_NULL_HANDLE;
    VkDescriptorSetLayout dsl2 = VK_NULL_HANDLE;
    bool operator==(const PipeLayoutKey& o) const { return dsl0 == o.dsl0 && dsl1 == o.dsl1 && dsl2 == o.dsl2; }
};
struct PipeLayoutKeyHash {
    size_t operator()(const PipeLayoutKey& k) const {
        size_t h = (size_t)k.dsl0 * 1469598103934665603ull;
        h ^= (size_t)k.dsl1 + 0x9e3779b97f4a7c15ull + (h << 6) + (h >> 2);
        h ^= (size_t)k.dsl2 + 0x9e3779b97f4a7c15ull + (h << 6) + (h >> 2);
        return h;
    }
};

struct ShaderStats {
    uint64_t total = 0, dxbc = 0, non_dxbc = 0;
    uint64_t vs = 0, ps = 0, cs = 0, gs = 0, hs = 0, ds = 0, unk = 0;
    uint64_t total_bytes = 0;
    uint64_t pack_ok = 0, pack_fail = 0, pack_fallback = 0;
};

struct RenderCounters {
    uint64_t draws = 0, draw_indexed = 0, draw_inst = 0, draw_idx_inst = 0;
    uint64_t real_draws = 0, real_dispatches = 0, pipe_fails = 0, unmap_uploads = 0;
    uint64_t draws_null_rtv = 0, draws_offscreen = 0, offscreen_draws_real = 0;
    uint64_t dispatches = 0, clears = 0, clear_sc = 0, clear_offscreen = 0;
    uint64_t om_set_rt = 0;
    uint64_t cmdlists_finished = 0, cmdlists_exec = 0, cmdlist_ops = 0;
    uint64_t bcn_hw_uploads = 0, bcn_fallback_skips = 0;
};

// SPAK on-disk structures (defined early for VkState)
#pragma pack(push, 1)
struct SpakHeader {
    uint32_t magic;
    uint32_t version;
    uint64_t count;
    uint64_t index_off;
    uint64_t data_off;
};
struct SpakEntry {
    uint64_t dxbc_hash;
    uint64_t spirv_hash;
    uint32_t offset;
    uint32_t length;
    uint16_t stage;
    uint16_t flags;
};
#pragma pack(pop)
static_assert(sizeof(SpakHeader) == 32, "SPAK header layout");
static_assert(sizeof(SpakEntry) == 28, "SPAK entry layout");

struct VkState {
    ANativeWindow* window = nullptr;
    int profile = kProfileA;
    const VkProfileConfig* cfg = nullptr;
    bool initialized = false;

    VkInstance instance = VK_NULL_HANDLE;
    VkPhysicalDevice physical = VK_NULL_HANDLE;
    VkDevice device = VK_NULL_HANDLE;
    VkQueue queue = VK_NULL_HANDLE;
    uint32_t queue_family = UINT32_MAX;
    VkPhysicalDeviceMemoryProperties mem_props{};
    VkSurfaceKHR surface = VK_NULL_HANDLE;
    ANativeWindow* surface_window = nullptr;
    bool sc_dirty = false;
    VkSwapchainKHR swapchain = VK_NULL_HANDLE;
    VkFormat sc_format = VK_FORMAT_B8G8R8A8_UNORM;
    VkExtent2D extent{};
    uint32_t guest_w = 1920, guest_h = 1080;
    std::vector<VkImage> images;
    std::vector<VkImageView> views;
    VkRenderPass render_pass = VK_NULL_HANDLE;
    std::vector<VkFramebuffer> framebuffers;
    static constexpr uint32_t kFrames = 1; // keep 1 for Phase C bring-up; kFrames=2 verified +52% FPS in postlift248b
    VkSemaphore image_available[kFrames]{};
    VkSemaphore render_finished[kFrames]{};
    VkFence in_flight[kFrames]{};
    VkCommandPool primary_pool = VK_NULL_HANDLE;
    VkCommandBuffer frame_cmd[kFrames]{};
    VkPipelineCache pipeline_cache = VK_NULL_HANDLE;
    std::string pipeline_cache_path;
    std::mutex pipeline_mtx;
    uint32_t frame_index = 0;
    uint32_t image_index = 0;
    bool frame_open = false;
    bool sc_rp_opened = false;
    VkRenderPass sc_load_rp = VK_NULL_HANDLE;
    VkRenderPass active_rp = VK_NULL_HANDLE;
    VkFramebuffer active_fb = VK_NULL_HANDLE;
    uint32_t active_w = 0, active_h = 0;
    bool active_is_sc = false;
    uint32_t active_num_rtvs = 0;
    uint64_t active_rtv_res[8]{};
    bool active_rtv_gen[8]{};
    uint64_t active_dsv_res = 0;
    struct OffFbEntry {
        VkFramebuffer fb = VK_NULL_HANDLE;
        VkImageView views[9]{};
        uint32_t nviews = 0;
    };
    std::unordered_map<uint64_t, VkRenderPass> off_rp_cache;
    std::unordered_map<uint64_t, OffFbEntry> off_fb_cache;

    uint32_t vendor_id = 0;
    uint32_t device_id = 0;
    uint32_t driver_version = 0;
    uint32_t max_ubo_range = 65536;
    uint32_t max_ssbo_range = 128u << 20;
    uint32_t max_texel_buf_elems = 65536u;
    uint64_t min_tb_align = 64u;
    uint64_t min_ssbo_align = 64u;
    bool device_lost = false;
    uint32_t device_lost_logs = 0;
    const char* last_submit_tag = "none";
    uint64_t last_cs_hash = 0;
    uint32_t last_cs_gx = 0, last_cs_gy = 0, last_cs_gz = 0;
    bool has_bc6h_uf16 = false;
    bool has_astc_4x4 = false;
    bool has_tex_bc = false;
    bool has_draw_params = false;
    bool has_cube_array = false;
    bool has_ind_blend = false;
    bool has_si_write_wo_fmt = false;
    bool has_si_read_wo_fmt = false;
    bool has_dual_src_blend = false;
    std::unordered_map<uint32_t, bool> fmt_sampled_cache;
    VkImage dummy_image = VK_NULL_HANDLE;
    VkDeviceMemory dummy_image_mem = VK_NULL_HANDLE;
    VkImageView dummy_image_view = VK_NULL_HANDLE;
    VkImageView dummy_2d_arr_view = VK_NULL_HANDLE;
    VkImage dummy_3d_image = VK_NULL_HANDLE;
    VkDeviceMemory dummy_3d_image_mem = VK_NULL_HANDLE;
    VkImageView dummy_3d_view = VK_NULL_HANDLE;
    VkImage dummy_cube_image = VK_NULL_HANDLE;
    VkDeviceMemory dummy_cube_image_mem = VK_NULL_HANDLE;
    VkImageView dummy_cube_view = VK_NULL_HANDLE;
    VkImageView dummy_cube_arr_view = VK_NULL_HANDLE;
    VkImage dummy_storage_image = VK_NULL_HANDLE;
    VkDeviceMemory dummy_storage_image_mem = VK_NULL_HANDLE;
    VkImageView dummy_storage_image_view = VK_NULL_HANDLE;
    VkImage dummy_storage_3d_image = VK_NULL_HANDLE;
    VkDeviceMemory dummy_storage_3d_image_mem = VK_NULL_HANDLE;
    VkImageView dummy_storage_3d_view = VK_NULL_HANDLE;
    VkSampler dummy_sampler = VK_NULL_HANDLE;
    VkBuffer dummy_buffer = VK_NULL_HANDLE;
    VkDeviceMemory dummy_buffer_mem = VK_NULL_HANDLE;
    VkBufferView dummy_texel_buf_view = VK_NULL_HANDLE;
    static constexpr uint64_t kDynSliceSize = 16ull << 20;
    static constexpr uint64_t kDynBufSize = kDynSliceSize * kFrames;
    VkBuffer dyn_buf = VK_NULL_HANDLE;
    VkDeviceMemory dyn_buf_mem = VK_NULL_HANDLE;
    uint8_t* dyn_mapped = nullptr;
    uint64_t dyn_cursor = 0;
    uint64_t dyn_peak = 0;
    uint64_t dyn_base() const { return (uint64_t)frame_index * kDynSliceSize; }
    struct DynOverflowChunk {
        VkBuffer buf = VK_NULL_HANDLE;
        VkDeviceMemory mem = VK_NULL_HANDLE;
        uint8_t* mapped = nullptr;
        uint64_t size = 0;
        uint64_t cursor = 0;
    };
    std::vector<DynOverflowChunk> dyn_overflow;
    std::vector<VkDescriptorBufferInfo> sc_binfos;
    std::vector<VkDescriptorImageInfo> sc_iinfos;
    std::vector<VkBufferView> sc_tvinfos;
    std::vector<VkWriteDescriptorSet> sc_writes;
    std::vector<uint64_t> sc_cs_uav_set;
    std::vector<uint64_t> sc_uav_tex;
    std::vector<uint64_t> sc_srv_tex;
    std::string sc_summary;
    const std::vector<uint64_t> sc_empty_skip;
    uint64_t next_snap_id = 1;
    struct PendingMapSnap {
        uint64_t ctx = 0;
        uint64_t res = 0;
        uint32_t map_type = 0;
        SnapBuf shadow;
    };
    std::vector<PendingMapSnap> pending_map_snaps;
    std::vector<SnapBuf> snap_pool;
    uint64_t snap_pool_hits = 0;
    uint64_t snap_pool_allocs = 0;
    uint64_t m5_copy_bytes = 0;
    std::unordered_map<uint64_t, std::vector<uint8_t>> deferred_snaps;
    uint64_t map_discard_snaps = 0;
    uint64_t upd_buf_snaps = 0;
    uint64_t dyn_fallbacks = 0;
    VkDescriptorPool desc_pool[kFrames]{};
    VkDescriptorPool oneshot_desc_pool = VK_NULL_HANDLE;
    VkClearColorValue next_clear_color{{0.0f, 0.0f, 0.0f, 1.0f}};
    bool has_guest_clear = false;

    ManifestTier tier;
    std::unordered_map<uint64_t, TextureMeta> textures;
    std::unordered_map<uint64_t, BufferMeta> buffers;
    std::unordered_map<uint64_t, RtvMeta> rtvs;
    std::unordered_map<uint64_t, DsvMeta> dsvs;
    std::unordered_map<uint64_t, SrvMeta> srvs;
    std::unordered_map<uint64_t, UavMeta> uavs;
    std::unordered_map<uint64_t, InputLayoutMeta> input_layouts;
    std::unordered_map<uint64_t, SamplerMeta> samplers;
    std::unordered_map<uint64_t, BlendStateMeta> blend_states;
    std::unordered_map<uint64_t, RasterStateMeta> rs_states;
    std::unordered_map<uint64_t, DepthStencilMeta> ds_states;
    std::unordered_map<uint64_t, QueryMeta> queries;
    std::unordered_set<uint64_t> logged_query_types;
    std::unordered_map<uint64_t, VkDescriptorSetLayout> dsl_cache;
    std::unordered_map<PipeLayoutKey, VkPipelineLayout, PipeLayoutKeyHash> pl_cache;
    std::unordered_map<uint64_t, VkPipeline> gfx_pipe_cache;
    std::unordered_map<uint64_t, VkPipeline> cs_pipe_cache;
    std::unordered_map<uint64_t, ContextState> ctx_states;
    std::unordered_map<uint64_t, std::vector<CmdOp>> cmd_lists;
    std::vector<std::vector<CmdOp>> cmd_op_pool;
    std::unordered_map<uint64_t, ShaderMeta> shaders;
    bool spak_init_done = false;
    int spak_fd = -1;
    uint64_t spak_data_off = 0;
    std::unordered_map<uint64_t, SpakEntry> spak_entries;
    uint64_t pipelines_created = 0;
    uint64_t pipelines_since_flush = 0;
    ShaderStats shader_stats;
    RenderCounters counters;
    std::unordered_map<uint64_t, uint32_t> obj_refcnt;
    std::vector<uint64_t> retired_handles;
    uint64_t rel_objs = 0, rel_tex = 0, rel_buf = 0, rel_views = 0, rel_cl = 0, rel_bytes = 0;
    uint64_t swapchain_tex_obj[8]{};
};

// Local D3D11 context slots beyond vk_backend.hpp's enum (avoids header churn).
constexpr uint32_t kCtxCSSetShaderResourcesLocal = 67;
constexpr uint32_t kCtxCSSetUAVsLocal            = 68;
constexpr uint32_t kCtxCSSetShaderLocal          = 69;
constexpr uint32_t kCtxCSSetSamplersLocal        = 70;
constexpr uint32_t kCtxCSSetConstantBuffersLocal = 71;
constexpr uint64_t kObjUAVLocal                  = 26;
constexpr uint64_t kObjGeometryShaderLocal       = 27;
constexpr uint64_t kObjHullShaderLocal           = 28;
constexpr uint64_t kObjDomainShaderLocal         = 29;
constexpr uint64_t kObjQueryLocal                = 30;
constexpr uint64_t kObjOutputLocal               = 31;
constexpr uint32_t kOutputSlots                  = 19;
static const AcGuid IID_IDXGIOutput_ =
    {0xAE02EEDB, 0xC735, 0x4690, {0x8D,0x52,0x5A,0x8D,0xC2,0x02,0x13,0xAA}};

VkState* g = nullptr;
std::recursive_mutex g_mtx;

// Guest root objects
uint64_t g_device_obj = 0;
uint64_t g_context_obj = 0;
uint64_t g_factory_obj = 0;
uint64_t g_adapter_obj = 0;
uint64_t g_output_obj = 0;
uint64_t g_swapchain_obj = 0;
uint64_t g_dxgi_device_obj = 0;
uint32_t g_max_frame_latency = 3;
int32_t  g_gpu_thread_priority = 0;
uint64_t g_shader_fallback_total = 0;
uint64_t g_shader_fallback_last_present_logged = 0;
std::atomic<uint64_t> g_present_count{0};
std::atomic<uint64_t> g_last_present_qpc{0};

constexpr uint32_t kDxgiErrorNotFound = 0x887A0002u;
constexpr uint32_t kDxgiErrorMoreData = 0x887A0003u;
extern uint64_t dxgi_dev_vtbl[kDxgiDeviceSlots];
extern uint64_t adapter_vtbl[kAdapterSlots];
extern uint64_t output_vtbl[kOutputSlots];
void build_vtables();

// ---------------------------------------------------------------------
// Guest object helpers
static bool dyn_stage_copy_locked(const void* src, size_t len, uint32_t& out_u2, uint64_t& out_obj1, uint32_t& out_ov_off);
static bool is_singleton_obj(uint64_t h);
static uint32_t addref_obj_locked(uint64_t h);
static uint32_t release_obj_locked(uint64_t h);
static void drain_retired_locked();
GuestObject* obj(uint64_t p) { return reinterpret_cast<GuestObject*>(p); }
uint64_t obj_kind(uint64_t p) { return p ? obj(p)->kind : 0; }

uint64_t make_obj(uint64_t vtbl, uint64_t kind, uint64_t aux = 0) {
    auto* o = static_cast<GuestObject*>(std::calloc(1, sizeof(GuestObject)));
    if (!o) return 0;
    o->vtbl = vtbl;
    o->kind = kind;
    o->self = reinterpret_cast<uint64_t>(o);
    o->aux = aux;
    if (g && kind != kObjDevice && kind != kObjFactory && kind != kObjAdapter &&
        kind != kObjOutputLocal && kind != kObjSwapChain && kind != kObjDXGIDevice) {
        g->obj_refcnt[o->self] = 1u;
    }
    return o->self;
}

const AcGuid* primary_iid(uint64_t kind) {
    switch (kind) {
        case kObjDevice:       return &IID_ID3D11Device_;
        case kObjContext:      return &IID_ID3D11DeviceContext_;
        case kObjFactory:      return &IID_IDXGIFactory1_;
        case kObjAdapter:      return &IID_IDXGIAdapter1_;
        case kObjOutputLocal:  return &IID_IDXGIOutput_;
        case kObjSwapChain:    return &IID_IDXGISwapChain_;
        case kObjDXGIDevice:   return &IID_IDXGIDevice1_;
        case kObjBuffer:       return &IID_ID3D11Buffer_;
        case kObjTexture:      return &IID_ID3D11Texture2D_;
        case kObjTexture1D:
        case kObjTexture3D:    return nullptr;
        case kObjSRV:          return &IID_ID3D11ShaderResourceView_;
        case kObjRTV:          return &IID_ID3D11RenderTargetView_;
        case kObjDSV:          return &IID_ID3D11DepthStencilView_;
        case kObjVertexShader: return &IID_ID3D11VertexShader_;
        case kObjPixelShader:  return &IID_ID3D11PixelShader_;
        case kObjComputeShader:return &IID_ID3D11ComputeShader_;
        case kObjInputLayout:  return &IID_ID3D11InputLayout_;
        case kObjSampler:      return &IID_ID3D11SamplerState_;
        case kObjCommandList:  return &IID_ID3D11CommandList_;
        default:               return nullptr;
    }
}

HRESULT query_interface_impl(ac::CPUContext& c) {
    const uint64_t self = c.rcx;
    const auto* iid = reinterpret_cast<const AcGuid*>(c.rdx ? xlate(c.rdx) : 0);
    auto* ppv = reinterpret_cast<void**>(c.r8 ? xlate(c.r8) : 0);
    if (!ppv) { c.rax = (uint32_t)E_POINTER; return E_POINTER; }
    *ppv = nullptr;
    if (!iid) { c.rax = E_NOINTERFACE; return E_NOINTERFACE; }
    const uint64_t kind = obj_kind(self);
    if ((kind == kObjDevice || kind == kObjDXGIDevice) &&
        (std::memcmp(iid, &IID_IDXGIDevice_, sizeof(AcGuid)) == 0 ||
         std::memcmp(iid, &IID_IDXGIDevice1_, sizeof(AcGuid)) == 0)) {
        std::lock_guard<std::recursive_mutex> lk(g_mtx);
        build_vtables();
        if (!g_dxgi_device_obj)
            g_dxgi_device_obj = make_obj(reinterpret_cast<uint64_t>(dxgi_dev_vtbl), kObjDXGIDevice);
        *ppv = reinterpret_cast<void*>(g_dxgi_device_obj);
        if (g_dxgi_device_obj) addref_obj_locked(g_dxgi_device_obj);
        c.rax = g_dxgi_device_obj ? (uint32_t)S_OK : (uint32_t)E_NOINTERFACE;
        return g_dxgi_device_obj ? S_OK : E_NOINTERFACE;
    }
    if (kind == kObjDXGIDevice && std::memcmp(iid, &IID_ID3D11Device_, sizeof(AcGuid)) == 0) {
        *ppv = reinterpret_cast<void*>(g_device_obj);
        if (g_device_obj) addref_obj_locked(g_device_obj);
        c.rax = g_device_obj ? (uint32_t)S_OK : (uint32_t)E_NOINTERFACE;
        return g_device_obj ? S_OK : E_NOINTERFACE;
    }
    const AcGuid* pid = primary_iid(kind);
    const bool extra_match =
        (kind == kObjFactory && std::memcmp(iid, &IID_IDXGIFactory_, sizeof(AcGuid)) == 0) ||
        (kind == kObjAdapter && std::memcmp(iid, &IID_IDXGIAdapter_, sizeof(AcGuid)) == 0);
    if (std::memcmp(iid, &IID_IUnknown_, sizeof(AcGuid)) == 0 ||
        extra_match ||
        (pid && std::memcmp(iid, pid, sizeof(AcGuid)) == 0)) {
        *ppv = reinterpret_cast<void*>(self);
        addref_obj_locked(self);
        c.rax = S_OK;
        return S_OK;
    }
    c.rax = E_NOINTERFACE;
    return E_NOINTERFACE;
}

// ---------------------------------------------------------------------
// Vulkan util
bool ok(VkResult r, const char* what) {
    if (r != VK_SUCCESS) {
        if (r == VK_ERROR_DEVICE_LOST && g) {
            g->device_lost = true;
            if (g->device_lost_logs < 8u) {
                g->device_lost_logs++;
                VKERR("%s failed: %d (DEVICE_LOST last_tag=%s last_cs=%016llx (%u,%u,%u))",
                      what, (int)r, g->last_submit_tag ? g->last_submit_tag : "none",
                      (unsigned long long)g->last_cs_hash,
                      g->last_cs_gx, g->last_cs_gy, g->last_cs_gz);
            }
            return false;
        }
        VKERR("%s failed: %d", what, (int)r);
        return false;
    }
    return true;
}

uint32_t mem_type(uint32_t bits, VkMemoryPropertyFlags props) {
    if (!g) return UINT32_MAX;
    for (uint32_t i = 0; i < g->mem_props.memoryTypeCount; ++i) {
        if ((bits & (1u << i)) &&
            (g->mem_props.memoryTypes[i].propertyFlags & props) == props) return i;
    }
    return UINT32_MAX;
}

VkFormat astc_vk_format(int block) {
    switch (block) {
        case 4:  return VK_FORMAT_ASTC_4x4_UNORM_BLOCK;
        case 5:  return VK_FORMAT_ASTC_5x5_UNORM_BLOCK;
        case 6:  return VK_FORMAT_ASTC_6x6_UNORM_BLOCK;
        case 8:  return VK_FORMAT_ASTC_8x8_UNORM_BLOCK;
        case 10: return VK_FORMAT_ASTC_10x10_UNORM_BLOCK;
        case 12: return VK_FORMAT_ASTC_12x12_UNORM_BLOCK;
        default: return VK_FORMAT_ASTC_4x4_UNORM_BLOCK;
    }
}

VkFormat dxgi_to_vk(uint32_t fmt, int astc_block) {
    switch (fmt) {
        case 27: case 28: case 30: return VK_FORMAT_R8G8B8A8_UNORM;
        case 29: return VK_FORMAT_R8G8B8A8_SRGB;
        case 31: return VK_FORMAT_R8G8B8A8_SNORM;
        case 32: return VK_FORMAT_R8G8B8A8_SINT;
        case 26: return VK_FORMAT_B10G11R11_UFLOAT_PACK32;
        case 23: case 24: return VK_FORMAT_A2B10G10R10_UNORM_PACK32;
        case 25: return VK_FORMAT_A2B10G10R10_UINT_PACK32;
        case 87: case 90: case 92: return VK_FORMAT_B8G8R8A8_UNORM;
        case 88: case 91: case 93: return VK_FORMAT_B8G8R8A8_SRGB;
        case 9: case 10: return VK_FORMAT_R16G16B16A16_SFLOAT;
        case 11: return VK_FORMAT_R16G16B16A16_UNORM;
        case 12: return VK_FORMAT_R16G16B16A16_UINT;
        case 13: return VK_FORMAT_R16G16B16A16_SNORM;
        case 14: return VK_FORMAT_R16G16B16A16_SINT;
        case 15: case 16: return VK_FORMAT_R32G32_SFLOAT;
        case 17: return VK_FORMAT_R32G32_UINT;
        case 18: return VK_FORMAT_R32G32_SINT;
        case 1: case 2:  return VK_FORMAT_R32G32B32A32_SFLOAT;
        case 3: return VK_FORMAT_R32G32B32A32_UINT;
        case 4: return VK_FORMAT_R32G32B32A32_SINT;
        case 33: case 34: return VK_FORMAT_R16G16_SFLOAT;
        case 35: return VK_FORMAT_R16G16_UNORM;
        case 36: return VK_FORMAT_R16G16_UINT;
        case 37: return VK_FORMAT_R16G16_SNORM;
        case 38: return VK_FORMAT_R16G16_SINT;
        case 39: case 41: return VK_FORMAT_R32_SFLOAT;
        case 42: return VK_FORMAT_R32_UINT;
        case 43: return VK_FORMAT_R32_SINT;
        case 48: case 49: return VK_FORMAT_R8G8_UNORM;
        case 50: return VK_FORMAT_R8G8_UINT;
        case 51: return VK_FORMAT_R8G8_SNORM;
        case 52: return VK_FORMAT_R8G8_SINT;
        case 53: case 54: return VK_FORMAT_R16_SFLOAT;
        case 56: return VK_FORMAT_R16_UNORM;
        case 57: return VK_FORMAT_R16_UINT;
        case 58: return VK_FORMAT_R16_SNORM;
        case 59: return VK_FORMAT_R16_SINT;
        case 60: case 61: case 65: return VK_FORMAT_R8_UNORM;
        case 62: return VK_FORMAT_R8_UINT;
        case 63: return VK_FORMAT_R8_SNORM;
        case 64: return VK_FORMAT_R8_SINT;
        case 40: return VK_FORMAT_D32_SFLOAT;
        case 45: return VK_FORMAT_D24_UNORM_S8_UINT;
        case 55: return VK_FORMAT_D16_UNORM;
        case 70: case 71: case 72: case 73: case 74: case 75: case 76: case 77: case 78:
        case 79: case 80: case 81: case 82: case 83: case 84: case 94: case 95: case 96:
        case 97: case 98: case 99:
            return astc_vk_format(astc_block); // transcoded BCn payload
        default:
            return VK_FORMAT_R8G8B8A8_UNORM;
    }
}

uint32_t dxgi_uncompressed_bpp(uint32_t fmt) {
    switch (fmt) {
        case 60: case 61: case 62: case 63: case 64: case 65:
            return 1u;
        case 48: case 49: case 50: case 51: case 52:
        case 53: case 54: case 55: case 56: case 57: case 58: case 59:
        case 85: case 86:
            return 2u;
        case 24: case 25: case 26:
        case 27: case 28: case 29: case 30: case 31: case 32:
        case 33: case 34: case 35: case 36: case 37: case 38:
        case 39: case 40: case 41: case 42: case 43:
        case 44: case 45: case 46: case 47:
        case 87: case 88: case 90: case 91: case 92: case 93:
            return 4u;
        case 9: case 10: case 11: case 12: case 13: case 14:
        case 15: case 16: case 17: case 18:
            return 8u;
        case 1: case 2: case 3: case 4:
            return 16u;
        default:
            return 0u;
    }
}

bool dxgi_is_bcn(uint32_t fmt) {
    return (fmt >= 70u && fmt <= 84u) || (fmt >= 94u && fmt <= 99u);
}

uint32_t dxgi_bcn_block_bytes(uint32_t fmt) {
    if ((fmt >= 70u && fmt <= 72u) || (fmt >= 79u && fmt <= 81u)) return 8u;
    if ((fmt >= 73u && fmt <= 78u) || (fmt >= 82u && fmt <= 84u) || (fmt >= 94u && fmt <= 99u)) return 16u;
    return 0u;
}

VkFormat dxgi_bcn_to_vk(uint32_t fmt) {
    switch (fmt) {
        case 70: case 71: return VK_FORMAT_BC1_RGBA_UNORM_BLOCK;
        case 72: return VK_FORMAT_BC1_RGBA_SRGB_BLOCK;
        case 73: case 74: return VK_FORMAT_BC2_UNORM_BLOCK;
        case 75: return VK_FORMAT_BC2_SRGB_BLOCK;
        case 76: case 77: return VK_FORMAT_BC3_UNORM_BLOCK;
        case 78: return VK_FORMAT_BC3_SRGB_BLOCK;
        case 79: case 80: return VK_FORMAT_BC4_UNORM_BLOCK;
        case 81: return VK_FORMAT_BC4_SNORM_BLOCK;
        case 82: case 83: return VK_FORMAT_BC5_UNORM_BLOCK;
        case 84: return VK_FORMAT_BC5_SNORM_BLOCK;
        case 94: case 95: return VK_FORMAT_BC6H_UFLOAT_BLOCK;
        case 96: return VK_FORMAT_BC6H_SFLOAT_BLOCK;
        case 97: case 98: return VK_FORMAT_BC7_UNORM_BLOCK;
        case 99: return VK_FORMAT_BC7_SRGB_BLOCK;
        default: return VK_FORMAT_UNDEFINED;
    }
}

bool vk_fmt_sampled_ok(VkFormat f) {
    if (!g || !g->physical || f == VK_FORMAT_UNDEFINED) return false;
    auto it = g->fmt_sampled_cache.find((uint32_t)f);
    if (it != g->fmt_sampled_cache.end()) return it->second;
    VkFormatProperties fp{};
    vkGetPhysicalDeviceFormatProperties(g->physical, f, &fp);
    const bool good = (fp.optimalTilingFeatures & VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT) != 0 &&
                      (fp.optimalTilingFeatures & VK_FORMAT_FEATURE_TRANSFER_DST_BIT) != 0;
    g->fmt_sampled_cache[(uint32_t)f] = good;
    return good;
}

uint64_t astc_payload_size(uint32_t w, uint32_t h, int block) {
    const uint64_t bw = (w + (uint64_t)block - 1) / (uint64_t)block;
    const uint64_t bh = (h + (uint64_t)block - 1) / (uint64_t)block;
    return bw * bh * 16ull;
}

bool one_shot(const char* tag, const std::function<void(VkCommandBuffer)>& fn) {
    if (!g || !g->device || !g->primary_pool || g->device_lost) return false;
    g->last_submit_tag = tag ? tag : "one_shot";
    VkCommandBufferAllocateInfo ai{};
    ai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    ai.commandPool = g->primary_pool;
    ai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    ai.commandBufferCount = 1;
    VkCommandBuffer cmd = VK_NULL_HANDLE;
    if (!ok(vkAllocateCommandBuffers(g->device, &ai, &cmd), "vkAllocateCommandBuffers")) return false;
    VkCommandBufferBeginInfo bi{};
    bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    bi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    vkBeginCommandBuffer(cmd, &bi);
    fn(cmd);
    vkEndCommandBuffer(cmd);
    VkSubmitInfo si{};
    si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount = 1;
    si.pCommandBuffers = &cmd;
    char lbl[96];
    std::snprintf(lbl, sizeof(lbl), "vkQueueSubmit(one_shot:%s)", g->last_submit_tag);
    bool good = ok(vkQueueSubmit(g->queue, 1, &si, VK_NULL_HANDLE), lbl);
    if (good) {
        std::snprintf(lbl, sizeof(lbl), "vkQueueWaitIdle(one_shot:%s)", g->last_submit_tag);
        good = ok(vkQueueWaitIdle(g->queue), lbl);
    }
    vkFreeCommandBuffers(g->device, g->primary_pool, 1, &cmd);
    return good;
}

void image_barrier_aspect(VkCommandBuffer cmd, VkImage image,
                          VkImageLayout from, VkImageLayout to,
                          VkPipelineStageFlags src_stage, VkPipelineStageFlags dst_stage,
                          VkAccessFlags src_access, VkAccessFlags dst_access,
                          VkImageAspectFlags aspect) {
    VkImageMemoryBarrier b{};
    b.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER;
    b.oldLayout = from;
    b.newLayout = to;
    b.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
    b.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
    b.image = image;
    b.subresourceRange = {aspect, 0, VK_REMAINING_MIP_LEVELS, 0, VK_REMAINING_ARRAY_LAYERS};
    b.srcAccessMask = src_access;
    b.dstAccessMask = dst_access;
    vkCmdPipelineBarrier(cmd, src_stage, dst_stage, 0, 0, nullptr, 0, nullptr, 1, &b);
}

void image_barrier(VkCommandBuffer cmd, VkImage image,
                   VkImageLayout from, VkImageLayout to,
                   VkPipelineStageFlags src_stage, VkPipelineStageFlags dst_stage,
                   VkAccessFlags src_access, VkAccessFlags dst_access) {
    image_barrier_aspect(cmd, image, from, to, src_stage, dst_stage, src_access, dst_access,
                         VK_IMAGE_ASPECT_COLOR_BIT);
}

// ---------------------------------------------------------------------
// Minimal valid SPIR-V fallback (early boot, uncached DXBC hash)
std::vector<uint32_t> builtin_spirv(uint32_t stage) {
    uint32_t exec_model = 0; // Vertex
    if (stage == 1) exec_model = 4;       // Fragment
    else if (stage == 2) exec_model = 5;  // GLCompute
    std::vector<uint32_t> s = {
        0x07230203, 0x00010000, 0x00080001, 0x00000005, 0x00000000,
        0x00020011, 0x00000001,
        0x0003000E, 0x00000000, 0x00000001,
        0x0005000F, exec_model, 0x00000001, 0x6E69616D, 0x00000000,
        0x00020013, 0x00000002,
        0x00030021, 0x00000003, 0x00000002,
        0x00050036, 0x00000002, 0x00000001, 0x00000000, 0x00000003,
        0x000200F8, 0x00000004,
        0x000100FD,
        0x00010038
    };
    if (stage == 2) {
        // OpExecutionMode %main LocalSize 1 1 1
        const uint32_t mode[] = {0x00060010, 0x00000001, 0x00000011,
                                 0x00000001, 0x00000001, 0x00000001};
        s.insert(s.begin() + 18, mode, mode + 6);
    }
    return s;
}

VkShaderModule create_module(const uint32_t* words, size_t word_count) {
    if (!g || !g->device || !words || word_count < 5) return VK_NULL_HANDLE;
    VkShaderModuleCreateInfo ci{};
    ci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
    ci.codeSize = word_count * sizeof(uint32_t);
    ci.pCode = words;
    VkShaderModule m = VK_NULL_HANDLE;
    if (vkCreateShaderModule(g->device, &ci, nullptr, &m) != VK_SUCCESS) {
        VKWARN("vkCreateShaderModule rejected SPIR-V (stage fallback)");
        return VK_NULL_HANDLE;
    }
    return m;
}

// ---------------------------------------------------------------------
// shaders.pack (SPAK) O(1) indexed loader + SPIR-V reflection
void ensure_spak_index_locked() {
    if (!g || g->spak_init_done) return;
    g->spak_init_done = true;
    const std::string path = std::string(asset_root()) + "shaders.pack";
    const int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) {
        VKWARN("shaders.pack missing at %s (will use builtin fallback)", path.c_str());
        return;
    }
    SpakHeader h{};
    if (::pread(fd, &h, sizeof(h), 0) != (ssize_t)sizeof(h) ||
        h.magic != 0x4B415053u || h.count == 0 || h.count > 200000u) {
        VKWARN("shaders.pack invalid header at %s", path.c_str());
        ::close(fd);
        return;
    }
    std::vector<SpakEntry> ents((size_t)h.count);
    const size_t idx_bytes = (size_t)h.count * sizeof(SpakEntry);
    const ssize_t rd = ::pread(fd, ents.data(), idx_bytes, (off_t)h.index_off);
    if (rd != (ssize_t)idx_bytes) {
        VKWARN("shaders.pack short index read (%zd/%zu)", rd, idx_bytes);
        ::close(fd);
        return;
    }
    g->spak_entries.reserve((size_t)h.count);
    for (const auto& e : ents) {
        if (e.length >= 20u && e.length <= (64u << 20)) g->spak_entries[e.dxbc_hash] = e;
    }
    g->spak_fd = fd;
    g->spak_data_off = h.data_off;
    VKLOG("shaders.pack loaded: %zu entries (data_off=%llu) [REAL]",
          g->spak_entries.size(), (unsigned long long)g->spak_data_off);
}

bool load_spirv_from_pack(uint64_t dxbc_hash, uint32_t stage, std::vector<uint32_t>& out, uint16_t* out_stage = nullptr) {
    (void)stage;
    if (!g) return false;
    ensure_spak_index_locked();
    if (g->spak_fd < 0) return false;
    auto it = g->spak_entries.find(dxbc_hash);
    if (it == g->spak_entries.end()) return false;
    const SpakEntry& e = it->second;
    out.resize((e.length + 3u) / 4u);
    const off_t off = (off_t)(g->spak_data_off + e.offset);
    size_t got = 0;
    auto* dst = reinterpret_cast<uint8_t*>(out.data());
    while (got < e.length) {
        const ssize_t r = ::pread(g->spak_fd, dst + got, e.length - got, off + (off_t)got);
        if (r <= 0) { out.clear(); return false; }
        got += (size_t)r;
    }
    if (out_stage) *out_stage = e.stage;
    return out.size() >= 5 && out[0] == 0x07230203u;
}

// Lightweight SPIR-V 1.3 descriptor & VS-input reflector (zero external deps).
void reflect_spirv(const uint32_t* w, size_t n, uint32_t stage, ShaderReflection& out) {
    out.bindings.clear();
    out.inputs.clear();
    if (!w || n < 5 || w[0] != 0x07230203u) return;

    struct DecInfo {
        int32_t set = -1;
        int32_t binding = -1;
        int32_t location = -1;
        bool is_block = false;
        bool is_buf_block = false;
        bool is_builtin = false;
    };
    struct TypeInfo {
        uint16_t op = 0;
        uint32_t sub = 0;       // elem/pointee/comp type
        uint32_t extra = 0;     // Image dim / Vector count / Int signedness
        uint32_t extra2 = 0;    // Image sampled / Arrayed
        uint32_t extra3 = 0;    // Image arrayed
    };
    struct VarInfo {
        uint32_t ptr_type = 0;
        uint32_t id = 0;
        uint32_t storage = 0;
    };

    std::unordered_map<uint32_t, DecInfo> decs;
    std::unordered_map<uint32_t, TypeInfo> types;
    std::vector<VarInfo> vars;

    size_t i = 5;
    while (i < n) {
        const uint32_t wc = w[i] >> 16;
        const uint16_t op = (uint16_t)(w[i] & 0xFFFFu);
        if (wc == 0 || i + wc > n) break;
        if (op == 71 && wc >= 3) { // OpDecorate
            auto& d = decs[w[i + 1]];
            const uint32_t dec = w[i + 2];
            if (dec == 34 && wc >= 4) d.set = (int32_t)w[i + 3];
            else if (dec == 33 && wc >= 4) d.binding = (int32_t)w[i + 3];
            else if (dec == 30 && wc >= 4) d.location = (int32_t)w[i + 3];
            else if (dec == 2) d.is_block = true;     // SPIR-V Decoration::Block (UBO)
            else if (dec == 3) d.is_buf_block = true; // SPIR-V Decoration::BufferBlock (SSBO)
            else if (dec == 11) d.is_builtin = true;
        } else if (op == 21 && wc >= 4) { // OpTypeInt
            types[w[i + 1]] = {op, 0, w[i + 3], w[i + 2], 0};
        } else if (op == 22 && wc >= 3) { // OpTypeFloat
            types[w[i + 1]] = {op, 0, 0, w[i + 2], 0};
        } else if (op == 23 && wc >= 4) { // OpTypeVector
            types[w[i + 1]] = {op, w[i + 2], w[i + 3], 0, 0};
        } else if (op == 25 && wc >= 9) { // OpTypeImage
            types[w[i + 1]] = {op, w[i + 2], w[i + 3], w[i + 7], w[i + 5]};
        } else if (op == 26 && wc >= 2) { // OpTypeSampler
            types[w[i + 1]] = {op, 0, 0, 0, 0};
        } else if (op == 27 && wc >= 3) { // OpTypeSampledImage
            types[w[i + 1]] = {op, w[i + 2], 0, 0, 0};
        } else if ((op == 28 || op == 29) && wc >= 3) { // Array / RuntimeArray
            types[w[i + 1]] = {op, w[i + 2], 0, 0, 0};
        } else if (op == 30 && wc >= 2) { // OpTypeStruct
            types[w[i + 1]] = {op, 0, 0, 0, 0};
        } else if (op == 32 && wc >= 4) { // OpTypePointer
            types[w[i + 1]] = {op, w[i + 3], w[i + 2], 0, 0};
        } else if (op == 59 && wc >= 4) { // OpVariable
            vars.push_back({w[i + 1], w[i + 2], w[i + 3]});
        }
        i += wc;
    }

    auto unwrap_type = [&](uint32_t tid) -> uint32_t {
        for (int depth = 0; depth < 8; ++depth) {
            auto it = types.find(tid);
            if (it == types.end()) break;
            if (it->second.op == 32 || it->second.op == 28 || it->second.op == 29) {
                tid = it->second.sub;
            } else {
                break;
            }
        }
        return tid;
    };

    for (const auto& v : vars) {
        auto dit = decs.find(v.id);
        if (dit == decs.end()) continue;
        const auto& d = dit->second;
        const uint32_t base_t = unwrap_type(v.ptr_type);
        auto tit = types.find(base_t);
        if (tit == types.end()) continue;

        if (d.set >= 0 && d.binding >= 0) {
            ReflectedBinding rb{};
            rb.set = (uint32_t)d.set;
            rb.binding = (uint32_t)d.binding;
            if (v.storage == 12) { // StorageBuffer
                rb.type = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
            } else if (v.storage == 2) { // Uniform
                auto tdec = decs.find(base_t);
                const bool is_bb = (tdec != decs.end() && tdec->second.is_buf_block);
                rb.type = is_bb ? VK_DESCRIPTOR_TYPE_STORAGE_BUFFER : VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER;
            } else if (v.storage == 0) { // UniformConstant
                if (tit->second.op == 26) {
                    rb.type = VK_DESCRIPTOR_TYPE_SAMPLER;
                } else if (tit->second.op == 27) {
                    rb.type = VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER;
                } else if (tit->second.op == 25) {
                    rb.dim = tit->second.extra;
                    rb.arrayed = (tit->second.extra3 != 0);
                    auto stit = types.find(tit->second.sub);
                    if (stit != types.end() && stit->second.op == 21)
                        rb.img_sampled_type = stit->second.extra ? 1u : 2u; // sint : uint
                    else
                        rb.img_sampled_type = 0u; // float
                    const bool is_buf = (rb.dim == 5u);
                    const bool is_storage = (tit->second.extra2 == 2u);
                    if (is_buf) {
                        rb.type = is_storage ? VK_DESCRIPTOR_TYPE_STORAGE_TEXEL_BUFFER
                                             : VK_DESCRIPTOR_TYPE_UNIFORM_TEXEL_BUFFER;
                    } else {
                        rb.type = is_storage ? VK_DESCRIPTOR_TYPE_STORAGE_IMAGE
                                             : VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE;
                    }
                } else {
                    continue;
                }
            } else {
                continue;
            }
            out.bindings.push_back(rb);
        } else if (stage == 0 && v.storage == 1 && d.location >= 0 && !d.is_builtin) {
            ReflectedInput ri{};
            ri.location = (uint32_t)d.location;
            uint32_t ct = base_t;
            if (tit->second.op == 23) { ri.components = tit->second.extra; ct = tit->second.sub; }
            else ri.components = 1;
            auto cit = types.find(ct);
            if (cit != types.end() && cit->second.op == 21)
                ri.component_type = cit->second.extra ? 1u : 2u; // sint : uint
            else
                ri.component_type = 0u; // float
            out.inputs.push_back(ri);
        }
    }
    std::sort(out.bindings.begin(), out.bindings.end(),
              [](const ReflectedBinding& a, const ReflectedBinding& b) {
                  return a.set != b.set ? a.set < b.set : a.binding < b.binding;
              });
    std::sort(out.inputs.begin(), out.inputs.end(),
              [](const ReflectedInput& a, const ReflectedInput& b) { return a.location < b.location; });
}

void flush_pipeline_cache_locked(const char* reason) {
    if (!g || !g->device || !g->pipeline_cache || g->pipeline_cache_path.empty()) return;
    std::lock_guard<std::mutex> plk(g->pipeline_mtx);
    size_t n = 0;
    if (vkGetPipelineCacheData(g->device, g->pipeline_cache, &n, nullptr) != VK_SUCCESS || n == 0) return;
    std::vector<char> data(n);
    if (vkGetPipelineCacheData(g->device, g->pipeline_cache, &n, data.data()) != VK_SUCCESS || n == 0) return;
    const std::string tmp = g->pipeline_cache_path + ".tmp";
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0660);
    if (fd < 0) return;
    size_t wrote = 0;
    while (wrote < n) {
        const ssize_t w = ::write(fd, data.data() + wrote, n - wrote);
        if (w <= 0) break;
        wrote += (size_t)w;
    }
    ::close(fd);
    if (wrote == n && ::rename(tmp.c_str(), g->pipeline_cache_path.c_str()) == 0) {
        static uint32_t s_flog = 0;
        if (s_flog++ < 4u || (s_flog % 10u) == 0u) {
            VKLOG("pipeline cache flushed (%s): %zu B -> %s", reason, n, g->pipeline_cache_path.c_str());
        }
        g->pipelines_since_flush = 0;
    } else {
        ::unlink(tmp.c_str());
    }
}

// ---------------------------------------------------------------------
// manifest.json tier scan (tiny, dependency-free)
bool read_text_file(const std::string& path, std::string& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    f.seekg(0, std::ios::end);
    auto n = f.tellg();
    if (n < 0 || n > (1 << 20)) return false;
    out.resize((size_t)n);
    f.seekg(0);
    f.read(&out[0], n);
    return static_cast<bool>(f);
}

bool json_string(const std::string& s, const char* key, std::string& out) {
    size_t p = s.find(key);
    if (p == std::string::npos) return false;
    p = s.find(':', p);
    if (p == std::string::npos) return false;
    p = s.find('"', p);
    if (p == std::string::npos) return false;
    size_t q = s.find('"', p + 1);
    if (q == std::string::npos) return false;
    out = s.substr(p + 1, q - p - 1);
    return true;
}

bool json_int(const std::string& s, const char* key, int& out) {
    size_t p = s.find(key);
    if (p == std::string::npos) return false;
    p = s.find(':', p);
    if (p == std::string::npos) return false;
    while (p < s.size() && !isdigit((unsigned char)s[p])) ++p;
    if (p >= s.size()) return false;
    out = std::atoi(s.c_str() + p);
    return true;
}

void load_manifest_tier() {
    if (!g) return;
    std::string s;
    const std::string path = std::string(asset_root()) + "manifest.json";
    if (read_text_file(path, s)) {
        std::string block;
        if (json_string(s, "\"astc_block\"", block)) {
            if (block == "4x4") g->tier.astc_block = 4;
            else if (block == "5x5") g->tier.astc_block = 5;
            else if (block == "6x6") g->tier.astc_block = 6;
            else if (block == "8x8") g->tier.astc_block = 8;
        }
        int sm = 0;
        if (json_int(s, "\"stripped_mips\"", sm)) g->tier.stripped_mips = sm;
        VKLOG("manifest tier: astc=%dx%d stripped_mips=%d",
              g->tier.astc_block, g->tier.astc_block, g->tier.stripped_mips);
    } else {
        g->tier.astc_block = (g->profile == kProfileA) ? 4 : 6;
        g->tier.stripped_mips = (g->profile == kProfileC) ? 2 : 1;
        VKLOG("manifest.json missing; profile defaults astc=%d stripped=%d",
              g->tier.astc_block, g->tier.stripped_mips);
    }
}

// ---------------------------------------------------------------------
// Swapchain / device creation
bool pick_surface_format(VkFormat& fmt) {
    uint32_t n = 0;
    vkGetPhysicalDeviceSurfaceFormatsKHR(g->physical, g->surface, &n, nullptr);
    if (n == 0) return false;
    std::vector<VkSurfaceFormatKHR> formats(n);
    vkGetPhysicalDeviceSurfaceFormatsKHR(g->physical, g->surface, &n, formats.data());
    fmt = formats[0].format;
    for (const auto& f : formats) {
        if ((f.format == VK_FORMAT_B8G8R8A8_UNORM || f.format == VK_FORMAT_R8G8B8A8_UNORM) &&
            f.colorSpace == VK_COLOR_SPACE_SRGB_NONLINEAR_KHR) { fmt = f.format; break; }
    }
    return true;
}

bool create_render_pass() {
    auto make_sc_rp = [&](VkAttachmentLoadOp load_op, VkImageLayout init_layout, VkRenderPass& out_rp) -> bool {
        VkAttachmentDescription color{};
        color.format = g->sc_format;
        color.samples = VK_SAMPLE_COUNT_1_BIT;
        color.loadOp = load_op;
        color.storeOp = VK_ATTACHMENT_STORE_OP_STORE;
        color.stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
        color.stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
        color.initialLayout = init_layout;
        color.finalLayout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;

        VkAttachmentReference color_ref{};
        color_ref.attachment = 0;
        color_ref.layout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;

        VkSubpassDescription subpass{};
        subpass.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS;
        subpass.colorAttachmentCount = 1;
        subpass.pColorAttachments = &color_ref;

        VkSubpassDependency dep{};
        dep.srcSubpass = VK_SUBPASS_EXTERNAL;
        dep.dstSubpass = 0;
        dep.srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
        dep.dstStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
        dep.srcAccessMask = (load_op == VK_ATTACHMENT_LOAD_OP_LOAD) ? VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT : 0;
        dep.dstAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;

        VkRenderPassCreateInfo rpci{};
        rpci.sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO;
        rpci.attachmentCount = 1;
        rpci.pAttachments = &color;
        rpci.subpassCount = 1;
        rpci.pSubpasses = &subpass;
        rpci.dependencyCount = 1;
        rpci.pDependencies = &dep;
        return ok(vkCreateRenderPass(g->device, &rpci, nullptr, &out_rp), "vkCreateRenderPass");
    };
    if (!make_sc_rp(VK_ATTACHMENT_LOAD_OP_CLEAR, VK_IMAGE_LAYOUT_UNDEFINED, g->render_pass)) return false;
    if (!make_sc_rp(VK_ATTACHMENT_LOAD_OP_LOAD, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL, g->sc_load_rp)) return false;
    VKLOG("classic VkRenderPass ready (Vulkan 1.1, fmt=%d, offscreen-capable) [REAL]", (int)g->sc_format);
    return true;
}

bool create_swapchain() {
    VkSurfaceCapabilitiesKHR caps{};
    if (!ok(vkGetPhysicalDeviceSurfaceCapabilitiesKHR(g->physical, g->surface, &caps), "surface caps"))
        return false;
    if (!pick_surface_format(g->sc_format)) return false;

    const int32_t nw = g->window ? ANativeWindow_getWidth(g->window) : 0;
    const int32_t nh = g->window ? ANativeWindow_getHeight(g->window) : 0;
    VkExtent2D ext = caps.currentExtent;
    if (ext.width == UINT32_MAX) {
        ext.width = std::max(caps.minImageExtent.width,
                             std::min(caps.maxImageExtent.width, (nw > 0 ? (uint32_t)nw : g->cfg->render_width)));
        ext.height = std::max(caps.minImageExtent.height,
                              std::min(caps.maxImageExtent.height, (nh > 0 ? (uint32_t)nh : g->cfg->render_height)));
    }
    g->extent = ext;

    const VkSurfaceTransformFlagBitsKHR pre_transform =
        (caps.supportedTransforms & VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR)
            ? VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR
            : caps.currentTransform;

    VKLOG("swapchain-caps: ANativeWindow=%dx%d curExt=%ux%u minExt=%ux%u maxExt=%ux%u curTrans=0x%x suppTrans=0x%x -> chosenExt=%ux%u preTrans=0x%x",
          nw, nh,
          caps.currentExtent.width, caps.currentExtent.height,
          caps.minImageExtent.width, caps.minImageExtent.height,
          caps.maxImageExtent.width, caps.maxImageExtent.height,
          (unsigned)caps.currentTransform, (unsigned)caps.supportedTransforms,
          ext.width, ext.height, (unsigned)pre_transform);

    VkSwapchainCreateInfoKHR ci{};
    ci.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR;
    ci.surface = g->surface;
    ci.minImageCount = std::max(2u, std::min(caps.minImageCount + 1, caps.maxImageCount ? caps.maxImageCount : 3u));
    ci.imageFormat = g->sc_format;
    ci.imageColorSpace = VK_COLOR_SPACE_SRGB_NONLINEAR_KHR;
    ci.imageExtent = ext;
    ci.imageArrayLayers = 1;
    ci.imageUsage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT;
    ci.imageSharingMode = VK_SHARING_MODE_EXCLUSIVE;
    ci.preTransform = pre_transform;
    ci.compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR;
    ci.presentMode = VK_PRESENT_MODE_FIFO_KHR;
    ci.clipped = VK_TRUE;

    if (!ok(vkCreateSwapchainKHR(g->device, &ci, nullptr, &g->swapchain), "vkCreateSwapchainKHR"))
        return false;

    uint32_t count = 0;
    vkGetSwapchainImagesKHR(g->device, g->swapchain, &count, nullptr);
    g->images.resize(count);
    vkGetSwapchainImagesKHR(g->device, g->swapchain, &count, g->images.data());

    g->views.resize(count, VK_NULL_HANDLE);
    for (uint32_t i = 0; i < count; ++i) {
        VkImageViewCreateInfo vi{};
        vi.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO;
        vi.image = g->images[i];
        vi.viewType = VK_IMAGE_VIEW_TYPE_2D;
        vi.format = g->sc_format;
        vi.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
        if (!ok(vkCreateImageView(g->device, &vi, nullptr, &g->views[i]), "vkCreateImageView"))
            return false;
    }
    if (!create_render_pass()) return false;
    g->framebuffers.resize(count, VK_NULL_HANDLE);
    for (uint32_t i = 0; i < count; ++i) {
        VkFramebufferCreateInfo fbi{};
        fbi.sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO;
        fbi.renderPass = g->render_pass;
        fbi.attachmentCount = 1;
        fbi.pAttachments = &g->views[i];
        fbi.width = ext.width;
        fbi.height = ext.height;
        fbi.layers = 1;
        if (!ok(vkCreateFramebuffer(g->device, &fbi, nullptr, &g->framebuffers[i]), "vkCreateFramebuffer"))
            return false;
    }
    VKLOG("swapchain: %ux%u, %u images, fmt=%d, %u framebuffers [REAL]",
          ext.width, ext.height, count, (int)g->sc_format, count);
    return true;
}

bool create_device_and_swapchain() {
    // Instance (strict Vulkan 1.1 core floor for stock Adreno + Mali drivers)
    VkApplicationInfo app{};
    app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app.pApplicationName = "ACOrigins";
    app.applicationVersion = VK_MAKE_VERSION(1, 0, 0);
    app.pEngineName = "AnvilNext2-VK";
    app.engineVersion = VK_MAKE_VERSION(1, 0, 0);
    app.apiVersion = VK_API_VERSION_1_1;

    const char* inst_ext[] = {
        VK_KHR_SURFACE_EXTENSION_NAME,
        VK_KHR_ANDROID_SURFACE_EXTENSION_NAME
    };
    VkInstanceCreateInfo ici{};
    ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pApplicationInfo = &app;
    ici.enabledExtensionCount = 2;
    ici.ppEnabledExtensionNames = inst_ext;
    if (!ok(vkCreateInstance(&ici, nullptr, &g->instance), "vkCreateInstance")) return false;

    VkAndroidSurfaceCreateInfoKHR sci{};
    sci.sType = VK_STRUCTURE_TYPE_ANDROID_SURFACE_CREATE_INFO_KHR;
    sci.window = g->window;
    if (!ok(vkCreateAndroidSurfaceKHR(g->instance, &sci, nullptr, &g->surface), "vkCreateAndroidSurfaceKHR"))
        return false;
    g->surface_window = g->window;

    uint32_t dev_count = 0;
    vkEnumeratePhysicalDevices(g->instance, &dev_count, nullptr);
    if (dev_count == 0) { VKERR("no Vulkan physical devices"); return false; }
    std::vector<VkPhysicalDevice> devs(dev_count);
    vkEnumeratePhysicalDevices(g->instance, &dev_count, devs.data());

    for (auto pd : devs) {
        uint32_t qn = 0;
        vkGetPhysicalDeviceQueueFamilyProperties(pd, &qn, nullptr);
        std::vector<VkQueueFamilyProperties> qs(qn);
        vkGetPhysicalDeviceQueueFamilyProperties(pd, &qn, qs.data());
        for (uint32_t i = 0; i < qn; ++i) {
            VkBool32 present = VK_FALSE;
            vkGetPhysicalDeviceSurfaceSupportKHR(pd, i, g->surface, &present);
            if ((qs[i].queueFlags & VK_QUEUE_GRAPHICS_BIT) && present) {
                g->physical = pd;
                g->queue_family = i;
                break;
            }
        }
        if (g->physical) break;
    }
    if (!g->physical) { VKERR("no graphics+present queue family"); return false; }

    VkPhysicalDeviceProperties props{};
    vkGetPhysicalDeviceProperties(g->physical, &props);
    vkGetPhysicalDeviceMemoryProperties(g->physical, &g->mem_props);
    g->vendor_id = props.vendorID;
    g->device_id = props.deviceID;
    g->driver_version = props.driverVersion;
    g->max_ubo_range = props.limits.maxUniformBufferRange ? props.limits.maxUniformBufferRange : 65536u;
    g->max_ssbo_range = props.limits.maxStorageBufferRange ? props.limits.maxStorageBufferRange : (128u << 20);
    g->max_texel_buf_elems = props.limits.maxTexelBufferElements ? props.limits.maxTexelBufferElements : 65536u;
    g->min_tb_align = std::max<uint64_t>(1ull, (uint64_t)props.limits.minTexelBufferOffsetAlignment);
    g->min_ssbo_align = std::max<uint64_t>(1ull, (uint64_t)props.limits.minStorageBufferOffsetAlignment);
    VKLOG("GPU: %s (vendor=%04x device=%04x driver=%08x API %u.%u.%u, floor=1.1, maxUBO=%u maxSSBO=%u maxTBE=%u minTBAlign=%llu minSSBOAlign=%llu)",
          props.deviceName, props.vendorID, props.deviceID, props.driverVersion,
          VK_VERSION_MAJOR(props.apiVersion), VK_VERSION_MINOR(props.apiVersion),
          VK_VERSION_PATCH(props.apiVersion), g->max_ubo_range, g->max_ssbo_range,
          g->max_texel_buf_elems, (unsigned long long)g->min_tb_align, (unsigned long long)g->min_ssbo_align);

    VkPhysicalDeviceFeatures supported{};
    vkGetPhysicalDeviceFeatures(g->physical, &supported);
    VkPhysicalDeviceFeatures enabled{};
    if (supported.samplerAnisotropy) enabled.samplerAnisotropy = VK_TRUE;
    if (supported.fillModeNonSolid) enabled.fillModeNonSolid = VK_TRUE;
    if (supported.depthClamp) enabled.depthClamp = VK_TRUE;
    if (supported.depthBiasClamp) enabled.depthBiasClamp = VK_TRUE;
    if (supported.independentBlend) enabled.independentBlend = VK_TRUE;
    if (supported.imageCubeArray) enabled.imageCubeArray = VK_TRUE;
    if (supported.fragmentStoresAndAtomics) enabled.fragmentStoresAndAtomics = VK_TRUE;
    if (supported.shaderImageGatherExtended) enabled.shaderImageGatherExtended = VK_TRUE;
    if (supported.textureCompressionBC) enabled.textureCompressionBC = VK_TRUE;
    if (supported.shaderStorageImageWriteWithoutFormat) enabled.shaderStorageImageWriteWithoutFormat = VK_TRUE;
    if (supported.shaderStorageImageReadWithoutFormat) enabled.shaderStorageImageReadWithoutFormat = VK_TRUE;
    if (supported.geometryShader) enabled.geometryShader = VK_TRUE;
    if (supported.tessellationShader) enabled.tessellationShader = VK_TRUE;
    if (supported.dualSrcBlend) enabled.dualSrcBlend = VK_TRUE;
    g->has_tex_bc = (supported.textureCompressionBC == VK_TRUE);
    g->has_ind_blend = (enabled.independentBlend == VK_TRUE);
    g->has_cube_array = (enabled.imageCubeArray == VK_TRUE);
    g->has_si_write_wo_fmt = (enabled.shaderStorageImageWriteWithoutFormat == VK_TRUE);
    g->has_si_read_wo_fmt = (enabled.shaderStorageImageReadWithoutFormat == VK_TRUE);
    g->has_dual_src_blend = (enabled.dualSrcBlend == VK_TRUE);
    VKLOG("features: aniso=%d nonSolid=%d depthClamp=%d dbClamp=%d indBl=%d cubeArr=%d fStore=%d gather=%d texBC=%d texASTC=%d siWwo=%d siRwo=%d geom=%d tess=%d dualSrc=%d",
          (int)enabled.samplerAnisotropy, (int)enabled.fillModeNonSolid,
          (int)enabled.depthClamp, (int)enabled.depthBiasClamp,
          (int)enabled.independentBlend, (int)enabled.imageCubeArray,
          (int)enabled.fragmentStoresAndAtomics, (int)enabled.shaderImageGatherExtended,
          (int)supported.textureCompressionBC, (int)supported.textureCompressionASTC_LDR,
          (int)g->has_si_write_wo_fmt, (int)g->has_si_read_wo_fmt,
          (int)supported.geometryShader, (int)supported.tessellationShader,
          (int)g->has_dual_src_blend);

    auto probe_fmt = [&](VkFormat f) -> VkFormatFeatureFlags {
        VkFormatProperties fp{};
        vkGetPhysicalDeviceFormatProperties(g->physical, f, &fp);
        return fp.optimalTilingFeatures;
    };
    const VkFormatFeatureFlags f_bc6h = probe_fmt(VK_FORMAT_BC6H_UFLOAT_BLOCK);
    const VkFormatFeatureFlags f_bc1 = probe_fmt(VK_FORMAT_BC1_RGB_UNORM_BLOCK);
    const VkFormatFeatureFlags f_bc3 = probe_fmt(VK_FORMAT_BC3_UNORM_BLOCK);
    const VkFormatFeatureFlags f_bc7 = probe_fmt(VK_FORMAT_BC7_UNORM_BLOCK);
    const VkFormatFeatureFlags f_astc = probe_fmt(VK_FORMAT_ASTC_4x4_UNORM_BLOCK);
    g->has_bc6h_uf16 = (f_bc6h & VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT) != 0;
    g->has_astc_4x4 = (f_astc & VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT) != 0;
    VKLOG("fmt-probe: BC6H_UF16=0x%x(ok=%d) BC1=0x%x BC3=0x%x BC7=0x%x ASTC_4x4=0x%x(ok=%d)",
          f_bc6h, (int)g->has_bc6h_uf16, f_bc1, f_bc3, f_bc7, f_astc, (int)g->has_astc_4x4);

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci{};
    qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
    qci.queueFamilyIndex = g->queue_family;
    qci.queueCount = 1;
    qci.pQueuePriorities = &prio;

    const char* dev_ext[] = {VK_KHR_SWAPCHAIN_EXTENSION_NAME};
    VkPhysicalDeviceShaderDrawParametersFeatures draw_params{VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_DRAW_PARAMETERS_FEATURES};
    VkPhysicalDeviceFeatures2 feats2{VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2};
    feats2.pNext = &draw_params;
    vkGetPhysicalDeviceFeatures2(g->physical, &feats2);
    g->has_draw_params = (draw_params.shaderDrawParameters == VK_TRUE);
    VKLOG("shaderDrawParameters=%d (needed for BaseVertex in VS)", (int)g->has_draw_params);

    VkDeviceCreateInfo dci{};
    dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
    if (g->has_draw_params) {
        draw_params.pNext = nullptr;
        dci.pNext = &draw_params;
    }
    dci.queueCreateInfoCount = 1;
    dci.pQueueCreateInfos = &qci;
    dci.enabledExtensionCount = 1;
    dci.ppEnabledExtensionNames = dev_ext;
    dci.pEnabledFeatures = &enabled;
    if (!ok(vkCreateDevice(g->physical, &dci, nullptr, &g->device), "vkCreateDevice")) return false;

    vkGetDeviceQueue(g->device, g->queue_family, 0, &g->queue);

    if (!create_swapchain()) return false;

    VkCommandPoolCreateInfo pci{};
    pci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
    pci.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
    pci.queueFamilyIndex = g->queue_family;
    if (!ok(vkCreateCommandPool(g->device, &pci, nullptr, &g->primary_pool), "vkCreateCommandPool"))
        return false;

    VkCommandBufferAllocateInfo cai{};
    cai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    cai.commandPool = g->primary_pool;
    cai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    cai.commandBufferCount = VkState::kFrames;
    if (!ok(vkAllocateCommandBuffers(g->device, &cai, g->frame_cmd), "alloc frame cmds")) return false;

    VkSemaphoreCreateInfo sem{};
    sem.sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO;
    VkFenceCreateInfo fen{};
    fen.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
    fen.flags = VK_FENCE_CREATE_SIGNALED_BIT;
    for (uint32_t i = 0; i < VkState::kFrames; ++i) {
        vkCreateSemaphore(g->device, &sem, nullptr, &g->image_available[i]);
        vkCreateSemaphore(g->device, &sem, nullptr, &g->render_finished[i]);
        vkCreateFence(g->device, &fen, nullptr, &g->in_flight[i]);
    }

    // Pipeline cache keyed by vendorID, deviceID, driverVersion, and pipelineCacheUUID
    char uuid_hex[33] = {};
    for (int i = 0; i < 16; ++i)
        std::snprintf(uuid_hex + i * 2, 3, "%02x", props.pipelineCacheUUID[i]);
    char cache_key[96] = {};
    std::snprintf(cache_key, sizeof(cache_key), "%04x_%04x_%08x_%s.bin",
                  props.vendorID, props.deviceID, props.driverVersion, uuid_hex);
    const std::string cache_dir = std::string(asset_root()) + "shader_cache";
    mkdir(cache_dir.c_str(), 0770);
    g->pipeline_cache_path = cache_dir + "/" + cache_key;

    std::vector<char> cache_data;
    {
        std::ifstream f(g->pipeline_cache_path, std::ios::binary);
        if (f) {
            f.seekg(0, std::ios::end);
            auto n = f.tellg();
            if (n > 0 && n < (64 << 20)) {
                cache_data.resize((size_t)n);
                f.seekg(0);
                f.read(cache_data.data(), n);
            }
        }
    }
    VkPipelineCacheCreateInfo pcci{};
    pcci.sType = VK_STRUCTURE_TYPE_PIPELINE_CACHE_CREATE_INFO;
    pcci.initialDataSize = cache_data.size();
    pcci.pInitialData = cache_data.empty() ? nullptr : cache_data.data();
    if (!ok(vkCreatePipelineCache(g->device, &pcci, nullptr, &g->pipeline_cache), "vkCreatePipelineCache")) {
        pcci.initialDataSize = 0;
        pcci.pInitialData = nullptr;
        ok(vkCreatePipelineCache(g->device, &pcci, nullptr, &g->pipeline_cache), "vkCreatePipelineCache(empty)");
    }
    VKLOG("pipeline cache: %s (%zu bytes prebaked)", g->pipeline_cache_path.c_str(), cache_data.size());

    // Dummy 1x1 zero RGBA8 image/view/sampler + 256B zero buffer (no VK_EXT_robustness2 needed).
    {
        VkImageCreateInfo ici{};
        ici.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
        ici.imageType = VK_IMAGE_TYPE_2D;
        ici.format = VK_FORMAT_R8G8B8A8_UNORM;
        ici.extent = {1, 1, 1};
        ici.mipLevels = 1;
        ici.arrayLayers = 1;
        ici.samples = VK_SAMPLE_COUNT_1_BIT;
        ici.tiling = VK_IMAGE_TILING_OPTIMAL;
        ici.usage = VK_IMAGE_USAGE_SAMPLED_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT;
        ici.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
        if (ok(vkCreateImage(g->device, &ici, nullptr, &g->dummy_image), "dummy image")) {
            VkMemoryRequirements req{};
            vkGetImageMemoryRequirements(g->device, g->dummy_image, &req);
            VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
            mai.allocationSize = req.size;
            mai.memoryTypeIndex = mem_type(req.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
            if (mai.memoryTypeIndex != UINT32_MAX &&
                ok(vkAllocateMemory(g->device, &mai, nullptr, &g->dummy_image_mem), "dummy img mem")) {
                vkBindImageMemory(g->device, g->dummy_image, g->dummy_image_mem, 0);
                one_shot("dummy_init", [&](VkCommandBuffer cmd) {
                    image_barrier(cmd, g->dummy_image,
                                  VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                                  VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT,
                                  0, VK_ACCESS_TRANSFER_WRITE_BIT);
                    VkClearColorValue z{{0.0f, 0.0f, 0.0f, 1.0f}};
                    VkImageSubresourceRange rng{VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
                    vkCmdClearColorImage(cmd, g->dummy_image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &z, 1, &rng);
                    image_barrier(cmd, g->dummy_image,
                                  VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
                                  VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT,
                                  VK_ACCESS_TRANSFER_WRITE_BIT, VK_ACCESS_SHADER_READ_BIT);
                });
                VkImageViewCreateInfo vi{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};
                vi.image = g->dummy_image;
                vi.viewType = VK_IMAGE_VIEW_TYPE_2D;
                vi.format = VK_FORMAT_R8G8B8A8_UNORM;
                vi.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
                ok(vkCreateImageView(g->device, &vi, nullptr, &g->dummy_image_view), "dummy img view");
                vi.viewType = VK_IMAGE_VIEW_TYPE_2D_ARRAY;
                ok(vkCreateImageView(g->device, &vi, nullptr, &g->dummy_2d_arr_view), "dummy 2d arr view");
            }
        }
        // Dummy 1x1x1 3D RGBA8 image/view (cleared 0,0,0,1 -> SHADER_READ_ONLY_OPTIMAL)
        {
            VkImageCreateInfo ici3{VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO};
            ici3.imageType = VK_IMAGE_TYPE_3D;
            ici3.format = VK_FORMAT_R8G8B8A8_UNORM;
            ici3.extent = {1, 1, 1};
            ici3.mipLevels = 1;
            ici3.arrayLayers = 1;
            ici3.samples = VK_SAMPLE_COUNT_1_BIT;
            ici3.tiling = VK_IMAGE_TILING_OPTIMAL;
            ici3.usage = VK_IMAGE_USAGE_SAMPLED_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT;
            ici3.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
            if (ok(vkCreateImage(g->device, &ici3, nullptr, &g->dummy_3d_image), "dummy 3d image")) {
                VkMemoryRequirements req{};
                vkGetImageMemoryRequirements(g->device, g->dummy_3d_image, &req);
                VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
                mai.allocationSize = req.size;
                mai.memoryTypeIndex = mem_type(req.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
                if (mai.memoryTypeIndex != UINT32_MAX &&
                    ok(vkAllocateMemory(g->device, &mai, nullptr, &g->dummy_3d_image_mem), "dummy 3d mem")) {
                    vkBindImageMemory(g->device, g->dummy_3d_image, g->dummy_3d_image_mem, 0);
                    one_shot("dummy_3d_init", [&](VkCommandBuffer cmd) {
                        image_barrier(cmd, g->dummy_3d_image,
                                      VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                                      VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT,
                                      0, VK_ACCESS_TRANSFER_WRITE_BIT);
                        VkClearColorValue z{{0.0f, 0.0f, 0.0f, 1.0f}};
                        VkImageSubresourceRange rng{VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
                        vkCmdClearColorImage(cmd, g->dummy_3d_image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &z, 1, &rng);
                        image_barrier(cmd, g->dummy_3d_image,
                                      VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
                                      VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                                      VK_ACCESS_TRANSFER_WRITE_BIT, VK_ACCESS_SHADER_READ_BIT);
                    });
                    VkImageViewCreateInfo vi{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};
                    vi.image = g->dummy_3d_image;
                    vi.viewType = VK_IMAGE_VIEW_TYPE_3D;
                    vi.format = VK_FORMAT_R8G8B8A8_UNORM;
                    vi.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
                    ok(vkCreateImageView(g->device, &vi, nullptr, &g->dummy_3d_view), "dummy 3d view");
                }
            }
        }
        // Dummy 1x1x6 Cube / CubeArray RGBA8 image/views (cleared 0,0,0,1 -> SHADER_READ_ONLY_OPTIMAL)
        {
            VkImageCreateInfo icic{VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO};
            icic.flags = VK_IMAGE_CREATE_CUBE_COMPATIBLE_BIT;
            icic.imageType = VK_IMAGE_TYPE_2D;
            icic.format = VK_FORMAT_R8G8B8A8_UNORM;
            icic.extent = {1, 1, 1};
            icic.mipLevels = 1;
            icic.arrayLayers = 6;
            icic.samples = VK_SAMPLE_COUNT_1_BIT;
            icic.tiling = VK_IMAGE_TILING_OPTIMAL;
            icic.usage = VK_IMAGE_USAGE_SAMPLED_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT;
            icic.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
            if (ok(vkCreateImage(g->device, &icic, nullptr, &g->dummy_cube_image), "dummy cube image")) {
                VkMemoryRequirements req{};
                vkGetImageMemoryRequirements(g->device, g->dummy_cube_image, &req);
                VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
                mai.allocationSize = req.size;
                mai.memoryTypeIndex = mem_type(req.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
                if (mai.memoryTypeIndex != UINT32_MAX &&
                    ok(vkAllocateMemory(g->device, &mai, nullptr, &g->dummy_cube_image_mem), "dummy cube mem")) {
                    vkBindImageMemory(g->device, g->dummy_cube_image, g->dummy_cube_image_mem, 0);
                    one_shot("dummy_cube_init", [&](VkCommandBuffer cmd) {
                        VkImageSubresourceRange rng{VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 6};
                        VkImageMemoryBarrier b{VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER};
                        b.srcAccessMask = 0; b.dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
                        b.oldLayout = VK_IMAGE_LAYOUT_UNDEFINED; b.newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
                        b.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED; b.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
                        b.image = g->dummy_cube_image; b.subresourceRange = rng;
                        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, nullptr, 0, nullptr, 1, &b);
                        VkClearColorValue z{{0.0f, 0.0f, 0.0f, 1.0f}};
                        vkCmdClearColorImage(cmd, g->dummy_cube_image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &z, 1, &rng);
                        b.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT; b.dstAccessMask = VK_ACCESS_SHADER_READ_BIT;
                        b.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL; b.newLayout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
                        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, 0, 0, nullptr, 0, nullptr, 1, &b);
                    });
                    VkImageViewCreateInfo vi{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};
                    vi.image = g->dummy_cube_image;
                    vi.viewType = VK_IMAGE_VIEW_TYPE_CUBE;
                    vi.format = VK_FORMAT_R8G8B8A8_UNORM;
                    vi.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 6};
                    ok(vkCreateImageView(g->device, &vi, nullptr, &g->dummy_cube_view), "dummy cube view");
                    if (g->has_cube_array) {
                        vi.viewType = VK_IMAGE_VIEW_TYPE_CUBE_ARRAY;
                        ok(vkCreateImageView(g->device, &vi, nullptr, &g->dummy_cube_arr_view), "dummy cube arr view");
                    }
                }
            }
        }
        // Dummy 1x1x1 3D storage image (GENERAL layout)
        {
            VkImageCreateInfo sici3{VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO};
            sici3.imageType = VK_IMAGE_TYPE_3D;
            sici3.format = VK_FORMAT_R8G8B8A8_UNORM;
            sici3.extent = {1, 1, 1};
            sici3.mipLevels = 1;
            sici3.arrayLayers = 1;
            sici3.samples = VK_SAMPLE_COUNT_1_BIT;
            sici3.tiling = VK_IMAGE_TILING_OPTIMAL;
            sici3.usage = VK_IMAGE_USAGE_STORAGE_BIT | VK_IMAGE_USAGE_SAMPLED_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT;
            sici3.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
            if (ok(vkCreateImage(g->device, &sici3, nullptr, &g->dummy_storage_3d_image), "dummy storage 3d img")) {
                VkMemoryRequirements req{};
                vkGetImageMemoryRequirements(g->device, g->dummy_storage_3d_image, &req);
                VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
                mai.allocationSize = req.size;
                mai.memoryTypeIndex = mem_type(req.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
                if (mai.memoryTypeIndex != UINT32_MAX &&
                    ok(vkAllocateMemory(g->device, &mai, nullptr, &g->dummy_storage_3d_image_mem), "dummy simg3d mem")) {
                    vkBindImageMemory(g->device, g->dummy_storage_3d_image, g->dummy_storage_3d_image_mem, 0);
                    one_shot("dummy_storage_3d_init", [&](VkCommandBuffer cmd) {
                        image_barrier(cmd, g->dummy_storage_3d_image,
                                      VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_GENERAL,
                                      VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                                      0, VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT);
                    });
                    VkImageViewCreateInfo vi{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};
                    vi.image = g->dummy_storage_3d_image;
                    vi.viewType = VK_IMAGE_VIEW_TYPE_3D;
                    vi.format = VK_FORMAT_R8G8B8A8_UNORM;
                    vi.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
                    ok(vkCreateImageView(g->device, &vi, nullptr, &g->dummy_storage_3d_view), "dummy simg3d view");
                }
            }
        }
        // Dummy 1x1 storage image (GENERAL layout) so STORAGE_IMAGE bindings are never unwritten.
        {
            VkImageCreateInfo sici{VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO};
            sici.imageType = VK_IMAGE_TYPE_2D;
            sici.format = VK_FORMAT_R8G8B8A8_UNORM;
            sici.extent = {1, 1, 1};
            sici.mipLevels = 1;
            sici.arrayLayers = 1;
            sici.samples = VK_SAMPLE_COUNT_1_BIT;
            sici.tiling = VK_IMAGE_TILING_OPTIMAL;
            sici.usage = VK_IMAGE_USAGE_STORAGE_BIT | VK_IMAGE_USAGE_SAMPLED_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT;
            sici.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
            if (ok(vkCreateImage(g->device, &sici, nullptr, &g->dummy_storage_image), "dummy storage img")) {
                VkMemoryRequirements req{};
                vkGetImageMemoryRequirements(g->device, g->dummy_storage_image, &req);
                VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
                mai.allocationSize = req.size;
                mai.memoryTypeIndex = mem_type(req.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
                if (mai.memoryTypeIndex != UINT32_MAX &&
                    ok(vkAllocateMemory(g->device, &mai, nullptr, &g->dummy_storage_image_mem), "dummy simg mem")) {
                    vkBindImageMemory(g->device, g->dummy_storage_image, g->dummy_storage_image_mem, 0);
                    one_shot("dummy_storage_init", [&](VkCommandBuffer cmd) {
                        image_barrier(cmd, g->dummy_storage_image,
                                      VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_GENERAL,
                                      VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                                      0, VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT);
                    });
                    VkImageViewCreateInfo vi{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};
                    vi.image = g->dummy_storage_image;
                    vi.viewType = VK_IMAGE_VIEW_TYPE_2D;
                    vi.format = VK_FORMAT_R8G8B8A8_UNORM;
                    vi.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
                    ok(vkCreateImageView(g->device, &vi, nullptr, &g->dummy_storage_image_view), "dummy simg view");
                }
            }
        }
        VkSamplerCreateInfo sci{VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO};
        sci.magFilter = VK_FILTER_NEAREST;
        sci.minFilter = VK_FILTER_NEAREST;
        sci.addressModeU = sci.addressModeV = sci.addressModeW = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
        ok(vkCreateSampler(g->device, &sci, nullptr, &g->dummy_sampler), "dummy sampler");

        VkBufferCreateInfo bci{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO};
        bci.size = 256;
        bci.usage = VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT | VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
                    VK_BUFFER_USAGE_UNIFORM_TEXEL_BUFFER_BIT | VK_BUFFER_USAGE_STORAGE_TEXEL_BUFFER_BIT |
                    VK_BUFFER_USAGE_VERTEX_BUFFER_BIT | VK_BUFFER_USAGE_INDEX_BUFFER_BIT |
                    VK_BUFFER_USAGE_TRANSFER_DST_BIT;
        if (ok(vkCreateBuffer(g->device, &bci, nullptr, &g->dummy_buffer), "dummy buffer")) {
            VkMemoryRequirements req{};
            vkGetBufferMemoryRequirements(g->device, g->dummy_buffer, &req);
            VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
            mai.allocationSize = req.size;
            mai.memoryTypeIndex = mem_type(req.memoryTypeBits,
                                           VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                           VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
            if (mai.memoryTypeIndex != UINT32_MAX &&
                ok(vkAllocateMemory(g->device, &mai, nullptr, &g->dummy_buffer_mem), "dummy buf mem") &&
                ok(vkBindBufferMemory(g->device, g->dummy_buffer, g->dummy_buffer_mem, 0), "dummy buf bind")) {
                void* p = nullptr;
                if (vkMapMemory(g->device, g->dummy_buffer_mem, 0, VK_WHOLE_SIZE, 0, &p) == VK_SUCCESS) {
                    std::memset(p, 0, 256);
                    vkUnmapMemory(g->device, g->dummy_buffer_mem);
                }
                const VkFormat cands[] = {
                    VK_FORMAT_R32G32B32A32_SFLOAT, VK_FORMAT_R32_SFLOAT,
                    VK_FORMAT_R32_UINT, VK_FORMAT_R8G8B8A8_UNORM
                };
                for (VkFormat f : cands) {
                    VkFormatProperties fp{};
                    vkGetPhysicalDeviceFormatProperties(g->physical, f, &fp);
                    if ((fp.bufferFeatures & VK_FORMAT_FEATURE_UNIFORM_TEXEL_BUFFER_BIT) &&
                        (fp.bufferFeatures & VK_FORMAT_FEATURE_STORAGE_TEXEL_BUFFER_BIT)) {
                        VkBufferViewCreateInfo bvci{VK_STRUCTURE_TYPE_BUFFER_VIEW_CREATE_INFO};
                        bvci.buffer = g->dummy_buffer;
                        bvci.format = f;
                        bvci.offset = 0;
                        bvci.range = VK_WHOLE_SIZE;
                        if (ok(vkCreateBufferView(g->device, &bvci, nullptr, &g->dummy_texel_buf_view), "dummy texel view"))
                            break;
                    }
                }
            }
        }
        // Per-frame dynamic snapshot ring for in-order Map(WRITE_DISCARD) & UpdateSubresource(Buffer).
        {
            VkBufferCreateInfo dci{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO};
            dci.size = VkState::kDynBufSize;
            dci.usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT;
            if (ok(vkCreateBuffer(g->device, &dci, nullptr, &g->dyn_buf), "dyn_buf create")) {
                VkMemoryRequirements req{};
                vkGetBufferMemoryRequirements(g->device, g->dyn_buf, &req);
                VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
                mai.allocationSize = req.size;
                mai.memoryTypeIndex = mem_type(req.memoryTypeBits,
                                               VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                               VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
                if (mai.memoryTypeIndex != UINT32_MAX &&
                    ok(vkAllocateMemory(g->device, &mai, nullptr, &g->dyn_buf_mem), "dyn_buf mem") &&
                    ok(vkBindBufferMemory(g->device, g->dyn_buf, g->dyn_buf_mem, 0), "dyn_buf bind")) {
                    void* dp = nullptr;
                    if (ok(vkMapMemory(g->device, g->dyn_buf_mem, 0, VK_WHOLE_SIZE, 0, &dp), "dyn_buf map")) {
                        g->dyn_mapped = static_cast<uint8_t*>(dp);
                    }
                }
                if (!g->dyn_mapped) {
                    if (g->dyn_buf) { vkDestroyBuffer(g->device, g->dyn_buf, nullptr); g->dyn_buf = VK_NULL_HANDLE; }
                    if (g->dyn_buf_mem) { vkFreeMemory(g->device, g->dyn_buf_mem, nullptr); g->dyn_buf_mem = VK_NULL_HANDLE; }
                }
            }
        }
        VKLOG("dummy fallback resources ready (img=%d view=%d 2da=%d 3d=%d cube=%d cuba=%d simg=%d simg3d=%d samp=%d buf=%d tview=%d) [REAL]",
              g->dummy_image != VK_NULL_HANDLE, g->dummy_image_view != VK_NULL_HANDLE,
              g->dummy_2d_arr_view != VK_NULL_HANDLE, g->dummy_3d_view != VK_NULL_HANDLE,
              g->dummy_cube_view != VK_NULL_HANDLE, g->dummy_cube_arr_view != VK_NULL_HANDLE,
              g->dummy_storage_image_view != VK_NULL_HANDLE, g->dummy_storage_3d_view != VK_NULL_HANDLE,
              g->dummy_sampler != VK_NULL_HANDLE, g->dummy_buffer != VK_NULL_HANDLE,
              g->dummy_texel_buf_view != VK_NULL_HANDLE);
    }

    // Per-frame + one-shot descriptor pools (reset safely after fence/idle wait).
    {
        VkDescriptorPoolSize sizes[] = {
            {VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, 4096},
            {VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 4096},
            {VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE, 8192},
            {VK_DESCRIPTOR_TYPE_SAMPLER, 4096},
            {VK_DESCRIPTOR_TYPE_STORAGE_IMAGE, 1024},
            {VK_DESCRIPTOR_TYPE_UNIFORM_TEXEL_BUFFER, 512},
            {VK_DESCRIPTOR_TYPE_STORAGE_TEXEL_BUFFER, 256},
        };
        VkDescriptorPoolCreateInfo dpci{VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO};
        dpci.maxSets = 2048;
        dpci.poolSizeCount = (uint32_t)(sizeof(sizes) / sizeof(sizes[0]));
        dpci.pPoolSizes = sizes;
        for (uint32_t i = 0; i < VkState::kFrames; ++i) {
            ok(vkCreateDescriptorPool(g->device, &dpci, nullptr, &g->desc_pool[i]), "desc pool");
        }
        ok(vkCreateDescriptorPool(g->device, &dpci, nullptr, &g->oneshot_desc_pool), "oneshot desc pool");
    }

    g->initialized = true;
    return true;
}

void destroy_state() {
    if (!g) return;
    if (g->device) vkDeviceWaitIdle(g->device);

    if (g->device) {
        for (auto& kv : g->textures) {
            if (kv.second.srv_view) vkDestroyImageView(g->device, kv.second.srv_view, nullptr);
            if (kv.second.srv_view_2d_arr) vkDestroyImageView(g->device, kv.second.srv_view_2d_arr, nullptr);
            if (kv.second.srv_view_cube) vkDestroyImageView(g->device, kv.second.srv_view_cube, nullptr);
            if (kv.second.srv_view_cube_arr) vkDestroyImageView(g->device, kv.second.srv_view_cube_arr, nullptr);
            if (kv.second.srv_view_stencil) vkDestroyImageView(g->device, kv.second.srv_view_stencil, nullptr);
            if (kv.second.srv_view_a8) vkDestroyImageView(g->device, kv.second.srv_view_a8, nullptr);
            if (kv.second.rtv_view) vkDestroyImageView(g->device, kv.second.rtv_view, nullptr);
            if (kv.second.dsv_view) vkDestroyImageView(g->device, kv.second.dsv_view, nullptr);
            if (kv.second.uav_view) vkDestroyImageView(g->device, kv.second.uav_view, nullptr);
            for (auto& sv : kv.second.sub_views) if (sv.second) vkDestroyImageView(g->device, sv.second, nullptr);
            kv.second.sub_views.clear();
            if (!kv.second.swapchain_owned) {
                if (kv.second.image) vkDestroyImage(g->device, kv.second.image, nullptr);
                if (kv.second.memory) vkFreeMemory(g->device, kv.second.memory, nullptr);
            }
        }
        g->textures.clear();
        for (auto& kv : g->buffers) {
            for (auto& tv : kv.second.texel_views) if (tv.second) vkDestroyBufferView(g->device, tv.second, nullptr);
            kv.second.texel_views.clear();
            if (kv.second.buffer) vkDestroyBuffer(g->device, kv.second.buffer, nullptr);
            if (kv.second.memory) vkFreeMemory(g->device, kv.second.memory, nullptr);
        }
        g->buffers.clear();
        g->shaders.clear();
        g->obj_refcnt.clear();
        g->retired_handles.clear();
        if (g->spak_fd >= 0) { ::close(g->spak_fd); g->spak_fd = -1; }
        g->spak_entries.clear();

        if (g->pipeline_cache) {
            flush_pipeline_cache_locked("shutdown");
            vkDestroyPipelineCache(g->device, g->pipeline_cache, nullptr);
        }
        for (auto& kv : g->gfx_pipe_cache) if (kv.second) vkDestroyPipeline(g->device, kv.second, nullptr);
        g->gfx_pipe_cache.clear();
        for (auto& kv : g->cs_pipe_cache) if (kv.second) vkDestroyPipeline(g->device, kv.second, nullptr);
        g->cs_pipe_cache.clear();
        for (auto& kv : g->pl_cache) if (kv.second) vkDestroyPipelineLayout(g->device, kv.second, nullptr);
        g->pl_cache.clear();
        for (auto& kv : g->dsl_cache) if (kv.second) vkDestroyDescriptorSetLayout(g->device, kv.second, nullptr);
        g->dsl_cache.clear();
        for (auto& kv : g->samplers) if (kv.second.sampler) vkDestroySampler(g->device, kv.second.sampler, nullptr);
        g->samplers.clear();
        g->blend_states.clear();
        g->rs_states.clear();
        g->ds_states.clear();
        for (uint32_t i = 0; i < VkState::kFrames; ++i) {
            if (g->desc_pool[i]) vkDestroyDescriptorPool(g->device, g->desc_pool[i], nullptr);
            if (g->image_available[i]) vkDestroySemaphore(g->device, g->image_available[i], nullptr);
            if (g->render_finished[i]) vkDestroySemaphore(g->device, g->render_finished[i], nullptr);
            if (g->in_flight[i]) vkDestroyFence(g->device, g->in_flight[i], nullptr);
        }
        if (g->oneshot_desc_pool) vkDestroyDescriptorPool(g->device, g->oneshot_desc_pool, nullptr);
        if (g->dummy_texel_buf_view) vkDestroyBufferView(g->device, g->dummy_texel_buf_view, nullptr);
        if (g->dummy_buffer) vkDestroyBuffer(g->device, g->dummy_buffer, nullptr);
        if (g->dummy_buffer_mem) vkFreeMemory(g->device, g->dummy_buffer_mem, nullptr);
        if (g->dyn_buf_mem && g->dyn_mapped) { vkUnmapMemory(g->device, g->dyn_buf_mem); g->dyn_mapped = nullptr; }
        if (g->dyn_buf) { vkDestroyBuffer(g->device, g->dyn_buf, nullptr); g->dyn_buf = VK_NULL_HANDLE; }
        if (g->dyn_buf_mem) { vkFreeMemory(g->device, g->dyn_buf_mem, nullptr); g->dyn_buf_mem = VK_NULL_HANDLE; }
        for (auto& ov : g->dyn_overflow) {
            if (ov.mem && ov.mapped) vkUnmapMemory(g->device, ov.mem);
            if (ov.buf) vkDestroyBuffer(g->device, ov.buf, nullptr);
            if (ov.mem) vkFreeMemory(g->device, ov.mem, nullptr);
        }
        g->dyn_overflow.clear();
        g->pending_map_snaps.clear();
        g->snap_pool.clear();
        g->deferred_snaps.clear();
        if (g->dummy_sampler) vkDestroySampler(g->device, g->dummy_sampler, nullptr);
        if (g->dummy_storage_3d_view) vkDestroyImageView(g->device, g->dummy_storage_3d_view, nullptr);
        if (g->dummy_storage_3d_image) vkDestroyImage(g->device, g->dummy_storage_3d_image, nullptr);
        if (g->dummy_storage_3d_image_mem) vkFreeMemory(g->device, g->dummy_storage_3d_image_mem, nullptr);
        if (g->dummy_storage_image_view) vkDestroyImageView(g->device, g->dummy_storage_image_view, nullptr);
        if (g->dummy_storage_image) vkDestroyImage(g->device, g->dummy_storage_image, nullptr);
        if (g->dummy_storage_image_mem) vkFreeMemory(g->device, g->dummy_storage_image_mem, nullptr);
        if (g->dummy_cube_arr_view) vkDestroyImageView(g->device, g->dummy_cube_arr_view, nullptr);
        if (g->dummy_cube_view) vkDestroyImageView(g->device, g->dummy_cube_view, nullptr);
        if (g->dummy_cube_image) vkDestroyImage(g->device, g->dummy_cube_image, nullptr);
        if (g->dummy_cube_image_mem) vkFreeMemory(g->device, g->dummy_cube_image_mem, nullptr);
        if (g->dummy_3d_view) vkDestroyImageView(g->device, g->dummy_3d_view, nullptr);
        if (g->dummy_3d_image) vkDestroyImage(g->device, g->dummy_3d_image, nullptr);
        if (g->dummy_3d_image_mem) vkFreeMemory(g->device, g->dummy_3d_image_mem, nullptr);
        if (g->dummy_2d_arr_view) vkDestroyImageView(g->device, g->dummy_2d_arr_view, nullptr);
        if (g->dummy_image_view) vkDestroyImageView(g->device, g->dummy_image_view, nullptr);
        if (g->dummy_image) vkDestroyImage(g->device, g->dummy_image, nullptr);
        if (g->dummy_image_mem) vkFreeMemory(g->device, g->dummy_image_mem, nullptr);
        g->rtvs.clear();
        g->dsvs.clear();
        g->srvs.clear();
        g->uavs.clear();
        g->input_layouts.clear();
        g->ctx_states.clear();
        g->cmd_lists.clear();
        g->cmd_op_pool.clear();
        if (g->primary_pool) vkDestroyCommandPool(g->device, g->primary_pool, nullptr);
        for (auto& kv : g->off_fb_cache) if (kv.second.fb) vkDestroyFramebuffer(g->device, kv.second.fb, nullptr);
        g->off_fb_cache.clear();
        for (auto& kv : g->off_rp_cache) if (kv.second) vkDestroyRenderPass(g->device, kv.second, nullptr);
        g->off_rp_cache.clear();
        for (auto fb : g->framebuffers) if (fb) vkDestroyFramebuffer(g->device, fb, nullptr);
        g->framebuffers.clear();
        if (g->sc_load_rp) { vkDestroyRenderPass(g->device, g->sc_load_rp, nullptr); g->sc_load_rp = VK_NULL_HANDLE; }
        if (g->render_pass) { vkDestroyRenderPass(g->device, g->render_pass, nullptr); g->render_pass = VK_NULL_HANDLE; }
        for (auto v : g->views) if (v) vkDestroyImageView(g->device, v, nullptr);
        if (g->swapchain) vkDestroySwapchainKHR(g->device, g->swapchain, nullptr);
        vkDestroyDevice(g->device, nullptr);
    }
    if (g->surface && g->instance) vkDestroySurfaceKHR(g->instance, g->surface, nullptr);
    if (g->instance) vkDestroyInstance(g->instance, nullptr);
    if (g->window) { ANativeWindow_release(g->window); g->window = nullptr; }
    delete g;
    g = nullptr;
}

static bool is_depth_vk(VkFormat f);
VkImageAspectFlags depth_aspect_vk(VkFormat f) {
    if (f == VK_FORMAT_D32_SFLOAT_S8_UINT || f == VK_FORMAT_D24_UNORM_S8_UINT || f == VK_FORMAT_D16_UNORM_S8_UINT)
        return VK_IMAGE_ASPECT_DEPTH_BIT | VK_IMAGE_ASPECT_STENCIL_BIT;
    return VK_IMAGE_ASPECT_DEPTH_BIT;
}

void end_active_rp_locked() {
    if (!g || !g->frame_open || !g->active_rp) return;
    VkCommandBuffer cmd = g->frame_cmd[g->frame_index];
    vkCmdEndRenderPass(cmd);
    if (!g->active_is_sc) {
        for (uint32_t i = 0; i < g->active_num_rtvs; ++i) {
            auto tit = g->textures.find(g->active_rtv_res[i]);
            if (tit != g->textures.end() && tit->second.image && !tit->second.swapchain_owned) {
                const VkImageLayout src_l = g->active_rtv_gen[i] ? VK_IMAGE_LAYOUT_GENERAL : VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;
                image_barrier(cmd, tit->second.image,
                              src_l,
                              VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
                              VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
                              VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                              VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT,
                              VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT);
                tit->second.layout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
            }
        }
        if (g->active_dsv_res) {
            auto dit = g->textures.find(g->active_dsv_res);
            if (dit != g->textures.end() && dit->second.image && !dit->second.swapchain_owned) {
                const VkImageAspectFlags asp = depth_aspect_vk(dit->second.vk_format);
                image_barrier_aspect(cmd, dit->second.image,
                                     VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
                                     VK_IMAGE_LAYOUT_DEPTH_STENCIL_READ_ONLY_OPTIMAL,
                                     VK_PIPELINE_STAGE_LATE_FRAGMENT_TESTS_BIT | VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT,
                                     VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                                     VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT,
                                     VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT,
                                     asp);
                dit->second.layout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_READ_ONLY_OPTIMAL;
            }
        }
        VkMemoryBarrier mb{VK_STRUCTURE_TYPE_MEMORY_BARRIER};
        mb.srcAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT | VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT | VK_ACCESS_SHADER_WRITE_BIT;
        mb.dstAccessMask = VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT;
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                             0, 1, &mb, 0, nullptr, 0, nullptr);
    }
    g->active_rp = VK_NULL_HANDLE;
    g->active_fb = VK_NULL_HANDLE;
    g->active_w = g->active_h = 0;
    g->active_is_sc = false;
    g->active_num_rtvs = 0;
    for (uint32_t i = 0; i < 8u; ++i) { g->active_rtv_res[i] = 0; g->active_rtv_gen[i] = false; }
    g->active_dsv_res = 0;
}

bool recreate_swapchain_locked() {
    if (!g || !g->initialized || !g->device || !g->window) return false;
    const int32_t nw = ANativeWindow_getWidth(g->window);
    const int32_t nh = ANativeWindow_getHeight(g->window);
    if (nw <= 0 || nh <= 0) return false;
    if (!g->sc_dirty && g->surface_window == g->window &&
        (uint32_t)nw == g->extent.width && (uint32_t)nh == g->extent.height) {
        return true;
    }
    VKLOG("recreate_swapchain: old_sc=%ux%u -> ANativeWindow=%dx%d win_changed=%d",
          g->extent.width, g->extent.height, nw, nh, (int)(g->surface_window != g->window));
    vkDeviceWaitIdle(g->device);

    for (auto fb : g->framebuffers) if (fb) vkDestroyFramebuffer(g->device, fb, nullptr);
    g->framebuffers.clear();
    if (g->sc_load_rp) { vkDestroyRenderPass(g->device, g->sc_load_rp, nullptr); g->sc_load_rp = VK_NULL_HANDLE; }
    if (g->render_pass) { vkDestroyRenderPass(g->device, g->render_pass, nullptr); g->render_pass = VK_NULL_HANDLE; }
    for (auto v : g->views) if (v) vkDestroyImageView(g->device, v, nullptr);
    g->views.clear();
    g->images.clear();
    if (g->swapchain) { vkDestroySwapchainKHR(g->device, g->swapchain, nullptr); g->swapchain = VK_NULL_HANDLE; }
    // Always recreate VkSurfaceKHR on resize: Qualcomm Adreno 730 caches the old
    // currentExtent on the existing VkSurfaceKHR even when ANativeWindow* is unchanged.
    if (g->surface) { vkDestroySurfaceKHR(g->instance, g->surface, nullptr); g->surface = VK_NULL_HANDLE; }
    VkAndroidSurfaceCreateInfoKHR sci{VK_STRUCTURE_TYPE_ANDROID_SURFACE_CREATE_INFO_KHR};
    sci.window = g->window;
    if (!ok(vkCreateAndroidSurfaceKHR(g->instance, &sci, nullptr, &g->surface), "vkCreateAndroidSurfaceKHR(resize)"))
        return false;
    g->surface_window = g->window;
    if (!create_swapchain()) return false;
    for (auto& kv : g->gfx_pipe_cache) if (kv.second) vkDestroyPipeline(g->device, kv.second, nullptr);
    g->gfx_pipe_cache.clear();
    for (uint32_t i = 0; i < 8u; ++i) {
        if (!g->swapchain_tex_obj[i]) continue;
        auto it = g->textures.find(g->swapchain_tex_obj[i]);
        if (it == g->textures.end()) continue;
        it->second.width = g->guest_w;
        it->second.height = g->guest_h;
        it->second.vk_format = g->sc_format;
        it->second.image = (i < g->images.size()) ? g->images[i] : VK_NULL_HANDLE;
        std::memcpy(it->second.desc_bytes + 0, &it->second.width, 4);
        std::memcpy(it->second.desc_bytes + 4, &it->second.height, 4);
    }
    g->frame_open = false;
    g->sc_rp_opened = false;
    g->active_rp = VK_NULL_HANDLE;
    g->active_fb = VK_NULL_HANDLE;
    g->active_w = g->active_h = 0;
    g->active_is_sc = false;
    g->active_num_rtvs = 0;
    for (uint32_t i = 0; i < 8u; ++i) g->active_rtv_res[i] = 0;
    g->active_dsv_res = 0;
    g->sc_dirty = false;
    g->frame_index = 0;
    VKLOG("recreate_swapchain: OK new_sc=%ux%u (%zu images)",
          g->extent.width, g->extent.height, g->images.size());
    return true;
}

bool ensure_frame_cmd_locked() {
    if (!g || !g->initialized || g->device_lost) return false;
    if (g->frame_open) return true;
    if (g->sc_dirty) {
        if (!recreate_swapchain_locked()) return false;
    }
    VkFence fence = g->in_flight[g->frame_index];
    vkWaitForFences(g->device, 1, &fence, VK_TRUE, UINT64_MAX);
    VkResult ar = vkAcquireNextImageKHR(g->device, g->swapchain, UINT64_MAX,
                                        g->image_available[g->frame_index], VK_NULL_HANDLE,
                                        &g->image_index);
    if (ar == VK_ERROR_OUT_OF_DATE_KHR || ar == VK_ERROR_SURFACE_LOST_KHR) {
        VKWARN("acquire returned %d; marking swapchain dirty", (int)ar);
        g->sc_dirty = true;
        return false;
    }
    if (ar != VK_SUCCESS && ar != VK_SUBOPTIMAL_KHR) return false;
    vkResetFences(g->device, 1, &fence);
    if (g->desc_pool[g->frame_index]) vkResetDescriptorPool(g->device, g->desc_pool[g->frame_index], 0);

    VkCommandBuffer cmd = g->frame_cmd[g->frame_index];
    vkResetCommandBuffer(cmd, 0);
    VkCommandBufferBeginInfo bi{};
    bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    bi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    vkBeginCommandBuffer(cmd, &bi);
    g->frame_open = true;
    g->sc_rp_opened = false;
    g->active_rp = VK_NULL_HANDLE;
    g->active_fb = VK_NULL_HANDLE;
    g->active_is_sc = false;
    g->active_num_rtvs = 0;
    g->active_dsv_res = 0;
    return true;
}

bool begin_sc_rp_locked() {
    if (!ensure_frame_cmd_locked()) return false;
    VkFramebuffer sc_fb = g->framebuffers[g->image_index];
    if (g->active_is_sc && g->active_fb == sc_fb) return true;
    end_active_rp_locked();
    VkCommandBuffer cmd = g->frame_cmd[g->frame_index];
    const bool first = !g->sc_rp_opened;
    VkRenderPass rp = first ? g->render_pass : g->sc_load_rp;
    VkClearValue clear{};
    clear.color = g->next_clear_color;
    VkRenderPassBeginInfo rpbi{};
    rpbi.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO;
    rpbi.renderPass = rp;
    rpbi.framebuffer = sc_fb;
    rpbi.renderArea = {{0, 0}, g->extent};
    rpbi.clearValueCount = first ? 1u : 0u;
    rpbi.pClearValues = first ? &clear : nullptr;
    vkCmdBeginRenderPass(cmd, &rpbi, VK_SUBPASS_CONTENTS_INLINE);
    g->sc_rp_opened = true;
    g->active_rp = rp;
    g->active_fb = sc_fb;
    g->active_w = g->extent.width;
    g->active_h = g->extent.height;
    g->active_is_sc = true;
    g->active_num_rtvs = 0;
    g->active_dsv_res = 0;
    return true;
}

bool begin_frame_locked() {
    return begin_sc_rp_locked();
}

void end_frame_locked() {
    if (!g || !g->initialized || !g->frame_open || g->device_lost) return;
    if (!g->sc_rp_opened) begin_sc_rp_locked();
    end_active_rp_locked();
    VkCommandBuffer cmd = g->frame_cmd[g->frame_index];
    image_barrier(cmd, g->images[g->image_index],
                  VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL,
                  VK_IMAGE_LAYOUT_PRESENT_SRC_KHR,
                  VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
                  VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                  VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT,
                  VK_ACCESS_MEMORY_READ_BIT);
    vkEndCommandBuffer(cmd);

    VkPipelineStageFlags wait_stage = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    VkSubmitInfo si{};
    si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.waitSemaphoreCount = 1;
    si.pWaitSemaphores = &g->image_available[g->frame_index];
    si.pWaitDstStageMask = &wait_stage;
    si.commandBufferCount = 1;
    si.pCommandBuffers = &cmd;
    si.signalSemaphoreCount = 1;
    si.pSignalSemaphores = &g->render_finished[g->frame_index];
    g->last_submit_tag = "frame_submit";
    VkResult sr = vkQueueSubmit(g->queue, 1, &si, g->in_flight[g->frame_index]);
    if (sr != VK_SUCCESS) {
        ok(sr, "frame submit");
        g->frame_open = false;
        g->sc_rp_opened = false;
        return;
    }

    VkPresentInfoKHR pi{};
    pi.sType = VK_STRUCTURE_TYPE_PRESENT_INFO_KHR;
    pi.waitSemaphoreCount = 1;
    pi.pWaitSemaphores = &g->render_finished[g->frame_index];
    pi.swapchainCount = 1;
    pi.pSwapchains = &g->swapchain;
    pi.pImageIndices = &g->image_index;
    VkResult pr = vkQueuePresentKHR(g->queue, &pi);
    static uint32_t s_present_rc_logs = 0;
    if (s_present_rc_logs == 0 || (pr != VK_SUCCESS && s_present_rc_logs < 8)) {
        VKLOG("vkQueuePresentKHR rc=%d (0=SUCCESS, 1000001003=SUBOPTIMAL, -1000001004=OUT_OF_DATE) ext=%ux%u",
              (int)pr, g->extent.width, g->extent.height);
        s_present_rc_logs++;
    }
    if (pr != VK_SUCCESS && pr != VK_SUBOPTIMAL_KHR)
        VKWARN("present returned %d", (int)pr);
    if constexpr (VkState::kFrames == 1) {
        vkQueueWaitIdle(g->queue);
        if (!g->dyn_overflow.empty()) {
            for (auto& ov : g->dyn_overflow) {
                if (ov.mem && ov.mapped) vkUnmapMemory(g->device, ov.mem);
                if (ov.buf) vkDestroyBuffer(g->device, ov.buf, nullptr);
                if (ov.mem) vkFreeMemory(g->device, ov.mem, nullptr);
            }
            g->dyn_overflow.clear();
        }
        drain_retired_locked();
    }

    if (g->dyn_cursor > g->dyn_peak) g->dyn_peak = g->dyn_cursor;
    g->dyn_cursor = 0;
    g->frame_open = false;
    g->sc_rp_opened = false;
    g->frame_index = (g->frame_index + 1) % VkState::kFrames;
}

// ---------------------------------------------------------------------
// Resource creation (called with g_mtx held)
uint64_t create_texture(const void* desc_ptr, const void* initial_ptr) {
    if (!desc_ptr || !g) return 0;
    const uint32_t w = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(desc_ptr) + 0);
    const uint32_t h = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(desc_ptr) + 4);
    const uint32_t mips = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(desc_ptr) + 8);
    const uint32_t fmt = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(desc_ptr) + 16);
    if (!w || !h || w > 16384 || h > 16384) return 0;

    TextureMeta tm{};
    tm.width = w;
    tm.height = h;
    tm.mip_levels = std::max(1u, std::min(mips, 16u));
    tm.dxgi_format = (int)fmt;
    const bool is_bcn = dxgi_is_bcn(fmt);
    const uint32_t bind_flags = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(desc_ptr) + 32);
    const bool is_dsv_bind = (bind_flags & 0x40u) != 0u;
    const bool is_rtv_bind = (bind_flags & 0x20u) != 0u;
    const bool is_uav_bind = (bind_flags & 0x80u) != 0u;
    const VkFormat hw_bcn_vk = is_bcn ? dxgi_bcn_to_vk(fmt) : VK_FORMAT_UNDEFINED;
    const bool hw_bcn_ok = is_bcn && g->has_tex_bc && vk_fmt_sampled_ok(hw_bcn_vk);
    tm.vk_format = hw_bcn_ok ? hw_bcn_vk : dxgi_to_vk(fmt, g->tier.astc_block);
    if (is_dsv_bind) {
        if (fmt == 19u || fmt == 20u || fmt == 21u) tm.vk_format = VK_FORMAT_D32_SFLOAT_S8_UINT;
        else if (fmt == 39u || fmt == 40u || fmt == 41u) tm.vk_format = VK_FORMAT_D32_SFLOAT;
        else if (fmt == 44u || fmt == 45u) tm.vk_format = VK_FORMAT_D24_UNORM_S8_UINT;
        else if (fmt == 53u || fmt == 55u || fmt == 56u) tm.vk_format = VK_FORMAT_D16_UNORM;
    } else if (!is_bcn && g->initialized && g->physical) {
        VkFormatProperties fp{};
        vkGetPhysicalDeviceFormatProperties(g->physical, tm.vk_format, &fp);
        const VkFormatFeatureFlags need = VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT |
                                          VK_FORMAT_FEATURE_TRANSFER_DST_BIT |
                                          (is_rtv_bind ? VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT : 0u);
        if ((fp.optimalTilingFeatures & need) != need) {
            tm.vk_format = VK_FORMAT_R8G8B8A8_UNORM;
        }
    }
    tm.bind_flags = bind_flags;
    std::memcpy(tm.desc_bytes, desc_ptr, sizeof(tm.desc_bytes));
    tm.has_desc = true;

    if (!g->initialized || !g->device) {
        // Headless/early object only; no GPU image yet.
        const uint64_t h0 = make_obj(reinterpret_cast<uint64_t>(vk_child_vtbl()), kObjTexture);
        if (h0) g->textures[h0] = tm;
        return h0;
    }

    VkImageUsageFlags img_usage = VK_IMAGE_USAGE_SAMPLED_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT |
                                  VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
    if (!is_bcn) {
        VkFormatProperties fp{};
        vkGetPhysicalDeviceFormatProperties(g->physical, tm.vk_format, &fp);
        if ((is_rtv_bind || (tm.vk_format != VK_FORMAT_D32_SFLOAT &&
                             tm.vk_format != VK_FORMAT_D32_SFLOAT_S8_UINT &&
                             tm.vk_format != VK_FORMAT_D24_UNORM_S8_UINT &&
                             tm.vk_format != VK_FORMAT_D16_UNORM &&
                             tm.vk_format != VK_FORMAT_D16_UNORM_S8_UINT)) &&
            (fp.optimalTilingFeatures & VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT)) {
            img_usage |= VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT;
        }
        if (is_dsv_bind && (fp.optimalTilingFeatures & VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT)) {
            img_usage |= VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT;
        }
        if (is_uav_bind && (fp.optimalTilingFeatures & VK_FORMAT_FEATURE_STORAGE_IMAGE_BIT)) {
            img_usage |= VK_IMAGE_USAGE_STORAGE_BIT;
        }
    }
    tm.usage = img_usage;

    const uint32_t arr_sz_raw = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(desc_ptr) + 12);
    const uint32_t usage = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(desc_ptr) + 28);
    const uint32_t cpu_acc = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(desc_ptr) + 36);
    const uint32_t misc = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(desc_ptr) + 40);
    const uint32_t arr_sz = std::max(1u, std::min(arr_sz_raw ? arr_sz_raw : 1u, 2048u));
    const bool is_cube = ((misc & 0x4u) != 0u) && (arr_sz >= 6u) && ((arr_sz % 6u) == 0u) && (w == h);
    uint32_t alloc_mips = 1u;
    if (!is_bcn && !is_dsv_bind && tm.mip_levels > 1u && (((misc & 0x1u) != 0u) || is_rtv_bind) &&
        g->physical && tm.vk_format != VK_FORMAT_UNDEFINED) {
        VkFormatProperties mfp{};
        vkGetPhysicalDeviceFormatProperties(g->physical, tm.vk_format, &mfp);
        const VkFormatFeatureFlags blit_need = VK_FORMAT_FEATURE_BLIT_SRC_BIT | VK_FORMAT_FEATURE_BLIT_DST_BIT;
        if ((mfp.optimalTilingFeatures & blit_need) == blit_need) {
            uint32_t max_m = 1u, dm = std::max(w, h);
            while (dm > 1u) { dm >>= 1u; max_m++; }
            alloc_mips = std::min(tm.mip_levels, max_m);
        }
    }
    tm.alloc_mips = alloc_mips;
    tm.array_layers = arr_sz;
    tm.is_cube = is_cube;
    tm.is_3d = false;
    tm.depth = 1u;

    const uint32_t raw_mips = std::max(1u, mips);
    const uint64_t raw_src = initial_ptr ? *reinterpret_cast<const uint64_t*>(initial_ptr) : 0ull;
    const uint32_t src_pitch = initial_ptr ? *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(initial_ptr) + 8) : 0u;
    const void* src = raw_src ? reinterpret_cast<const void*>(xlate(raw_src)) : nullptr;
    const uint32_t bpp = dxgi_uncompressed_bpp(fmt);
    const uint32_t bcn_blk = dxgi_bcn_block_bytes(fmt);
    const uint32_t row_count = hw_bcn_ok ? ((h + 3u) / 4u) : h;
    const uint64_t row_bytes = hw_bcn_ok ? ((uint64_t)((w + 3u) / 4u) * bcn_blk) : ((uint64_t)w * bpp);
    const uint64_t bytes = row_bytes * (uint64_t)row_count;
    const uint64_t total_bytes = bytes * (uint64_t)arr_sz;
    static uint32_t s_tex_logs = 0;
    static uint32_t s_hd_logs = 0;
    const bool is_hd = (w == 1920u && h == 1080u && s_hd_logs < 16u);
    const bool is_bcn_skip = (is_bcn && !(src && hw_bcn_ok && bytes > 0u && total_bytes <= (512ull << 20) && (src_pitch == 0u || src_pitch >= row_bytes)));
    static uint32_t s_bskip_logs = 0, s_misc_logs = 0;
    const bool log_bskip = is_bcn_skip && s_bskip_logs < 16u;
    const bool log_misc = (misc != 0u || arr_sz > 1u) && s_misc_logs < 12u;

    // Defer DEVICE_LOCAL backing for large init=0 read-only BCn textures (e.g. 6336x6336 megatexture
    // atlases #40-#43 = 114.86 MiB). SRVs bind 1x1 dummy until an actual write materializes the image.
    const bool lazy_bcn_skip = (is_bcn && !src && !is_rtv_bind && !is_dsv_bind && !is_uav_bind &&
                                total_bytes > (4ull << 20));
    if (lazy_bcn_skip) {
        tm.bytes = (is_bcn && !hw_bcn_ok) ? astc_payload_size(w, h, g->tier.astc_block) : total_bytes;
        tm.layout = VK_IMAGE_LAYOUT_UNDEFINED;
        g->counters.bcn_fallback_skips++;
        if (s_tex_logs < 16u || is_hd || log_bskip || log_misc) {
            if (is_hd) s_hd_logs++;
            if (log_bskip) s_bskip_logs++;
            if (log_misc) s_misc_logs++;
            s_tex_logs++;
            VKLOG("CreateTexture2D #%u: %ux%u mips=%u arr=%u cube=%d dxgi=%u vk=%d u=%u bind=0x%x cpu=0x%x misc=0x%x init=0 pitch=0 bpp=%u [STUB:BCn-lazy-skip]",
                  s_tex_logs, w, h, mips, arr_sz, (int)is_cube, fmt, (int)tm.vk_format, usage, bind_flags, cpu_acc, misc, bpp);
        }
        const uint64_t handle = make_obj(reinterpret_cast<uint64_t>(vk_child_vtbl()), kObjTexture);
        if (handle) g->textures[handle] = tm;
        return handle;
    }

    VkImageCreateInfo ici{};
    ici.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
    ici.flags = is_cube ? VK_IMAGE_CREATE_CUBE_COMPATIBLE_BIT : 0u;
    ici.imageType = VK_IMAGE_TYPE_2D;
    ici.format = tm.vk_format;
    ici.extent = {w, h, 1};
    ici.mipLevels = alloc_mips; // multi-mip for mip-gennable/RT textures; base-only for stripped BCn assets
    ici.arrayLayers = arr_sz;
    ici.samples = VK_SAMPLE_COUNT_1_BIT;
    ici.tiling = VK_IMAGE_TILING_OPTIMAL;
    ici.usage = img_usage;
    ici.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
    ici.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
    if (!ok(vkCreateImage(g->device, &ici, nullptr, &tm.image), "vkCreateImage")) return 0;

    VkMemoryRequirements req{};
    vkGetImageMemoryRequirements(g->device, tm.image, &req);
    VkMemoryAllocateInfo mai{};
    mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    mai.allocationSize = req.size;
    mai.memoryTypeIndex = mem_type(req.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
    if (mai.memoryTypeIndex == UINT32_MAX ||
        !ok(vkAllocateMemory(g->device, &mai, nullptr, &tm.memory), "vkAllocateMemory(image)")) {
        vkDestroyImage(g->device, tm.image, nullptr);
        return 0;
    }
    vkBindImageMemory(g->device, tm.image, tm.memory, 0);

    // Upload retained base mip for each array slice from D3D11_SUBRESOURCE_DATA[slice * mip_levels].
    // Raw PC BCn bytes do not match ASTC yet; skip staging copy cleanly for BCn/unknown formats.
    if (s_tex_logs < 16u || is_hd || log_bskip || log_misc) {
        if (is_hd) s_hd_logs++;
        if (log_bskip) s_bskip_logs++;
        if (log_misc) s_misc_logs++;
        s_tex_logs++;
        VKLOG("CreateTexture2D #%u: %ux%u mips=%u arr=%u cube=%d dxgi=%u vk=%d u=%u bind=0x%x cpu=0x%x misc=0x%x init=%d pitch=%u bpp=%u %s",
              s_tex_logs, w, h, mips, arr_sz, (int)is_cube, fmt, (int)tm.vk_format, usage, bind_flags, cpu_acc, misc, src ? 1 : 0, src_pitch, bpp,
              hw_bcn_ok ? (is_bcn_skip ? "[STUB:BCn-skip]" : "[REAL:hw-BCn]") : (is_bcn ? "[STUB:BCn-cpu-fallback]" : (bpp ? "[REAL]" : (is_dsv_bind ? "[REAL:depth]" : "[STUB:fmt-skip]"))));
    }
    tm.bytes = (is_bcn && !hw_bcn_ok) ? astc_payload_size(w, h, g->tier.astc_block) : total_bytes;
    const bool can_upload = initial_ptr && src && (hw_bcn_ok || (bpp != 0u && !is_bcn)) && bytes > 0u && total_bytes <= (512ull << 20) &&
                            (src_pitch == 0u || src_pitch >= row_bytes);
    if (is_bcn) {
        if (hw_bcn_ok && can_upload) g->counters.bcn_hw_uploads++;
        else g->counters.bcn_fallback_skips++;
    }
    if (can_upload) {
        tm.layout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
        VkBufferCreateInfo bci{};
        bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
        bci.size = total_bytes;
        bci.usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT;
        VkBuffer staging = VK_NULL_HANDLE;
        VkDeviceMemory smem = VK_NULL_HANDLE;
        if (ok(vkCreateBuffer(g->device, &bci, nullptr, &staging), "staging buffer(tex2d)")) {
            VkMemoryRequirements sreq{};
            vkGetBufferMemoryRequirements(g->device, staging, &sreq);
            VkMemoryAllocateInfo smai{};
            smai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
            smai.allocationSize = sreq.size;
            smai.memoryTypeIndex = mem_type(sreq.memoryTypeBits,
                                            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                            VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
            if (smai.memoryTypeIndex != UINT32_MAX &&
                ok(vkAllocateMemory(g->device, &smai, nullptr, &smem), "staging memory") &&
                ok(vkBindBufferMemory(g->device, staging, smem, 0), "staging bind")) {
                void* mapped = nullptr;
                if (ok(vkMapMemory(g->device, smem, 0, VK_WHOLE_SIZE, 0, &mapped), "staging map")) {
                    std::vector<VkBufferImageCopy> regions;
                    regions.reserve(arr_sz);
                    const auto* init_base = static_cast<const uint8_t*>(initial_ptr);
                    auto* dst_base = static_cast<uint8_t*>(mapped);
                    for (uint32_t s = 0; s < arr_sz; ++s) {
                        const uint8_t* ent = init_base + (size_t)s * (size_t)raw_mips * 16u;
                        const uint64_t rsrc = *reinterpret_cast<const uint64_t*>(ent);
                        const uint32_t spitch = *reinterpret_cast<const uint32_t*>(ent + 8);
                        const void* sptr = rsrc ? reinterpret_cast<const void*>(xlate(rsrc)) : nullptr;
                        if (!sptr || (spitch != 0u && spitch < row_bytes)) continue;
                        const uint64_t off = (uint64_t)s * bytes;
                        if (spitch == 0u || spitch == row_bytes) {
                            std::memcpy(dst_base + off, sptr, (size_t)bytes);
                        } else {
                            const auto* srow = static_cast<const uint8_t*>(sptr);
                            auto* drow = dst_base + off;
                            for (uint32_t y = 0; y < row_count; ++y) {
                                std::memcpy(drow + (size_t)y * row_bytes, srow + (size_t)y * spitch, (size_t)row_bytes);
                            }
                        }
                        VkBufferImageCopy region{};
                        region.bufferOffset = off;
                        region.imageSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0, s, 1};
                        region.imageExtent = {w, h, 1};
                        regions.push_back(region);
                    }
                    vkUnmapMemory(g->device, smem);
                    if (!regions.empty()) {
                        one_shot("tex2d_upload", [&](VkCommandBuffer cmd) {
                            VkImageSubresourceRange rng{VK_IMAGE_ASPECT_COLOR_BIT, 0, alloc_mips, 0, arr_sz};
                            VkImageMemoryBarrier b{VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER};
                            b.srcAccessMask = 0; b.dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
                            b.oldLayout = VK_IMAGE_LAYOUT_UNDEFINED; b.newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
                            b.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED; b.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
                            b.image = tm.image; b.subresourceRange = rng;
                            vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, nullptr, 0, nullptr, 1, &b);
                            vkCmdCopyBufferToImage(cmd, staging, tm.image,
                                                   VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                                                   (uint32_t)regions.size(), regions.data());
                            b.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT; b.dstAccessMask = VK_ACCESS_SHADER_READ_BIT;
                            b.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL; b.newLayout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
                            vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, 0, 0, nullptr, 0, nullptr, 1, &b);
                        });
                    }
                } else {
                    vkFreeMemory(g->device, smem, nullptr);
                    smem = VK_NULL_HANDLE;
                }
            }
        }
        if (staging) vkDestroyBuffer(g->device, staging, nullptr);
        if (smem) vkFreeMemory(g->device, smem, nullptr);
    } else if (!is_bcn) {
        // Zero-clear init=0 non-BCn 2D textures so they never start in VK_IMAGE_LAYOUT_UNDEFINED
        // (mirrors CreateTexture3D behavior; safe on both Adreno and Mali).
        if (is_dsv_bind && is_depth_vk(tm.vk_format) &&
            (tm.usage & VK_IMAGE_USAGE_TRANSFER_DST_BIT)) {
            const VkImageAspectFlags asp = depth_aspect_vk(tm.vk_format);
            one_shot("tex2d_clr_d", [&](VkCommandBuffer cmd) {
                VkImageSubresourceRange rng{asp, 0, 1, 0, arr_sz};
                VkImageMemoryBarrier b{VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER};
                b.srcAccessMask = 0; b.dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
                b.oldLayout = VK_IMAGE_LAYOUT_UNDEFINED; b.newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
                b.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED; b.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
                b.image = tm.image; b.subresourceRange = rng;
                vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, nullptr, 0, nullptr, 1, &b);
                VkClearDepthStencilValue dsv{0.0f, 0u};
                vkCmdClearDepthStencilImage(cmd, tm.image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &dsv, 1, &rng);
                b.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
                b.dstAccessMask = VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_READ_BIT | VK_ACCESS_SHADER_READ_BIT;
                b.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
                b.newLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_READ_ONLY_OPTIMAL;
                vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT,
                                     VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT | VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT | VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                                     0, 0, nullptr, 0, nullptr, 1, &b);
            });
            tm.layout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_READ_ONLY_OPTIMAL;
        } else if (bpp != 0u && (tm.usage & VK_IMAGE_USAGE_TRANSFER_DST_BIT) &&
                   tm.vk_format != VK_FORMAT_UNDEFINED) {
            one_shot("tex2d_clr", [&](VkCommandBuffer cmd) {
                VkImageSubresourceRange rng{VK_IMAGE_ASPECT_COLOR_BIT, 0, alloc_mips, 0, arr_sz};
                VkImageMemoryBarrier b{VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER};
                b.srcAccessMask = 0; b.dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
                b.oldLayout = VK_IMAGE_LAYOUT_UNDEFINED; b.newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
                b.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED; b.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
                b.image = tm.image; b.subresourceRange = rng;
                vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, nullptr, 0, nullptr, 1, &b);
                VkClearColorValue z{};
                vkCmdClearColorImage(cmd, tm.image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &z, 1, &rng);
                b.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT; b.dstAccessMask = VK_ACCESS_SHADER_READ_BIT;
                b.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL; b.newLayout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
                vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, 0, 0, nullptr, 0, nullptr, 1, &b);
            });
            tm.layout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
        }
    } else if (hw_bcn_ok && !can_upload && bytes > 0u && total_bytes <= (4ull << 20)) {
        // Zero-init small init=0 BCn textures (e.g. #22 128x128x8 & #23 128x128x48 cube BC1_SRGB)
        // so they leave VK_IMAGE_LAYOUT_UNDEFINED and satisfy SRV bindings cleanly instead of dummy-black.
        VkBufferCreateInfo bci{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO};
        bci.size = total_bytes;
        bci.usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT;
        VkBuffer stg = VK_NULL_HANDLE;
        VkDeviceMemory smem = VK_NULL_HANDLE;
        if (ok(vkCreateBuffer(g->device, &bci, nullptr, &stg), "stg(bcn0)")) {
            VkMemoryRequirements sreq{};
            vkGetBufferMemoryRequirements(g->device, stg, &sreq);
            VkMemoryAllocateInfo smai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
            smai.allocationSize = sreq.size;
            smai.memoryTypeIndex = mem_type(sreq.memoryTypeBits,
                                            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                            VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
            if (smai.memoryTypeIndex != UINT32_MAX &&
                ok(vkAllocateMemory(g->device, &smai, nullptr, &smem), "smem(bcn0)") &&
                ok(vkBindBufferMemory(g->device, stg, smem, 0), "sbind(bcn0)")) {
                void* mp = nullptr;
                if (ok(vkMapMemory(g->device, smem, 0, VK_WHOLE_SIZE, 0, &mp), "smap(bcn0)")) {
                    std::memset(mp, 0, (size_t)total_bytes);
                    vkUnmapMemory(g->device, smem);
                    std::vector<VkBufferImageCopy> regs;
                    regs.reserve(arr_sz);
                    for (uint32_t s = 0; s < arr_sz; ++s) {
                        VkBufferImageCopy r{};
                        r.bufferOffset = (uint64_t)s * bytes;
                        r.imageSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0, s, 1};
                        r.imageExtent = {w, h, 1};
                        regs.push_back(r);
                    }
                    one_shot("tex2d_bcn_zero", [&](VkCommandBuffer cmd) {
                        VkImageSubresourceRange rng{VK_IMAGE_ASPECT_COLOR_BIT, 0, alloc_mips, 0, arr_sz};
                        VkImageMemoryBarrier b{VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER};
                        b.srcAccessMask = 0; b.dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
                        b.oldLayout = VK_IMAGE_LAYOUT_UNDEFINED; b.newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
                        b.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED; b.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
                        b.image = tm.image; b.subresourceRange = rng;
                        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, nullptr, 0, nullptr, 1, &b);
                        vkCmdCopyBufferToImage(cmd, stg, tm.image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, (uint32_t)regs.size(), regs.data());
                        b.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT; b.dstAccessMask = VK_ACCESS_SHADER_READ_BIT;
                        b.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL; b.newLayout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
                        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, 0, 0, nullptr, 0, nullptr, 1, &b);
                    });
                    tm.layout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
                    VKLOG("BCn zero-init OK: %ux%u arr=%u cube=%d dxgi=%u (%llu B) [REAL:bcn-zero]",
                          w, h, arr_sz, (int)is_cube, fmt, (unsigned long long)total_bytes);
                }
            }
        }
        if (stg) vkDestroyBuffer(g->device, stg, nullptr);
        if (smem) vkFreeMemory(g->device, smem, nullptr);
    }


    const uint64_t handle = make_obj(reinterpret_cast<uint64_t>(vk_child_vtbl()), kObjTexture);
    if (handle) g->textures[handle] = tm;
    else { vkDestroyImage(g->device, tm.image, nullptr); vkFreeMemory(g->device, tm.memory, nullptr); }
    return handle;
}

uint64_t create_buffer(uint64_t desc_ptr, uint64_t initial_ptr) {
    if (!desc_ptr || !g) return 0;
    const auto* d = reinterpret_cast<const uint8_t*>(desc_ptr);
    uint64_t size = *reinterpret_cast<const uint32_t*>(d + 0);
    const uint32_t usage = *reinterpret_cast<const uint32_t*>(d + 8);
    if (size == 0) size = 256;
    const uint64_t handle = make_obj(reinterpret_cast<uint64_t>(vk_child_vtbl()), kObjBuffer);
    if (!handle) return 0;

    BufferMeta bm{};
    bm.size = size;
    bm.bind_flags = usage;
    std::memcpy(bm.desc_bytes, d, sizeof(bm.desc_bytes));
    bm.has_desc = true;

    if (g->initialized && g->device) {
        VkBufferUsageFlags vu = VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT;
        if (size >= 12)   vu |= VK_BUFFER_USAGE_INDIRECT_BUFFER_BIT;
        if (usage & 0x1)  vu |= VK_BUFFER_USAGE_VERTEX_BUFFER_BIT;
        if (usage & 0x2)  vu |= VK_BUFFER_USAGE_INDEX_BUFFER_BIT;
        if (usage & 0x4)  vu |= VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT;
        if (usage & 0x8)  vu |= VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_UNIFORM_TEXEL_BUFFER_BIT;
        if (usage & 0x80) vu |= VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_STORAGE_TEXEL_BUFFER_BIT;

        VkBufferCreateInfo bci{};
        bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
        bci.size = size;
        bci.usage = vu;
        bci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
        if (ok(vkCreateBuffer(g->device, &bci, nullptr, &bm.buffer), "vkCreateBuffer")) {
            VkMemoryRequirements req{};
            vkGetBufferMemoryRequirements(g->device, bm.buffer, &req);
            VkMemoryAllocateInfo mai{};
            mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
            mai.allocationSize = req.size;
            mai.memoryTypeIndex = mem_type(req.memoryTypeBits,
                                           VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                           VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
            if (mai.memoryTypeIndex != UINT32_MAX &&
                ok(vkAllocateMemory(g->device, &mai, nullptr, &bm.memory), "buffer memory") &&
                ok(vkBindBufferMemory(g->device, bm.buffer, bm.memory, 0), "buffer bind") &&
                ok(vkMapMemory(g->device, bm.memory, 0, VK_WHOLE_SIZE, 0, &bm.mapped), "buffer map")) {
                if (initial_ptr) {
                    const void* src = *reinterpret_cast<const void* const*>(initial_ptr);
                    if (src) std::memcpy(bm.mapped, src, (size_t)size);
                    else if (size <= (256ull << 20)) std::memset(bm.mapped, 0, (size_t)size);
                } else if (size <= (256ull << 20)) {
                    std::memset(bm.mapped, 0, (size_t)size);
                }
            } else {
                if (bm.buffer) { vkDestroyBuffer(g->device, bm.buffer, nullptr); bm.buffer = VK_NULL_HANDLE; }
                if (bm.memory) { vkFreeMemory(g->device, bm.memory, nullptr); bm.memory = VK_NULL_HANDLE; }
            }
        }
    }
    g->buffers[handle] = std::move(bm);
    return handle;
}

// ---------------------------------------------------------------------
// Guest trampolines (MS x64 ABI via ac_host_dispatch helpers)
HRESULT tramp_ok(ac::CPUContext& c) { c.rax = S_OK; return S_OK; }
HRESULT tramp_fail(ac::CPUContext& c) { c.rax = E_NOTIMPL; return E_NOTIMPL; }
HRESULT tramp_qi(ac::CPUContext& c) { return query_interface_impl(c); }
static bool is_singleton_obj(uint64_t h) {
    if (!h) return true;
    if (h == g_device_obj || h == g_context_obj || h == g_factory_obj ||
        h == g_adapter_obj || h == g_output_obj || h == g_swapchain_obj || h == g_dxgi_device_obj) {
        return true;
    }
    if (g) {
        for (uint64_t sc : g->swapchain_tex_obj) {
            if (sc && sc == h) return true;
        }
    }
    return false;
}

static uint32_t addref_obj_locked(uint64_t h) {
    if (!g || !h || is_singleton_obj(h)) return 2u;
    auto it = g->obj_refcnt.find(h);
    if (it == g->obj_refcnt.end()) return 2u;
    return ++it->second;
}

static uint32_t release_obj_locked(uint64_t h) {
    if (!g || !h || is_singleton_obj(h)) return 1u;
    auto it = g->obj_refcnt.find(h);
    if (it == g->obj_refcnt.end()) return 1u;
    if (it->second > 1u) return --it->second;
    g->obj_refcnt.erase(it);
    g->retired_handles.push_back(h);
    // Views own a reference to their parent D3D11 resource; release recursively.
    uint64_t parent = 0u;
    const uint64_t kind = obj_kind(h);
    if (kind == kObjSRV) {
        auto vit = g->srvs.find(h); if (vit != g->srvs.end()) parent = vit->second.resource;
    } else if (kind == kObjUAVLocal) {
        auto vit = g->uavs.find(h); if (vit != g->uavs.end()) parent = vit->second.resource;
    } else if (kind == kObjRTV) {
        auto vit = g->rtvs.find(h); if (vit != g->rtvs.end() && !vit->second.is_swapchain) parent = vit->second.resource;
    } else if (kind == kObjDSV) {
        auto vit = g->dsvs.find(h); if (vit != g->dsvs.end()) parent = vit->second.resource;
    }
    if (parent) release_obj_locked(parent);
    return 0u;
}

static void drain_retired_locked() {
    if (!g || g->retired_handles.empty()) return;
    std::vector<uint64_t> batch;
    batch.swap(g->retired_handles);
    for (uint64_t h : batch) {
        if (!h || is_singleton_obj(h)) continue;
        // Guard against any re-AddRef edge (should never occur after hitting 0).
        if (g->obj_refcnt.find(h) != g->obj_refcnt.end()) continue;
        const uint64_t kind = obj_kind(h);
        g->rel_objs++;
        if (kind == kObjBuffer) {
            for (auto pit = g->pending_map_snaps.begin(); pit != g->pending_map_snaps.end(); ) {
                if (pit->res == h) {
                    if (pit->shadow.cap > 0 && g->snap_pool.size() < 48u) g->snap_pool.push_back(std::move(pit->shadow));
                    pit = g->pending_map_snaps.erase(pit);
                } else ++pit;
            }
            auto bit = g->buffers.find(h);
            if (bit != g->buffers.end()) {
                g->rel_buf++;
                g->rel_bytes += bit->second.size;
                if (g->device) {
                    for (auto& tv : bit->second.texel_views) if (tv.second) vkDestroyBufferView(g->device, tv.second, nullptr);
                    if (bit->second.mapped && bit->second.memory) vkUnmapMemory(g->device, bit->second.memory);
                    if (bit->second.buffer) vkDestroyBuffer(g->device, bit->second.buffer, nullptr);
                    if (bit->second.memory) vkFreeMemory(g->device, bit->second.memory, nullptr);
                }
                g->buffers.erase(bit);
            }
        } else if (kind == kObjTexture || kind == kObjTexture1D || kind == kObjTexture3D) {
            auto tit = g->textures.find(h);
            if (tit != g->textures.end() && !tit->second.swapchain_owned) {
                g->rel_tex++;
                g->rel_bytes += tit->second.bytes;
                if (g->device) {
                    std::vector<VkImageView> views;
                    auto take_v = [&](VkImageView& v) { if (v) { views.push_back(v); v = VK_NULL_HANDLE; } };
                    take_v(tit->second.srv_view);
                    take_v(tit->second.srv_view_2d_arr);
                    take_v(tit->second.srv_view_cube);
                    take_v(tit->second.srv_view_cube_arr);
                    take_v(tit->second.srv_view_stencil);
                    take_v(tit->second.srv_view_a8);
                    take_v(tit->second.rtv_view);
                    take_v(tit->second.dsv_view);
                    take_v(tit->second.uav_view);
                    for (auto& sv : tit->second.sub_views) if (sv.second) views.push_back(sv.second);
                    tit->second.sub_views.clear();
                    if (!views.empty()) {
                        for (auto fit = g->off_fb_cache.begin(); fit != g->off_fb_cache.end(); ) {
                            bool hit = false;
                            for (uint32_t i = 0; i < fit->second.nviews && !hit; ++i) {
                                for (VkImageView v : views) {
                                    if (fit->second.views[i] == v) { hit = true; break; }
                                }
                            }
                            if (hit) {
                                if (g->active_fb == fit->second.fb) { g->active_fb = VK_NULL_HANDLE; g->active_rp = VK_NULL_HANDLE; }
                                if (fit->second.fb) vkDestroyFramebuffer(g->device, fit->second.fb, nullptr);
                                fit = g->off_fb_cache.erase(fit);
                            } else ++fit;
                        }
                        for (VkImageView v : views) vkDestroyImageView(g->device, v, nullptr);
                    }
                    if (tit->second.image) vkDestroyImage(g->device, tit->second.image, nullptr);
                    if (tit->second.memory) vkFreeMemory(g->device, tit->second.memory, nullptr);
                }
                g->textures.erase(tit);
            }
        } else if (kind == kObjSRV) {
            if (g->srvs.erase(h)) g->rel_views++;
        } else if (kind == kObjUAVLocal) {
            if (g->uavs.erase(h)) g->rel_views++;
        } else if (kind == kObjRTV) {
            if (g->rtvs.erase(h)) g->rel_views++;
        } else if (kind == kObjDSV) {
            if (g->dsvs.erase(h)) g->rel_views++;
        } else if (kind == kObjInputLayout) {
            g->input_layouts.erase(h);
        } else if (kind == kObjSampler) {
            auto sit = g->samplers.find(h);
            if (sit != g->samplers.end()) {
                if (g->device && sit->second.sampler) vkDestroySampler(g->device, sit->second.sampler, nullptr);
                g->samplers.erase(sit);
            }
        } else if (kind == kObjBlend) {
            g->blend_states.erase(h);
        } else if (kind == kObjRasterizer) {
            g->rs_states.erase(h);
        } else if (kind == kObjDepthStencil) {
            g->ds_states.erase(h);
        } else if (kind == kObjQueryLocal) {
            g->queries.erase(h);
        } else if (kind == kObjCommandList) {
            auto cit = g->cmd_lists.find(h);
            if (cit != g->cmd_lists.end()) {
                for (const auto& op : cit->second) {
                    if (op.kind == kCmdCopyBufRegion && op.u2 == 1u) g->deferred_snaps.erase(op.obj1);
                }
                cit->second.clear();
                if (g->cmd_op_pool.size() < 64u) g->cmd_op_pool.push_back(std::move(cit->second));
                g->cmd_lists.erase(cit);
                g->rel_cl++;
            }
        } else if (kind == kObjContext) {
            auto cit = g->ctx_states.find(h);
            if (cit != g->ctx_states.end() && cit->second.is_deferred) {
                for (const auto& op : cit->second.recorded) {
                    if (op.kind == kCmdCopyBufRegion && op.u2 == 1u) g->deferred_snaps.erase(op.obj1);
                }
                g->ctx_states.erase(cit);
            }
        } else if (kind == kObjVertexShader || kind == kObjPixelShader || kind == kObjComputeShader ||
                   kind == kObjGeometryShaderLocal || kind == kObjHullShaderLocal || kind == kObjDomainShaderLocal) {
            for (auto& kv : g->ctx_states) {
                if (kv.second.vs == h) kv.second.vs = 0;
                if (kv.second.ps == h) kv.second.ps = 0;
                if (kv.second.cs == h) kv.second.cs = 0;
            }
        }
        std::free(reinterpret_cast<void*>(h));
    }
}

HRESULT tramp_addref(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    const uint32_t rc = addref_obj_locked(c.rcx);
    c.rax = rc;
    return (HRESULT)rc;
}
HRESULT tramp_release(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    const uint32_t rc = release_obj_locked(c.rcx);
    c.rax = rc;
    return (HRESULT)rc;
}

HRESULT tramp_get_device(ac::CPUContext& c) {
    auto* pp = reinterpret_cast<uint64_t*>(c.rdx ? xlate(c.rdx) : 0);
    if (!pp) { c.rax = (uint32_t)E_POINTER; return E_POINTER; }
    *pp = g_device_obj;
    c.rax = g_device_obj ? (uint32_t)S_OK : (uint32_t)E_FAIL;
    return g_device_obj ? S_OK : E_FAIL;
}
HRESULT tramp_get_feature_level(ac::CPUContext& c) {
    c.rax = 0xB000u; // D3D_FEATURE_LEVEL_11_0
    return (HRESULT)0xB000u;
}
HRESULT tramp_zero(ac::CPUContext& c) { c.rax = 0; return 0; }
HRESULT tramp_get_immediate_context(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    auto* pp = reinterpret_cast<uint64_t*>(c.rdx ? xlate(c.rdx) : 0);
    if (pp) *pp = g_context_obj;
    c.rax = S_OK;
    return S_OK;
}
HRESULT tramp_create_deferred_context(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    auto* pp = reinterpret_cast<uint64_t*>(c.r8 ? xlate(c.r8) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    const uint64_t h = make_obj(reinterpret_cast<uint64_t>(vk_context_vtbl()), kObjContext);
    if (h && g) g->ctx_states[h].is_deferred = true;
    *pp = h;
    c.rax = h ? (uint32_t)S_OK : (uint32_t)E_FAIL;
    return h ? S_OK : E_FAIL;
}

HRESULT tramp_get_private_data(ac::CPUContext& c) {
    // GetPrivateData(this, REFGUID guid, UINT *pDataSize, void *pData)
    auto* size = reinterpret_cast<uint32_t*>(c.r8 ? xlate(c.r8) : 0);
    if (size) *size = 0;
    c.rax = S_OK;
    return S_OK;
}

HRESULT tramp_check_format_support(ac::CPUContext& c) {
    // CheckFormatSupport(this, DXGI_FORMAT Format, UINT *pFormatSupport)
    const uint32_t fmt = (uint32_t)c.rdx;
    auto* support = reinterpret_cast<uint32_t*>(c.r8 ? xlate(c.r8) : 0);
    if (support) {
        // Real format capability bits queried against Vulkan 1.1 physical device.
        uint32_t bits = 0x1u | 0x2u | 0x4u | 0x8u; // BUFFER | IA_VERTEX | IA_INDEX | SO_BUFFER
        if (g && g->initialized && g->physical) {
            const bool is_bcn = dxgi_is_bcn(fmt);
            VkFormat vf = is_bcn ? dxgi_bcn_to_vk(fmt) : dxgi_to_vk(fmt, g->tier.astc_block);
            if (is_bcn && !g->has_tex_bc) vf = VK_FORMAT_UNDEFINED;
            if (vf != VK_FORMAT_UNDEFINED) {
                VkFormatProperties fp{};
                vkGetPhysicalDeviceFormatProperties(g->physical, vf, &fp);
                const VkFormatFeatureFlags ot = fp.optimalTilingFeatures;
                if (ot & VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT) {
                    bits |= 0x10u | 0x20u | 0x40u | 0x80u; // TEX1D/2D/3D/CUBE
                    bits |= 0x4000u | 0x8000u;             // SHADER_LOAD | SHADER_SAMPLE
                    bits |= 0x2000u;                       // MIP
                }
                if (ot & VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT) {
                    bits |= 0x40000u | 0x80000u;           // RENDER_TARGET | BLENDABLE
                    bits |= 0x1000000u;                    // DISPLAY
                }
                if (ot & VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT) {
                    bits |= 0x200000u;                     // DEPTH_STENCIL
                }
                if (ot & VK_FORMAT_FEATURE_STORAGE_IMAGE_BIT) {
                    bits |= 0x20000000u;                   // TYPED_UNORDERED_ACCESS_VIEW
                }
                if (fmt == 39u || fmt == 44u || fmt == 19u) bits |= 0x200000u | 0x20u | 0x8000u;
            }
        }
        *support = bits;
        static uint32_t s_cfs_logs = 0;
        if (s_cfs_logs++ < 8u) {
            VKLOG("CheckFormatSupport fmt=%u -> 0x%x [REAL]", fmt, bits);
        }
    }
    c.rax = S_OK;
    return S_OK;
}

HRESULT tramp_check_msaa(ac::CPUContext& c) {
    // CheckMultisampleQualityLevels(this, DXGI_FORMAT Format, UINT SampleCount, UINT *pNumQualityLevels)
    auto* levels = reinterpret_cast<uint32_t*>(c.r9 ? xlate(c.r9) : 0);
    if (levels) *levels = 1;
    c.rax = S_OK;
    return S_OK;
}

HRESULT tramp_check_feature(ac::CPUContext& c) {
    const uint32_t feature = (uint32_t)c.rdx;
    auto* data = reinterpret_cast<uint8_t*>(c.r8 ? xlate(c.r8) : 0);
    const uint64_t size = c.r9;
    if (data && size) std::memset(data, 0, (size_t)std::min<uint64_t>(size, 128));
    if (data && feature == 0u && size >= 8u) {
        // D3D11_FEATURE_THREADING: our backend supports concurrent creates & command lists
        // (and does NOT want D3D11.0's software-emulated pSrcData -= pDstBox->left workaround at 0x00B67A38).
        const uint32_t one = 1u;
        std::memcpy(data + 0, &one, 4); // DriverConcurrentCreates
        std::memcpy(data + 4, &one, 4); // DriverCommandLists
    } else if (data && feature == 2u && size >= 52u) {
        // D3D11_FEATURE_D3D11_OPTIONS: keep conservative zeros until verified per-field.
    }
    static uint32_t s_cf_logs = 0;
    if (s_cf_logs++ < 16u) {
        VKLOG("CheckFeatureSupport(feat=%u sz=%llu) [REAL]", feature, (unsigned long long)size);
    }
    c.rax = S_OK;
    return S_OK;
}

HRESULT tramp_create_buffer(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    auto* pp = reinterpret_cast<uint64_t*>(c.r9 ? xlate(c.r9) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    *pp = create_buffer(c.rdx ? xlate(c.rdx) : 0, c.r8 ? xlate(c.r8) : 0);
    c.rax = *pp ? (uint32_t)S_OK : (uint32_t)E_FAIL;
    return *pp ? S_OK : E_FAIL;
}

HRESULT tramp_create_texture_nd(ac::CPUContext& c, uint64_t kind, size_t desc_sz) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    auto* pp = reinterpret_cast<uint64_t*>(c.r9 ? xlate(c.r9) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    const uint64_t h = make_obj(reinterpret_cast<uint64_t>(vk_child_vtbl()), kind);
    if (h && g && c.rdx) {
        TextureMeta tm{};
        std::memcpy(tm.desc_bytes, reinterpret_cast<const void*>(xlate(c.rdx)), desc_sz);
        tm.has_desc = true;
        tm.width = *reinterpret_cast<const uint32_t*>(tm.desc_bytes + 0);
        uint32_t dep = 1u, bind = 0u, arr = 1u;
        if (kind == kObjTexture1D) {
            tm.height = 1u;
            tm.mip_levels = std::max(1u, std::min(*reinterpret_cast<const uint32_t*>(tm.desc_bytes + 4), 16u));
            arr = std::max(1u, std::min(*reinterpret_cast<const uint32_t*>(tm.desc_bytes + 8), 2048u));
            tm.dxgi_format = (int)*reinterpret_cast<const uint32_t*>(tm.desc_bytes + 12);
            bind = *reinterpret_cast<const uint32_t*>(tm.desc_bytes + 20);
            tm.array_layers = arr;
        } else {
            tm.height = *reinterpret_cast<const uint32_t*>(tm.desc_bytes + 4);
            dep = std::max(1u, *reinterpret_cast<const uint32_t*>(tm.desc_bytes + 8));
            tm.mip_levels = std::max(1u, std::min(*reinterpret_cast<const uint32_t*>(tm.desc_bytes + 12), 16u));
            tm.dxgi_format = (int)*reinterpret_cast<const uint32_t*>(tm.desc_bytes + 16);
            bind = *reinterpret_cast<const uint32_t*>(tm.desc_bytes + 24);
            tm.depth = dep;
            tm.is_3d = true;
        }
        tm.bind_flags = bind;
        bool made_img = false, uploaded = false;
        if (kind == kObjTexture3D && g->initialized && g->device && g->physical &&
            tm.width >= 1u && tm.height >= 1u && dep >= 1u &&
            tm.width <= 2048u && tm.height <= 2048u && dep <= 2048u) {
            const uint32_t fmt = (uint32_t)tm.dxgi_format;
            const bool is_bcn = dxgi_is_bcn(fmt);
            const uint32_t bpp = dxgi_uncompressed_bpp(fmt);
            if (!is_bcn && bpp != 0u) {
                VkFormat vf = dxgi_to_vk(fmt, g->tier.astc_block);
                VkFormatProperties fp{};
                vkGetPhysicalDeviceFormatProperties(g->physical, vf, &fp);
                const VkFormatFeatureFlags need = VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT | VK_FORMAT_FEATURE_TRANSFER_DST_BIT;
                if ((fp.optimalTilingFeatures & need) != need) {
                    vf = VK_FORMAT_R8G8B8A8_UNORM;
                    vkGetPhysicalDeviceFormatProperties(g->physical, vf, &fp);
                }
                if ((fp.optimalTilingFeatures & need) == need) {
                    VkImageUsageFlags u = VK_IMAGE_USAGE_SAMPLED_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
                    if ((bind & 0x80u) && (fp.optimalTilingFeatures & VK_FORMAT_FEATURE_STORAGE_IMAGE_BIT))
                        u |= VK_IMAGE_USAGE_STORAGE_BIT;
                    if ((bind & 0x20u) && (fp.optimalTilingFeatures & VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT))
                        u |= VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT;
                    VkImageCreateInfo ici{VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO};
                    ici.imageType = VK_IMAGE_TYPE_3D;
                    ici.format = vf;
                    ici.extent = {tm.width, tm.height, dep};
                    ici.mipLevels = 1;
                    ici.arrayLayers = 1;
                    ici.samples = VK_SAMPLE_COUNT_1_BIT;
                    ici.tiling = VK_IMAGE_TILING_OPTIMAL;
                    ici.usage = u;
                    ici.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
                    ici.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
                    if (ok(vkCreateImage(g->device, &ici, nullptr, &tm.image), "vkCreateImage(3d)")) {
                        VkMemoryRequirements req{};
                        vkGetImageMemoryRequirements(g->device, tm.image, &req);
                        VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
                        mai.allocationSize = req.size;
                        mai.memoryTypeIndex = mem_type(req.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
                        if (mai.memoryTypeIndex != UINT32_MAX &&
                            ok(vkAllocateMemory(g->device, &mai, nullptr, &tm.memory), "vkAlloc(3d)")) {
                            vkBindImageMemory(g->device, tm.image, tm.memory, 0);
                            tm.vk_format = vf;
                            tm.usage = u;
                            made_img = true;
                            const uint64_t row_bytes = (uint64_t)tm.width * bpp;
                            const uint64_t slice_bytes = row_bytes * tm.height;
                            const uint64_t total_bytes = slice_bytes * dep;
                            tm.bytes = total_bytes;
                            if (c.r8 && total_bytes > 0u && total_bytes <= (64ull << 20)) {
                                const auto* init_p = reinterpret_cast<const uint8_t*>(xlate(c.r8));
                                const uint64_t raw_src = init_p ? *reinterpret_cast<const uint64_t*>(init_p) : 0ull;
                                const uint32_t spitch = init_p ? *reinterpret_cast<const uint32_t*>(init_p + 8) : 0u;
                                const uint32_t sslip = init_p ? *reinterpret_cast<const uint32_t*>(init_p + 12) : 0u;
                                const auto* src = raw_src ? reinterpret_cast<const uint8_t*>(xlate(raw_src)) : nullptr;
                                if (src && (spitch == 0u || spitch >= row_bytes) && (sslip == 0u || sslip >= slice_bytes)) {
                                    VkBufferCreateInfo bci{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO};
                                    bci.size = total_bytes;
                                    bci.usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT;
                                    VkBuffer stg = VK_NULL_HANDLE;
                                    VkDeviceMemory smem = VK_NULL_HANDLE;
                                    if (ok(vkCreateBuffer(g->device, &bci, nullptr, &stg), "stg(3d)")) {
                                        VkMemoryRequirements sreq{};
                                        vkGetBufferMemoryRequirements(g->device, stg, &sreq);
                                        VkMemoryAllocateInfo smai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
                                        smai.allocationSize = sreq.size;
                                        smai.memoryTypeIndex = mem_type(sreq.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
                                        if (smai.memoryTypeIndex != UINT32_MAX &&
                                            ok(vkAllocateMemory(g->device, &smai, nullptr, &smem), "smem(3d)") &&
                                            ok(vkBindBufferMemory(g->device, stg, smem, 0), "sbind(3d)")) {
                                            void* mp = nullptr;
                                            if (ok(vkMapMemory(g->device, smem, 0, VK_WHOLE_SIZE, 0, &mp), "smap(3d)")) {
                                                const uint32_t eff_rp = spitch ? spitch : (uint32_t)row_bytes;
                                                const uint32_t eff_sp = sslip ? sslip : (eff_rp * tm.height);
                                                auto* dst = static_cast<uint8_t*>(mp);
                                                if (eff_rp == row_bytes && eff_sp == slice_bytes) {
                                                    std::memcpy(dst, src, (size_t)total_bytes);
                                                } else {
                                                    for (uint32_t z = 0; z < dep; ++z) {
                                                        for (uint32_t y = 0; y < tm.height; ++y) {
                                                            std::memcpy(dst + (size_t)z * slice_bytes + (size_t)y * row_bytes,
                                                                        src + (size_t)z * eff_sp + (size_t)y * eff_rp,
                                                                        (size_t)row_bytes);
                                                        }
                                                    }
                                                }
                                                vkUnmapMemory(g->device, smem);
                                                one_shot("tex3d_upload", [&](VkCommandBuffer cmd) {
                                                    image_barrier(cmd, tm.image,
                                                                  VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                                                                  VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT,
                                                                  0, VK_ACCESS_TRANSFER_WRITE_BIT);
                                                    VkBufferImageCopy reg{};
                                                    reg.imageSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1};
                                                    reg.imageExtent = {tm.width, tm.height, dep};
                                                    vkCmdCopyBufferToImage(cmd, stg, tm.image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1, &reg);
                                                    image_barrier(cmd, tm.image,
                                                                  VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
                                                                  VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                                                                  VK_ACCESS_TRANSFER_WRITE_BIT, VK_ACCESS_SHADER_READ_BIT);
                                                });
                                                tm.layout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
                                                uploaded = true;
                                            }
                                        }
                                    }
                                    if (stg) vkDestroyBuffer(g->device, stg, nullptr);
                                    if (smem) vkFreeMemory(g->device, smem, nullptr);
                                }
                            }
                            if (!uploaded) {
                                one_shot("tex3d_clr", [&](VkCommandBuffer cmd) {
                                    image_barrier(cmd, tm.image,
                                                  VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                                                  VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT,
                                                  0, VK_ACCESS_TRANSFER_WRITE_BIT);
                                    VkClearColorValue z{{0.0f, 0.0f, 0.0f, 0.0f}};
                                    VkImageSubresourceRange rng{VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
                                    vkCmdClearColorImage(cmd, tm.image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &z, 1, &rng);
                                    image_barrier(cmd, tm.image,
                                                  VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
                                                  VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                                                  VK_ACCESS_TRANSFER_WRITE_BIT, VK_ACCESS_SHADER_READ_BIT);
                                });
                                tm.layout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
                            }
                        } else {
                            vkDestroyImage(g->device, tm.image, nullptr);
                            tm.image = VK_NULL_HANDLE;
                        }
                    }
                }
            }
        }
        g->textures[h] = std::move(tm);
    }
    *pp = h;
    c.rax = h ? (uint32_t)S_OK : (uint32_t)E_FAIL;
    return h ? S_OK : E_FAIL;
}
HRESULT tramp_create_texture1d(ac::CPUContext& c) { return tramp_create_texture_nd(c, kObjTexture1D, 32); }
HRESULT tramp_create_texture3d(ac::CPUContext& c) { return tramp_create_texture_nd(c, kObjTexture3D, 36); }
HRESULT tramp_create_texture2d(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    auto* pp = reinterpret_cast<uint64_t*>(c.r9 ? xlate(c.r9) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    *pp = create_texture(reinterpret_cast<const void*>(c.rdx ? xlate(c.rdx) : 0),
                         reinterpret_cast<const void*>(c.r8 ? xlate(c.r8) : 0));
    c.rax = *pp ? (uint32_t)S_OK : (uint32_t)E_FAIL;
    return *pp ? S_OK : E_FAIL;
}

HRESULT tramp_create_srv(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    auto* pp = reinterpret_cast<uint64_t*>(c.r9 ? xlate(c.r9) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    const uint64_t h = make_obj(reinterpret_cast<uint64_t>(vk_child_vtbl()), kObjSRV);
    if (h && g) {
        SrvMeta sm{};
        sm.resource = c.rdx;
        if (c.r8) {
            const auto* d = reinterpret_cast<const uint8_t*>(xlate(c.r8));
            sm.dxgi_format = *reinterpret_cast<const uint32_t*>(d + 0);
            sm.view_dim = *reinterpret_cast<const uint32_t*>(d + 4);
            if (sm.view_dim == 1u || sm.view_dim == 11u) {
                sm.first_elem = *reinterpret_cast<const uint32_t*>(d + 8);
                sm.num_elems  = *reinterpret_cast<const uint32_t*>(d + 12);
                if (sm.view_dim == 11u) sm.buf_flags = *reinterpret_cast<const uint32_t*>(d + 16);
            } else if (sm.view_dim == 4u || sm.view_dim == 8u || sm.view_dim == 9u) {
                sm.base_mip = *reinterpret_cast<const uint32_t*>(d + 8);
                sm.mip_cnt  = *reinterpret_cast<const uint32_t*>(d + 12);
            } else if (sm.view_dim == 5u) {
                sm.base_mip    = *reinterpret_cast<const uint32_t*>(d + 8);
                sm.mip_cnt     = *reinterpret_cast<const uint32_t*>(d + 12);
                sm.first_slice = *reinterpret_cast<const uint32_t*>(d + 16);
                sm.slice_cnt   = *reinterpret_cast<const uint32_t*>(d + 20);
            } else if (sm.view_dim == 10u) {
                sm.base_mip    = *reinterpret_cast<const uint32_t*>(d + 8);
                sm.mip_cnt     = *reinterpret_cast<const uint32_t*>(d + 12);
                sm.first_slice = *reinterpret_cast<const uint32_t*>(d + 16);
                const uint32_t nc = *reinterpret_cast<const uint32_t*>(d + 20);
                sm.slice_cnt   = nc ? (nc * 6u) : 0u;
            }
        }
        g->srvs[h] = sm;
        if (sm.resource) addref_obj_locked(sm.resource);
    }
    *pp = h;
    c.rax = h ? (uint32_t)S_OK : (uint32_t)E_FAIL; return h ? S_OK : E_FAIL;
}
HRESULT tramp_create_uav(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    auto* pp = reinterpret_cast<uint64_t*>(c.r9 ? xlate(c.r9) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    const uint64_t h = make_obj(reinterpret_cast<uint64_t>(vk_child_vtbl()), kObjUAVLocal);
    if (h && g) {
        UavMeta um{};
        um.resource = c.rdx;
        if (c.r8) {
            const auto* d = reinterpret_cast<const uint8_t*>(xlate(c.r8));
            um.dxgi_format = *reinterpret_cast<const uint32_t*>(d + 0);
            um.view_dim = *reinterpret_cast<const uint32_t*>(d + 4);
            if (um.view_dim == 1u) {
                um.first_elem = *reinterpret_cast<const uint32_t*>(d + 8);
                um.num_elems  = *reinterpret_cast<const uint32_t*>(d + 12);
                um.buf_flags  = *reinterpret_cast<const uint32_t*>(d + 16);
            }
        }
        g->uavs[h] = um;
        if (um.resource) addref_obj_locked(um.resource);
    }
    *pp = h;
    c.rax = h ? (uint32_t)S_OK : (uint32_t)E_FAIL; return h ? S_OK : E_FAIL;
}
HRESULT tramp_create_rtv(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    auto* pp = reinterpret_cast<uint64_t*>(c.r9 ? xlate(c.r9) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    const uint64_t h = make_obj(reinterpret_cast<uint64_t>(vk_child_vtbl()), kObjRTV);
    if (h && g) {
        RtvMeta rm{};
        rm.resource = c.rdx;
        if (c.r8) {
            const auto* d = reinterpret_cast<const uint8_t*>(xlate(c.r8));
            rm.dxgi_format = *reinterpret_cast<const uint32_t*>(d + 0);
            rm.view_dim    = *reinterpret_cast<const uint32_t*>(d + 4);
            if (rm.view_dim == 4u) {
                rm.mip = *reinterpret_cast<const uint32_t*>(d + 8);
            } else if (rm.view_dim == 5u) {
                rm.mip         = *reinterpret_cast<const uint32_t*>(d + 8);
                rm.first_slice = *reinterpret_cast<const uint32_t*>(d + 12);
                rm.slice_cnt   = std::max(1u, *reinterpret_cast<const uint32_t*>(d + 16));
            } else if (rm.view_dim == 7u) {
                rm.first_slice = *reinterpret_cast<const uint32_t*>(d + 8);
                rm.slice_cnt   = std::max(1u, *reinterpret_cast<const uint32_t*>(d + 12));
            }
        }
        auto tit = g->textures.find(c.rdx);
        if (tit != g->textures.end() && tit->second.swapchain_owned) {
            rm.is_swapchain = true;
            rm.sc_index = (uint32_t)obj(c.rdx)->aux;
        }
        g->rtvs[h] = rm;
        if (rm.resource && !rm.is_swapchain) addref_obj_locked(rm.resource);
        static uint32_t s_rtv_logs = 0;
        if (s_rtv_logs < 8u) {
            s_rtv_logs++;
            uint32_t rw = 0, rh = 0, rfmt = 0, rbf = 0;
            auto tit = g->textures.find(c.rdx);
            if (tit != g->textures.end()) {
                rw = tit->second.width; rh = tit->second.height;
                rfmt = (uint32_t)tit->second.dxgi_format; rbf = tit->second.bind_flags;
            }
            VKLOG("CreateRTV #%u: rtv=0x%llx res=0x%llx(sc=%d %ux%u fmt=%u bind=0x%x) desc_fmt=%u",
                  s_rtv_logs, (unsigned long long)h, (unsigned long long)c.rdx,
                  (int)rm.is_swapchain, rw, rh, rfmt, rbf, rm.dxgi_format);
        }
    }
    *pp = h;
    c.rax = h ? (uint32_t)S_OK : (uint32_t)E_FAIL; return h ? S_OK : E_FAIL;
}
HRESULT tramp_create_dsv(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    auto* pp = reinterpret_cast<uint64_t*>(c.r9 ? xlate(c.r9) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    const uint64_t h = make_obj(reinterpret_cast<uint64_t>(vk_child_vtbl()), kObjDSV);
    if (h && g) {
        DsvMeta dm{};
        dm.resource = c.rdx;
        if (c.r8) {
            const auto* d = reinterpret_cast<const uint8_t*>(xlate(c.r8));
            dm.dxgi_format = *reinterpret_cast<const uint32_t*>(d + 0);
            dm.view_dim    = *reinterpret_cast<const uint32_t*>(d + 4);
            if (dm.view_dim == 3u) {
                dm.mip = *reinterpret_cast<const uint32_t*>(d + 12);
            } else if (dm.view_dim == 4u) {
                dm.mip         = *reinterpret_cast<const uint32_t*>(d + 12);
                dm.first_slice = *reinterpret_cast<const uint32_t*>(d + 16);
                dm.slice_cnt   = std::max(1u, *reinterpret_cast<const uint32_t*>(d + 20));
            }
        }
        g->dsvs[h] = dm;
        if (dm.resource) addref_obj_locked(dm.resource);
        static uint32_t s_dsv_logs = 0;
        if (s_dsv_logs < 8u) {
            s_dsv_logs++;
            uint32_t dw = 0, dh = 0, dfmt = 0, dbf = 0;
            auto tit = g->textures.find(c.rdx);
            if (tit != g->textures.end()) {
                dw = tit->second.width; dh = tit->second.height;
                dfmt = (uint32_t)tit->second.dxgi_format; dbf = tit->second.bind_flags;
            }
            VKLOG("CreateDSV #%u: dsv=0x%llx res=0x%llx(%ux%u fmt=%u bind=0x%x) desc_fmt=%u",
                  s_dsv_logs, (unsigned long long)h, (unsigned long long)c.rdx, dw, dh, dfmt, dbf, dm.dxgi_format);
        }
    }
    *pp = h;
    c.rax = h ? (uint32_t)S_OK : (uint32_t)E_FAIL; return h ? S_OK : E_FAIL;
}

void extract_dxbc_isgn_params(const uint8_t* p, uint64_t n, std::vector<IsgnParam>& out) {
    out.clear();
    if (!p || n < 36 || p[0] != 'D' || p[1] != 'X' || p[2] != 'B' || p[3] != 'C') return;
    uint32_t nc = 0;
    std::memcpy(&nc, p + 28, 4);
    for (uint32_t k = 0; k < std::min<uint32_t>(nc, 16u) && (36u + k * 4u) <= n; ++k) {
        uint32_t co = 0;
        std::memcpy(&co, p + 32 + k * 4, 4);
        if (co + 16u > n) continue;
        if (std::memcmp(p + co, "ISGN", 4) != 0 && std::memcmp(p + co, "ISG1", 4) != 0) continue;
        const bool isg1 = (p[co + 3] == '1');
        uint32_t cnt = 0;
        std::memcpy(&cnt, p + co + 8, 4);
        const uint32_t esz = isg1 ? 32u : 24u;
        const uint32_t data_base = co + 8u;
        if (data_base + 8u + (uint64_t)cnt * esz > n) break;
        for (uint32_t i = 0; i < cnt; ++i) {
            const uint32_t eo = data_base + 8u + i * esz + (isg1 ? 4u : 0u);
            uint32_t name_off = 0, sem_idx = 0, reg = 0;
            std::memcpy(&name_off, p + eo + 0, 4);
            std::memcpy(&sem_idx, p + eo + 4, 4);
            std::memcpy(&reg, p + eo + 16, 4);
            if (data_base + name_off >= n) continue;
            const char* sname = reinterpret_cast<const char*>(p + data_base + name_off);
            out.push_back({std::string(sname, strnlen(sname, 63)), sem_idx, reg});
        }
        break;
    }
}

void parse_dxbc_isgn(const uint8_t* p, uint64_t n, std::vector<InputElementMeta>& elems) {
    std::vector<IsgnParam> params;
    extract_dxbc_isgn_params(p, n, params);
    for (const auto& ip : params) {
        for (auto& el : elems) {
            if (el.semantic_index == ip.semantic_index &&
                strcasecmp(el.semantic_name.c_str(), ip.semantic_name.c_str()) == 0) {
                el.location = (int32_t)ip.reg;
            }
        }
    }
}

HRESULT tramp_create_input_layout(ac::CPUContext& c) {
    // CreateInputLayout(this, pDescs, NumElements, pBytecode, BytecodeLength, ppInputLayout)
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    uint64_t arg5 = host_arg(c, 5);
    auto* pp = reinterpret_cast<uint64_t*>(arg5 ? xlate(arg5) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    const uint64_t h = make_obj(reinterpret_cast<uint64_t>(vk_child_vtbl()), kObjInputLayout);
    if (h && g && c.rdx && c.r8 > 0 && c.r8 <= 32u) {
        InputLayoutMeta ilm{};
        const auto* base = reinterpret_cast<const uint8_t*>(xlate(c.rdx));
        const uint32_t num = (uint32_t)c.r8;
        ilm.elements.reserve(num);
        for (uint32_t i = 0; i < num; ++i) {
            const uint8_t* e = base + i * 32u;
            InputElementMeta m{};
            uint64_t sn_ptr = 0;
            std::memcpy(&sn_ptr, e + 0, 8);
            if (sn_ptr) {
                const char* s = reinterpret_cast<const char*>(xlate(sn_ptr));
                if (s) m.semantic_name.assign(s, strnlen(s, 63));
            }
            std::memcpy(&m.semantic_index, e + 8, 4);
            std::memcpy(&m.dxgi_format, e + 12, 4);
            std::memcpy(&m.input_slot, e + 16, 4);
            std::memcpy(&m.aligned_byte_offset, e + 20, 4);
            std::memcpy(&m.input_slot_class, e + 24, 4);
            std::memcpy(&m.instance_step_rate, e + 28, 4);
            ilm.elements.push_back(std::move(m));
        }
        const uint64_t bc_n = host_arg(c, 4);
        const auto* bc = c.r9 ? reinterpret_cast<const uint8_t*>(xlate(c.r9)) : nullptr;
        parse_dxbc_isgn(bc, bc_n, ilm.elements);
        static uint32_t s_il_logs = 0;
        if (s_il_logs < 4u) {
            s_il_logs++;
            std::string desc;
            for (const auto& el : ilm.elements) {
                char buf[96];
                std::snprintf(buf, sizeof(buf), " [%s%u fmt=%u sl=%u off=0x%x loc=%d]",
                              el.semantic_name.c_str(), el.semantic_index, el.dxgi_format,
                              el.input_slot, el.aligned_byte_offset, el.location);
                desc += buf;
            }
            VKLOG("CreateInputLayout #%u (n=%zu):%s", s_il_logs, ilm.elements.size(), desc.c_str());
        }
        g->input_layouts[h] = std::move(ilm);
    }
    *pp = h;
    c.rax = h ? (uint32_t)S_OK : (uint32_t)E_FAIL; return h ? S_OK : E_FAIL;
}

HRESULT tramp_create_shader(ac::CPUContext& c, uint64_t kind, uint32_t stage) {
    uint64_t arg4 = host_arg(c, 4);
    auto* pp = reinterpret_cast<uint64_t*>(arg4 ? xlate(arg4) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    uint64_t hash = 1469598103934665603ull;
    const auto* p = reinterpret_cast<const uint8_t*>(c.rdx ? xlate(c.rdx) : 0);
    const uint64_t n = c.r8;
    for (uint64_t i = 0; i < n && p; ++i) { hash ^= p[i]; hash *= 1099511628211ull; }
    if (g) {
        std::lock_guard<std::recursive_mutex> lk(g_mtx);
        g->shader_stats.total++;
        g->shader_stats.total_bytes += n;
        if (p && n >= 32 && p[0] == 'D' && p[1] == 'X' && p[2] == 'B' && p[3] == 'C') {
            g->shader_stats.dxbc++;
            uint32_t nc = 0;
            std::memcpy(&nc, p + 28, 4);
            bool found_stage = false;
            for (uint32_t k = 0; k < std::min<uint32_t>(nc, 16) && (36u + k * 4u) <= n; ++k) {
                uint32_t co = 0;
                std::memcpy(&co, p + 32 + k * 4, 4);
                if (co + 12u <= n && p[co] == 'S' && p[co + 1] == 'H' &&
                    ((p[co + 2] == 'D' && p[co + 3] == 'R') || (p[co + 2] == 'E' && p[co + 3] == 'X'))) {
                    uint32_t ver = 0;
                    std::memcpy(&ver, p + co + 8, 4);
                    uint32_t t = (ver >> 16) & 0xFFFFu;
                    if (t == 0) g->shader_stats.ps++;
                    else if (t == 1) g->shader_stats.vs++;
                    else if (t == 2) g->shader_stats.gs++;
                    else if (t == 3) g->shader_stats.hs++;
                    else if (t == 4) g->shader_stats.ds++;
                    else if (t == 5) g->shader_stats.cs++;
                    else g->shader_stats.unk++;
                    found_stage = true;
                    break;
                }
            }
            if (!found_stage) g->shader_stats.unk++;
        } else {
            g->shader_stats.non_dxbc++;
        }
        if (g->initialized) {
            auto sit = g->shaders.find(hash);
            if (sit == g->shaders.end()) {
                vk_get_shader_module(hash, stage);
                sit = g->shaders.find(hash);
            }
            if (stage == 0 && p && n >= 36) {
                if (sit != g->shaders.end() && sit->second.isgn.empty()) {
                    extract_dxbc_isgn_params(p, n, sit->second.isgn);
                }
            }
        }
    }
    *pp = make_obj(reinterpret_cast<uint64_t>(vk_child_vtbl()), kind, hash);
    c.rax = *pp ? (uint32_t)S_OK : (uint32_t)E_FAIL;
    return *pp ? S_OK : E_FAIL;
}
HRESULT tramp_create_vs(ac::CPUContext& c) { return tramp_create_shader(c, kObjVertexShader, 0); }
HRESULT tramp_create_ps(ac::CPUContext& c) { return tramp_create_shader(c, kObjPixelShader, 1); }
HRESULT tramp_create_cs(ac::CPUContext& c) { return tramp_create_shader(c, kObjComputeShader, 2); }
HRESULT tramp_create_gs(ac::CPUContext& c) { return tramp_create_shader(c, kObjGeometryShaderLocal, 3); }
HRESULT tramp_create_hs(ac::CPUContext& c) { return tramp_create_shader(c, kObjHullShaderLocal, 4); }
HRESULT tramp_create_ds(ac::CPUContext& c) { return tramp_create_shader(c, kObjDomainShaderLocal, 5); }
HRESULT tramp_create_gs_so(ac::CPUContext& c) {
    uint64_t arg9 = host_arg(c, 9);
    auto* pp = reinterpret_cast<uint64_t*>(arg9 ? xlate(arg9) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    *pp = make_obj(reinterpret_cast<uint64_t>(vk_child_vtbl()), kObjVertexShader);
    c.rax = *pp ? (uint32_t)S_OK : (uint32_t)E_FAIL; return *pp ? S_OK : E_FAIL;
}
HRESULT tramp_create_class_linkage(ac::CPUContext& c) {
    auto* pp = reinterpret_cast<uint64_t*>(c.rdx ? xlate(c.rdx) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    *pp = make_obj(reinterpret_cast<uint64_t>(vk_child_vtbl()), kObjSampler);
    c.rax = *pp ? (uint32_t)S_OK : (uint32_t)E_FAIL; return *pp ? S_OK : E_FAIL;
}

HRESULT tramp_create_state(ac::CPUContext& c) {
    auto* pp = reinterpret_cast<uint64_t*>(c.r8 ? xlate(c.r8) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    *pp = make_obj(reinterpret_cast<uint64_t>(vk_child_vtbl()), kObjSampler);
    c.rax = *pp ? (uint32_t)S_OK : (uint32_t)E_FAIL;
    return *pp ? S_OK : E_FAIL;
}
static HRESULT create_query_impl(ac::CPUContext& c, bool is_predicate, bool is_counter) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    if (!c.rdx) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    const auto* desc = reinterpret_cast<const uint32_t*>(xlate(c.rdx));
    const uint32_t qtype = desc[0];
    const uint32_t misc = desc[1];
    if (g) {
        const uint64_t key = (uint64_t(is_predicate ? 1u : (is_counter ? 2u : 0u)) << 32) | qtype;
        if (g->logged_query_types.insert(key).second) {
            VKLOG("CreateQuery%s type=%u misc=0x%x",
                  is_predicate ? "(Predicate)" : (is_counter ? "(Counter)" : ""),
                  qtype, misc);
        }
    }
    if (!c.r8) { c.rax = (uint32_t)S_FALSE; return S_FALSE; }
    auto* pp = reinterpret_cast<uint64_t*>(xlate(c.r8));
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    const uint64_t h = make_obj(reinterpret_cast<uint64_t>(vk_child_vtbl()), kObjQueryLocal, qtype);
    if (h && g) {
        QueryMeta qm{};
        qm.query_type = qtype;
        qm.misc_flags = misc;
        qm.is_predicate = is_predicate;
        qm.is_counter = is_counter;
        g->queries[h] = qm;
    }
    *pp = h;
    c.rax = h ? (uint32_t)S_OK : (uint32_t)E_FAIL;
    return h ? S_OK : E_FAIL;
}
HRESULT tramp_create_query(ac::CPUContext& c) { return create_query_impl(c, false, false); }
HRESULT tramp_create_predicate(ac::CPUContext& c) { return create_query_impl(c, true, false); }
HRESULT tramp_create_counter(ac::CPUContext& c) { return create_query_impl(c, false, true); }
HRESULT tramp_begin_query(ac::CPUContext& c) {
    if (!c.rdx) { c.rax = S_OK; return S_OK; }
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    if (g) {
        auto it = g->queries.find(c.rdx);
        if (it != g->queries.end()) it->second.begin_count++;
    }
    c.rax = S_OK;
    return S_OK;
}
HRESULT tramp_end_query(ac::CPUContext& c) {
    if (!c.rdx) { c.rax = S_OK; return S_OK; }
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    if (g) {
        auto it = g->queries.find(c.rdx);
        if (it != g->queries.end()) it->second.end_qpc = now_qpc();
    }
    c.rax = S_OK;
    return S_OK;
}
HRESULT tramp_get_data(ac::CPUContext& c) {
    const uint64_t qh = c.rdx;
    uint8_t* dst = reinterpret_cast<uint8_t*>(c.r8 ? xlate(c.r8) : 0);
    const uint32_t data_size = (uint32_t)c.r9;
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    bool found = false;
    QueryMeta qm{};
    if (g && qh) {
        auto it = g->queries.find(qh);
        if (it != g->queries.end()) {
            qm = it->second;
            found = true;
        }
    }
    if (dst && data_size > 0u) {
        std::memset(dst, 0, data_size);
        if (found && !qm.is_predicate && !qm.is_counter) {
            if (qm.query_type == 0u) { // D3D11_QUERY_EVENT
                if (data_size >= 4u) {
                    const uint32_t one = 1u;
                    std::memcpy(dst, &one, 4);
                }
            } else if (qm.query_type == 2u) { // D3D11_QUERY_TIMESTAMP
                if (data_size >= 8u) {
                    const uint64_t ts = qm.end_qpc ? qm.end_qpc : now_qpc();
                    std::memcpy(dst, &ts, 8);
                }
            } else if (qm.query_type == 3u) { // D3D11_QUERY_TIMESTAMP_DISJOINT
                if (data_size >= 8u) {
                    const uint64_t freq = 10000000ull; // matches now_qpc() / QueryPerformanceFrequency
                    std::memcpy(dst, &freq, 8);
                }
                // Disjoint BOOL at +8 stays 0 (FALSE) from memset above.
            } else if (g) {
                const uint64_t key = (0x80ull << 32) | qm.query_type;
                if (g->logged_query_types.insert(key).second) {
                    VKLOG("GetData unhandled query type=%u size=%u (zero-filled)", qm.query_type, data_size);
                }
            }
        } else if (found && g) {
            const uint64_t key = ((qm.is_predicate ? 0x81ull : 0x82ull) << 32) | qm.query_type;
            if (g->logged_query_types.insert(key).second) {
                VKLOG("GetData %s type=%u size=%u (zero-filled)",
                      qm.is_predicate ? "predicate" : "counter", qm.query_type, data_size);
            }
        } else if (g) {
            const uint64_t key = (0x83ull << 32) | (qh & 0xFFFFFFFFull);
            if (g->logged_query_types.size() < 256u && g->logged_query_types.insert(key).second) {
                VKLOG("GetData unknown handle=0x%llx size=%u (zero-filled)",
                      (unsigned long long)qh, data_size);
            }
        }
    }
    c.rax = S_OK;
    return S_OK;
}
HRESULT tramp_create_sampler(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    auto* pp = reinterpret_cast<uint64_t*>(c.r8 ? xlate(c.r8) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    const uint64_t h = make_obj(reinterpret_cast<uint64_t>(vk_child_vtbl()), kObjSampler);
    if (h && g && c.rdx) {
        SamplerMeta sm{};
        std::memcpy(sm.desc_bytes, reinterpret_cast<const void*>(xlate(c.rdx)), sizeof(sm.desc_bytes));
        g->samplers[h] = sm;
    }
    *pp = h;
    c.rax = h ? (uint32_t)S_OK : (uint32_t)E_FAIL;
    return h ? S_OK : E_FAIL;
}
HRESULT tramp_create_blend(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    auto* pp = reinterpret_cast<uint64_t*>(c.r8 ? xlate(c.r8) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    const uint64_t h = make_obj(reinterpret_cast<uint64_t>(vk_child_vtbl()), kObjBlend);
    if (h && g && c.rdx) {
        BlendStateMeta bm{};
        std::memcpy(bm.desc_bytes, reinterpret_cast<const void*>(xlate(c.rdx)), sizeof(bm.desc_bytes));
        g->blend_states[h] = bm;
    }
    *pp = h;
    c.rax = h ? (uint32_t)S_OK : (uint32_t)E_FAIL;
    return h ? S_OK : E_FAIL;
}
HRESULT tramp_create_rasterizer(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    auto* pp = reinterpret_cast<uint64_t*>(c.r8 ? xlate(c.r8) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    const uint64_t h = make_obj(reinterpret_cast<uint64_t>(vk_child_vtbl()), kObjRasterizer);
    if (h && g && c.rdx) {
        RasterStateMeta rm{};
        std::memcpy(rm.desc_bytes, reinterpret_cast<const void*>(xlate(c.rdx)), sizeof(rm.desc_bytes));
        g->rs_states[h] = rm;
    }
    *pp = h;
    c.rax = h ? (uint32_t)S_OK : (uint32_t)E_FAIL;
    return h ? S_OK : E_FAIL;
}
HRESULT tramp_create_depthstencil(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    auto* pp = reinterpret_cast<uint64_t*>(c.r8 ? xlate(c.r8) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    const uint64_t h = make_obj(reinterpret_cast<uint64_t>(vk_child_vtbl()), kObjDepthStencil);
    if (h && g && c.rdx) {
        DepthStencilMeta dm{};
        std::memcpy(dm.desc_bytes, reinterpret_cast<const void*>(xlate(c.rdx)), sizeof(dm.desc_bytes));
        g->ds_states[h] = dm;
    }
    *pp = h;
    c.rax = h ? (uint32_t)S_OK : (uint32_t)E_FAIL;
    return h ? S_OK : E_FAIL;
}

// Context state/draw trampolines
HRESULT tramp_map(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    const uint64_t res = c.rdx;
    const uint32_t subres = (uint32_t)c.r8;
    const uint32_t map_type = (uint32_t)c.r9;
    const uint32_t map_flags = (uint32_t)host_arg(c, 4);
    uint64_t arg5 = host_arg(c, 5);
    auto* mapped = reinterpret_cast<uint8_t*>(arg5 ? xlate(arg5) : 0);
    if (!mapped) { c.rax = (uint32_t)E_POINTER; return E_POINTER; }
    std::memset(mapped, 0, 16);
    if (g) {
        auto it = g->buffers.find(res);
        if (it != g->buffers.end()) {
            if (it->second.mapped) {
                static constexpr uint64_t kMaxSnapBufSize = 4ull << 20;
                auto pool_acquire = [&](size_t need) -> SnapBuf {
                    SnapBuf b;
                    size_t best_idx = g->snap_pool.size();
                    for (size_t i = 0; i < g->snap_pool.size(); ++i) {
                        if (g->snap_pool[i].cap >= need) {
                            if (best_idx == g->snap_pool.size() || g->snap_pool[i].cap < g->snap_pool[best_idx].cap)
                                best_idx = i;
                        }
                    }
                    if (best_idx < g->snap_pool.size()) {
                        b = std::move(g->snap_pool[best_idx]);
                        g->snap_pool[best_idx] = std::move(g->snap_pool.back());
                        g->snap_pool.pop_back();
                        b.len = need;
                        g->snap_pool_hits++;
                        return b;
                    }
                    b.ensure_nozero(need);
                    g->snap_pool_allocs++;
                    return b;
                };
                auto cit_m = g->ctx_states.find(c.rcx);
                const bool is_def_m = (cit_m != g->ctx_states.end() && cit_m->second.is_deferred);
                if (map_type == 4u && it->second.size > 0u && it->second.size <= kMaxSnapBufSize &&
                    g->initialized && g->dyn_buf && g->dyn_mapped) {
                    VkState::PendingMapSnap snap{};
                    snap.ctx = c.rcx;
                    snap.res = res;
                    snap.map_type = 4u;
                    snap.shadow = pool_acquire((size_t)it->second.size);
                    for (auto pit = g->pending_map_snaps.begin(); pit != g->pending_map_snaps.end(); ++pit) {
                        if (pit->ctx == c.rcx && pit->res == res) {
                            if (pit->shadow.cap > 0 && g->snap_pool.size() < 48u) g->snap_pool.push_back(std::move(pit->shadow));
                            g->pending_map_snaps.erase(pit);
                            break;
                        }
                    }
                    void* ptr = snap.shadow.ptr;
                    if (!ptr) { c.rax = E_FAIL; return E_FAIL; }
                    std::memset(ptr, 0, (size_t)it->second.size);
                    g->pending_map_snaps.push_back(std::move(snap));
                    *reinterpret_cast<void**>(mapped) = ptr;
                    *reinterpret_cast<uint32_t*>(mapped + 8) = 0;
                    *reinterpret_cast<uint32_t*>(mapped + 12) = 0;
                    c.rax = S_OK;
                    return S_OK;
                }
                if (map_type == 5u && it->second.size > 0u && it->second.size <= kMaxSnapBufSize &&
                    g->initialized && g->dyn_buf && g->dyn_mapped) {
                    const size_t bsz = (size_t)it->second.size;
                    if (!it->second.has_cpu_mirror || it->second.cpu_mirror.len != bsz) {
                        it->second.cpu_mirror.ensure_nozero(bsz);
                        if (it->second.cpu_mirror.ptr) {
                            std::memcpy(it->second.cpu_mirror.ptr, it->second.mapped, bsz);
                            it->second.has_cpu_mirror = true;
                            it->second.m5_shadow_synced = false;
                        }
                    }
                    VkState::PendingMapSnap snap{};
                    snap.ctx = c.rcx;
                    snap.res = res;
                    snap.map_type = 5u;
                    if (!is_def_m && it->second.m5_shadow_synced && it->second.m5_shadow.ptr &&
                        it->second.m5_shadow.len == bsz) {
                        // Reuse the byte-identical shadow from the prior Unmap(5) (zero 3 MiB memcpy).
                        snap.shadow = std::move(it->second.m5_shadow);
                        it->second.m5_shadow_synced = false;
                        g->snap_pool_hits++;
                    } else {
                        snap.shadow = pool_acquire(bsz);
                        if (!snap.shadow.ptr || !it->second.cpu_mirror.ptr) { c.rax = E_FAIL; return E_FAIL; }
                        std::memcpy(snap.shadow.ptr, it->second.cpu_mirror.ptr, bsz);
                        g->m5_copy_bytes += bsz;
                    }
                    for (auto pit = g->pending_map_snaps.begin(); pit != g->pending_map_snaps.end(); ++pit) {
                        if (pit->ctx == c.rcx && pit->res == res) {
                            if (pit->shadow.cap > 0 && g->snap_pool.size() < 48u) g->snap_pool.push_back(std::move(pit->shadow));
                            g->pending_map_snaps.erase(pit);
                            break;
                        }
                    }
                    void* ptr = snap.shadow.ptr;
                    g->pending_map_snaps.push_back(std::move(snap));
                    *reinterpret_cast<void**>(mapped) = ptr;
                    *reinterpret_cast<uint32_t*>(mapped + 8) = 0;
                    *reinterpret_cast<uint32_t*>(mapped + 12) = 0;
                    c.rax = S_OK;
                    return S_OK;
                }
                *reinterpret_cast<void**>(mapped) = it->second.mapped;
                *reinterpret_cast<uint32_t*>(mapped + 8) = 0;
                *reinterpret_cast<uint32_t*>(mapped + 12) = 0;
                c.rax = S_OK;
                return S_OK;
            }
            static uint32_t s_bfail = 0;
            if (s_bfail++ < 8u) {
                VKWARN("Map fail: buffer 0x%llx size=%llu bind=0x%llx mapped=null subres=%u type=%u flags=0x%x",
                       (unsigned long long)res, (unsigned long long)it->second.size,
                       (unsigned long long)it->second.bind_flags, subres, map_type, map_flags);
            }
            c.rax = E_FAIL;
            return E_FAIL;
        }
        auto tit = g->textures.find(res);
        if (tit != g->textures.end() && tit->second.has_desc) {
            const uint64_t kind = obj_kind(res);
            const uint8_t* d = tit->second.desc_bytes;
            uint32_t w = *reinterpret_cast<const uint32_t*>(d + 0);
            uint32_t h = 1u, dep = 1u, mips = 1u, fmt = 0u;
            if (kind == kObjTexture1D) {
                mips = *reinterpret_cast<const uint32_t*>(d + 4);
                fmt = *reinterpret_cast<const uint32_t*>(d + 12);
            } else if (kind == kObjTexture3D) {
                h = *reinterpret_cast<const uint32_t*>(d + 4);
                dep = *reinterpret_cast<const uint32_t*>(d + 8);
                mips = *reinterpret_cast<const uint32_t*>(d + 12);
                fmt = *reinterpret_cast<const uint32_t*>(d + 16);
            } else {
                h = *reinterpret_cast<const uint32_t*>(d + 4);
                mips = *reinterpret_cast<const uint32_t*>(d + 8);
                fmt = *reinterpret_cast<const uint32_t*>(d + 16);
            }
            mips = std::max(1u, std::min(mips ? mips : 1u, 16u));
            const uint32_t mip = subres % mips;
            const uint32_t mw = std::max(1u, w >> mip);
            const uint32_t mh = std::max(1u, h >> mip);
            const uint32_t md = std::max(1u, dep >> mip);
            uint32_t row_pitch = 0u, depth_pitch = 0u;
            const uint32_t blk = dxgi_bcn_block_bytes(fmt);
            const uint32_t bpp = dxgi_uncompressed_bpp(fmt);
            if (blk) {
                row_pitch = ((mw + 3u) / 4u) * blk;
                depth_pitch = row_pitch * ((mh + 3u) / 4u);
            } else if (bpp) {
                row_pitch = mw * bpp;
                depth_pitch = row_pitch * mh;
            }
            const uint64_t total = (uint64_t)depth_pitch * (uint64_t)md;
            if (total == 0u || total > (256ull << 20)) {
                static uint32_t s_tfail = 0;
                if (s_tfail++ < 8u) {
                    VKWARN("Map fail: tex kind=%llu %ux%ux%u mip=%u dxgi=%u total=%llu subres=%u type=%u flags=0x%x",
                           (unsigned long long)kind, w, h, dep, mip, fmt,
                           (unsigned long long)total, subres, map_type, map_flags);
                }
                c.rax = E_FAIL;
                return E_FAIL;
            }
            auto& buf = tit->second.cpu_staging[subres];
            if (buf.size() < total) buf.assign((size_t)total, 0u);
            static uint32_t s_tok = 0;
            if (s_tok++ == 0u) {
                VKLOG("first Map(tex kind=%llu %ux%ux%u mip=%u dxgi=%u row=%u depth=%u type=%u) [STUB:tex-cpu-staging]",
                      (unsigned long long)kind, w, h, dep, mip, fmt, row_pitch, depth_pitch, map_type);
            }
            *reinterpret_cast<void**>(mapped) = buf.data();
            *reinterpret_cast<uint32_t*>(mapped + 8) = row_pitch;
            *reinterpret_cast<uint32_t*>(mapped + 12) = depth_pitch;
            c.rax = S_OK;
            return S_OK;
        }
    }
    static uint32_t s_ufail = 0;
    if (s_ufail++ < 8u) {
        VKWARN("Map fail: unknown res=0x%llx kind=%llu subres=%u type=%u flags=0x%x",
               (unsigned long long)res, (unsigned long long)obj_kind(res), subres, map_type, map_flags);
    }
    c.rax = E_FAIL;
    return E_FAIL;
}

void submit_cmd_op(uint64_t ctx_handle, const CmdOp& op);

HRESULT tramp_unmap(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    if (!g || !g->initialized || !g->device) { c.rax = S_OK; return S_OK; }
    const uint64_t res = c.rdx;
    const uint32_t subres = (uint32_t)c.r8;
    if (subres == 0u) {
        for (auto pit = g->pending_map_snaps.begin(); pit != g->pending_map_snaps.end(); ++pit) {
            if (pit->ctx == c.rcx && pit->res == res) {
                const uint32_t snap_type = pit->map_type;
                SnapBuf data = std::move(pit->shadow);
                g->pending_map_snaps.erase(pit);
                auto pool_release = [&](SnapBuf&& b) {
                    if (b.cap > 0 && g->snap_pool.size() < 48u) {
                        g->snap_pool.push_back(std::move(b));
                    }
                };
                auto bit = g->buffers.find(res);
                if (bit != g->buffers.end() && bit->second.buffer && !data.empty()) {
                    auto cit = g->ctx_states.find(c.rcx);
                    const bool is_def = (cit != g->ctx_states.end() && cit->second.is_deferred);
                    if (snap_type == 5u && bit->second.has_cpu_mirror && bit->second.cpu_mirror.len == data.len) {
                        // Diff 4 KiB pages so WRITE_NO_OVERWRITE replays ONLY newly written ranges without clobbering prior draws.
                        constexpr size_t kPage = 4096u;
                        const size_t sz = data.len;
                        size_t off = 0u;
                        while (off < sz) {
                            size_t pend = std::min(off + kPage, sz);
                            if (std::memcmp(data.ptr + off, bit->second.cpu_mirror.ptr + off, pend - off) == 0) {
                                off = pend;
                                continue;
                            }
                            size_t lo = off, hi = pend;
                            while (hi < sz) {
                                size_t nend = std::min(hi + kPage, sz);
                                if (std::memcmp(data.ptr + hi, bit->second.cpu_mirror.ptr + hi, nend - hi) == 0) break;
                                hi = nend;
                            }
                            const size_t len = hi - lo;
                            std::memcpy(bit->second.cpu_mirror.ptr + lo, data.ptr + lo, len);
                            if (is_def && g->deferred_snaps.size() < 4096u) {
                                const uint64_t sid = g->next_snap_id++;
                                g->deferred_snaps[sid] = std::vector<uint8_t>(data.ptr + lo, data.ptr + hi);
                                CmdOp op{}; op.kind = kCmdCopyBufRegion;
                                op.obj0 = res; op.obj1 = sid; op.u0 = (uint32_t)lo; op.u1 = (uint32_t)len; op.u2 = 1u;
                                submit_cmd_op(c.rcx, op);
                                g->map_discard_snaps++;
                            } else {
                                uint32_t su2 = 0u, sov = 0u; uint64_t sobj = 0u;
                                if (dyn_stage_copy_locked(data.ptr + lo, len, su2, sobj, sov)) {
                                    CmdOp op{}; op.kind = kCmdCopyBufRegion;
                                    op.obj0 = res; op.obj1 = sobj; op.u0 = (uint32_t)lo; op.u1 = (uint32_t)len; op.u2 = su2; op.extra[0] = sov;
                                    submit_cmd_op(c.rcx, op);
                                    g->map_discard_snaps++;
                                } else if (bit->second.mapped) {
                                    std::memcpy(static_cast<uint8_t*>(bit->second.mapped) + lo, data.ptr + lo, len);
                                    g->dyn_fallbacks++;
                                }
                            }
                            off = hi;
                        }
                        if (!is_def && sz == (size_t)bit->second.size && bit->second.cpu_mirror.len == sz) {
                            // data and cpu_mirror are now byte-identical; cache for next Map(5).
                            bit->second.m5_shadow = std::move(data);
                            bit->second.m5_shadow_synced = true;
                        }
                    } else if (is_def && g->deferred_snaps.size() < 4096u) {
                        const uint64_t sid = g->next_snap_id++;
                        const uint32_t sz = (uint32_t)data.len;
                        g->deferred_snaps[sid] = std::vector<uint8_t>(data.ptr, data.ptr + data.len);
                        CmdOp op{}; op.kind = kCmdCopyBufRegion;
                        op.obj0 = res; op.obj1 = sid; op.u0 = 0u; op.u1 = sz; op.u2 = 1u;
                        submit_cmd_op(c.rcx, op);
                        g->map_discard_snaps++;
                    } else {
                        const uint8_t* src_ptr = data.ptr;
                        const size_t src_len = data.len;
                        if (snap_type == 4u && src_len == (size_t)bit->second.size) {
                            // O(1) swap keeps cpu_mirror valid for ALL <=4 MiB WRITE_DISCARD buffers
                            // so subsequent WRITE_NO_OVERWRITE page-diffs never resurrect stale mapped bytes.
                            std::swap(bit->second.cpu_mirror, data);
                            bit->second.has_cpu_mirror = true;
                            bit->second.m5_shadow_synced = false;
                            src_ptr = bit->second.cpu_mirror.ptr;
                        } else if (bit->second.has_cpu_mirror) {
                            bit->second.has_cpu_mirror = false;
                            bit->second.m5_shadow_synced = false;
                        }
                        uint32_t su2 = 0u, sov = 0u; uint64_t sobj = 0u;
                        if (dyn_stage_copy_locked(src_ptr, src_len, su2, sobj, sov)) {
                            CmdOp op{}; op.kind = kCmdCopyBufRegion;
                            op.obj0 = res; op.obj1 = sobj; op.u0 = 0u; op.u1 = (uint32_t)src_len; op.u2 = su2; op.extra[0] = sov;
                            submit_cmd_op(c.rcx, op);
                            g->map_discard_snaps++;
                        } else if (bit->second.mapped) {
                            std::memcpy(bit->second.mapped, src_ptr, src_len);
                            g->dyn_fallbacks++;
                        }
                    }
                }
                pool_release(std::move(data));
                c.rax = S_OK;
                return S_OK;
            }
        }
    }
    if (subres != 0u) { c.rax = S_OK; return S_OK; }
    auto tit = g->textures.find(res);
    if (tit == g->textures.end() || !tit->second.image || tit->second.swapchain_owned) {
        c.rax = S_OK;
        return S_OK;
    }
    auto sit = tit->second.cpu_staging.find(0u);
    if (sit == tit->second.cpu_staging.end() || sit->second.empty()) {
        c.rax = S_OK;
        return S_OK;
    }
    TextureMeta& tm = tit->second;
    const uint32_t w = tm.width, h = tm.height, fmt = (uint32_t)tm.dxgi_format;
    const bool is_bcn = dxgi_is_bcn(fmt);
    const uint32_t bcn_blk = dxgi_bcn_block_bytes(fmt);
    const uint32_t bpp = dxgi_uncompressed_bpp(fmt);
    if (!w || !h || (is_bcn && !g->has_tex_bc) || (!is_bcn && bpp == 0u)) {
        c.rax = S_OK;
        return S_OK;
    }
    const uint32_t row_count = is_bcn ? ((h + 3u) / 4u) : h;
    const uint64_t row_bytes = is_bcn ? ((uint64_t)((w + 3u) / 4u) * bcn_blk) : ((uint64_t)w * bpp);
    const uint64_t bytes = row_bytes * (uint64_t)row_count;
    if (bytes == 0u || bytes > sit->second.size() || bytes > (256ull << 20)) {
        c.rax = S_OK;
        return S_OK;
    }
    VkBufferCreateInfo bci{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO};
    bci.size = bytes;
    bci.usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT;
    VkBuffer staging = VK_NULL_HANDLE;
    VkDeviceMemory smem = VK_NULL_HANDLE;
    if (ok(vkCreateBuffer(g->device, &bci, nullptr, &staging), "staging(unmap)")) {
        VkMemoryRequirements sreq{};
        vkGetBufferMemoryRequirements(g->device, staging, &sreq);
        VkMemoryAllocateInfo smai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
        smai.allocationSize = sreq.size;
        smai.memoryTypeIndex = mem_type(sreq.memoryTypeBits,
                                        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                        VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
        if (smai.memoryTypeIndex != UINT32_MAX &&
            ok(vkAllocateMemory(g->device, &smai, nullptr, &smem), "smem(unmap)") &&
            ok(vkBindBufferMemory(g->device, staging, smem, 0), "sbind(unmap)")) {
            void* mapped = nullptr;
            if (ok(vkMapMemory(g->device, smem, 0, VK_WHOLE_SIZE, 0, &mapped), "smap(unmap)")) {
                std::memcpy(mapped, sit->second.data(), (size_t)bytes);
                vkUnmapMemory(g->device, smem);
                one_shot("unmap_upload", [&](VkCommandBuffer cmd) {
                    const bool undef = (tm.layout == VK_IMAGE_LAYOUT_UNDEFINED);
                    image_barrier(cmd, tm.image,
                                  tm.layout, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                                  undef ? VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT : VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                                  VK_PIPELINE_STAGE_TRANSFER_BIT,
                                  undef ? 0u : (VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT),
                                  VK_ACCESS_TRANSFER_WRITE_BIT);
                    VkBufferImageCopy region{};
                    region.imageSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1};
                    region.imageExtent = {w, h, 1};
                    vkCmdCopyBufferToImage(cmd, staging, tm.image,
                                           VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1, &region);
                    image_barrier(cmd, tm.image,
                                  VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
                                  VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                                  VK_ACCESS_TRANSFER_WRITE_BIT, VK_ACCESS_SHADER_READ_BIT);
                });
                tm.layout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
                const uint64_t nu = ++g->counters.unmap_uploads;
                if (nu <= 4u) {
                    VKLOG("Unmap upload #%llu: %ux%u dxgi=%u %llu B [REAL:tex-unmap-upload]",
                          (unsigned long long)nu, w, h, fmt, (unsigned long long)bytes);
                }
            }
        }
    }
    if (staging) vkDestroyBuffer(g->device, staging, nullptr);
    if (smem) vkFreeMemory(g->device, smem, nullptr);
    c.rax = S_OK;
    return S_OK;
}

static bool dyn_stage_copy_locked(const void* src, size_t len, uint32_t& out_u2, uint64_t& out_obj1, uint32_t& out_ov_off) {
    out_u2 = 0u; out_obj1 = 0u; out_ov_off = 0u;
    if (!g || !g->initialized || !src || len == 0u) return false;
    const uint64_t aligned = (g->dyn_cursor + 255ull) & ~255ull;
    if (g->dyn_buf && g->dyn_mapped && aligned + len <= VkState::kDynSliceSize) {
        const uint64_t g_off = g->dyn_base() + aligned;
        std::memcpy(g->dyn_mapped + g_off, src, len);
        g->dyn_cursor = aligned + len;
        if (g->dyn_cursor > g->dyn_peak) g->dyn_peak = g->dyn_cursor;
        out_u2 = 0u; out_obj1 = g_off;
        return true;
    }
    if constexpr (VkState::kFrames == 1) {
        // Frame-fenced overflow chunk keeps startup bursts (e.g. frame 0) strictly in-order with df=0.
        if (!g->dyn_overflow.empty()) {
            auto& ch = g->dyn_overflow.back();
            const uint64_t oa = (ch.cursor + 255ull) & ~255ull;
            if (ch.mapped && oa + len <= ch.size) {
                std::memcpy(ch.mapped + oa, src, len);
                ch.cursor = oa + len;
                out_u2 = 2u; out_obj1 = g->dyn_overflow.size() - 1u; out_ov_off = (uint32_t)oa;
                return true;
            }
        }
        const uint64_t csz = std::max<uint64_t>((len + 4095ull) & ~4095ull, 4ull << 20);
        VkState::DynOverflowChunk ch{};
        VkBufferCreateInfo dci{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO};
        dci.size = csz; dci.usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT;
        if (ok(vkCreateBuffer(g->device, &dci, nullptr, &ch.buf), "dyn_ov create")) {
            VkMemoryRequirements req{};
            vkGetBufferMemoryRequirements(g->device, ch.buf, &req);
            VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
            mai.allocationSize = req.size;
            mai.memoryTypeIndex = mem_type(req.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
            void* dp = nullptr;
            if (mai.memoryTypeIndex != UINT32_MAX &&
                ok(vkAllocateMemory(g->device, &mai, nullptr, &ch.mem), "dyn_ov mem") &&
                ok(vkBindBufferMemory(g->device, ch.buf, ch.mem, 0), "dyn_ov bind") &&
                ok(vkMapMemory(g->device, ch.mem, 0, VK_WHOLE_SIZE, 0, &dp), "dyn_ov map")) {
                ch.mapped = static_cast<uint8_t*>(dp);
                ch.size = csz;
                std::memcpy(ch.mapped, src, len);
                ch.cursor = len;
                g->dyn_overflow.push_back(ch);
                out_u2 = 2u; out_obj1 = g->dyn_overflow.size() - 1u; out_ov_off = 0u;
                return true;
            }
            if (ch.buf) vkDestroyBuffer(g->device, ch.buf, nullptr);
            if (ch.mem) vkFreeMemory(g->device, ch.mem, nullptr);
        }
    }
    return false;
}

static bool ensure_texture_image_locked(TextureMeta& tm) {
    if (tm.image) return true;
    if (!g || !g->initialized || !g->device || tm.swapchain_owned || tm.is_3d || tm.width == 0 || tm.height == 0) return false;
    if (tm.vk_format == VK_FORMAT_UNDEFINED) return false;
    VkImageCreateInfo ici{VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO};
    ici.flags = tm.is_cube ? VK_IMAGE_CREATE_CUBE_COMPATIBLE_BIT : 0u;
    ici.imageType = VK_IMAGE_TYPE_2D;
    ici.format = tm.vk_format;
    ici.extent = {tm.width, tm.height, 1};
    ici.mipLevels = std::max(1u, tm.alloc_mips);
    ici.arrayLayers = std::max(1u, tm.array_layers);
    ici.samples = VK_SAMPLE_COUNT_1_BIT;
    ici.tiling = VK_IMAGE_TILING_OPTIMAL;
    ici.usage = tm.usage ? tm.usage : (VK_IMAGE_USAGE_SAMPLED_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT);
    ici.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
    ici.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
    if (!ok(vkCreateImage(g->device, &ici, nullptr, &tm.image), "vkCreateImage(lazy)")) return false;
    VkMemoryRequirements req{};
    vkGetImageMemoryRequirements(g->device, tm.image, &req);
    VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
    mai.allocationSize = req.size;
    mai.memoryTypeIndex = mem_type(req.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
    if (mai.memoryTypeIndex == UINT32_MAX ||
        !ok(vkAllocateMemory(g->device, &mai, nullptr, &tm.memory), "vkAllocateMemory(lazy)")) {
        vkDestroyImage(g->device, tm.image, nullptr);
        tm.image = VK_NULL_HANDLE;
        return false;
    }
    vkBindImageMemory(g->device, tm.image, tm.memory, 0);
    tm.layout = VK_IMAGE_LAYOUT_UNDEFINED;
    VKLOG("lazy BCn materialized on write: %ux%u arr=%u dxgi=%d vk=%d [REAL:lazy-bcn]",
          tm.width, tm.height, tm.array_layers, tm.dxgi_format, (int)tm.vk_format);
    return true;
}

HRESULT tramp_update_subresource(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    const uint64_t dst = c.rdx;
    const uint64_t dst_box_va = c.r9;
    uint64_t arg4 = host_arg(c, 4);
    const void* src = reinterpret_cast<const void*>(arg4 ? xlate(arg4) : 0);
    if (!g || !src) { c.rax = E_INVALIDARG; return E_INVALIDARG; }
    auto it = g->buffers.find(dst);
    if (it != g->buffers.end() && it->second.mapped) {
        const uint32_t pitch = (uint32_t)host_arg(c, 5);
        const uint32_t depth_pitch = (uint32_t)host_arg(c, 6);
        uint64_t dst_off = 0;
        uint64_t n = it->second.size;
        if (dst_box_va) {
            const auto* box = reinterpret_cast<const uint32_t*>(xlate(dst_box_va));
            if (box[3] <= box[0] || box[0] >= it->second.size) { c.rax = S_OK; return S_OK; }
            dst_off = (uint64_t)box[0];
            n = std::min<uint64_t>(it->second.size - dst_off, (uint64_t)(box[3] - box[0]));
            static std::atomic<bool> logged_box{false};
            if (!logged_box.exchange(true)) {
                VKLOG("first UpdateSubresource pDstBox=[%u..%u) of buf %llu B [REAL]",
                      box[0], box[3], (unsigned long long)it->second.size);
            }
        } else {
            if (depth_pitch) n = std::min<uint64_t>(n, (uint64_t)depth_pitch);
            else if (pitch) n = std::min<uint64_t>(n, (uint64_t)pitch);
        }
        auto cit = g->ctx_states.find(c.rcx);
        const bool is_def = (cit != g->ctx_states.end() && cit->second.is_deferred);
        if (!is_def && it->second.has_cpu_mirror && it->second.cpu_mirror.ptr &&
            dst_off + n <= it->second.cpu_mirror.len) {
            std::memcpy(it->second.cpu_mirror.ptr + dst_off, src, (size_t)n);
            it->second.m5_shadow_synced = false;
        } else if (!is_def) {
            it->second.has_cpu_mirror = false;
            it->second.m5_shadow_synced = false;
        }
        if (n > 0u && n <= (1ull << 20) && g->initialized && it->second.buffer && g->dyn_buf && g->dyn_mapped) {
            if (is_def && g->deferred_snaps.size() < 4096u) {
                const uint64_t sid = g->next_snap_id++;
                std::vector<uint8_t> tmp(static_cast<const uint8_t*>(src), static_cast<const uint8_t*>(src) + (size_t)n);
                g->deferred_snaps[sid] = std::move(tmp);
                CmdOp op{}; op.kind = kCmdCopyBufRegion;
                op.obj0 = dst; op.obj1 = sid; op.u0 = (uint32_t)dst_off; op.u1 = (uint32_t)n; op.u2 = 1u;
                submit_cmd_op(c.rcx, op);
                g->upd_buf_snaps++;
            } else {
                uint32_t su2 = 0u, sov = 0u; uint64_t sobj = 0u;
                if (dyn_stage_copy_locked(src, (size_t)n, su2, sobj, sov)) {
                    CmdOp op{}; op.kind = kCmdCopyBufRegion;
                    op.obj0 = dst; op.obj1 = sobj; op.u0 = (uint32_t)dst_off; op.u1 = (uint32_t)n; op.u2 = su2; op.extra[0] = sov;
                    submit_cmd_op(c.rcx, op);
                    g->upd_buf_snaps++;
                } else {
                    std::memcpy(static_cast<uint8_t*>(it->second.mapped) + dst_off, src, (size_t)n);
                    g->dyn_fallbacks++;
                }
            }
        } else {
            std::memcpy(static_cast<uint8_t*>(it->second.mapped) + dst_off, src, (size_t)n);
            if (n > (1ull << 20)) g->dyn_fallbacks++;
        }
        c.rax = S_OK;
        return S_OK;
    }
    const uint32_t dst_subres = (uint32_t)c.r8;
    auto tit = g->textures.find(dst);
    if (tit != g->textures.end() && !tit->second.image && !tit->second.swapchain_owned && !tit->second.is_3d &&
        g->initialized && g->device && dst_subres == 0u) {
        ensure_texture_image_locked(tit->second);
    }
    if (tit != g->textures.end() && tit->second.image && !tit->second.swapchain_owned && !tit->second.is_3d &&
        g->initialized && g->device && dst_subres == 0u) {
        TextureMeta& tm = tit->second;
        const uint32_t fmt = (uint32_t)tm.dxgi_format;
        const bool is_bcn = dxgi_is_bcn(fmt);
        const uint32_t bcn_blk = dxgi_bcn_block_bytes(fmt);
        const uint32_t bpp = dxgi_uncompressed_bpp(fmt);
        if ((is_bcn && g->has_tex_bc && bcn_blk) || (!is_bcn && bpp)) {
            uint32_t x0 = 0, y0 = 0, cw = tm.width, ch = tm.height;
            if (dst_box_va) {
                const auto* box = reinterpret_cast<const uint32_t*>(xlate(dst_box_va));
                if (box && box[3] > box[0] && box[4] > box[1] && box[0] < tm.width && box[1] < tm.height) {
                    x0 = box[0]; y0 = box[1];
                    cw = std::min(box[3] - box[0], tm.width - x0);
                    ch = std::min(box[4] - box[1], tm.height - y0);
                } else { c.rax = S_OK; return S_OK; }
            }
            const uint32_t src_pitch = (uint32_t)host_arg(c, 5);
            const uint32_t row_count = is_bcn ? ((ch + 3u) / 4u) : ch;
            const uint64_t row_bytes = is_bcn ? ((uint64_t)((cw + 3u) / 4u) * bcn_blk) : ((uint64_t)cw * bpp);
            const uint64_t bytes = row_bytes * (uint64_t)row_count;
            if (bytes > 0u && bytes <= (256ull << 20) && (src_pitch == 0u || src_pitch >= row_bytes)) {
                VkBufferCreateInfo bci{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO};
                bci.size = bytes;
                bci.usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT;
                VkBuffer staging = VK_NULL_HANDLE;
                VkDeviceMemory smem = VK_NULL_HANDLE;
                if (ok(vkCreateBuffer(g->device, &bci, nullptr, &staging), "staging(upd_tex)")) {
                    VkMemoryRequirements sreq{};
                    vkGetBufferMemoryRequirements(g->device, staging, &sreq);
                    VkMemoryAllocateInfo smai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
                    smai.allocationSize = sreq.size;
                    smai.memoryTypeIndex = mem_type(sreq.memoryTypeBits,
                                                    VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                                    VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
                    if (smai.memoryTypeIndex != UINT32_MAX &&
                        ok(vkAllocateMemory(g->device, &smai, nullptr, &smem), "smem(upd_tex)") &&
                        ok(vkBindBufferMemory(g->device, staging, smem, 0), "sbind(upd_tex)")) {
                        void* mapped = nullptr;
                        if (ok(vkMapMemory(g->device, smem, 0, VK_WHOLE_SIZE, 0, &mapped), "smap(upd_tex)")) {
                            if (src_pitch == 0u || src_pitch == row_bytes) {
                                std::memcpy(mapped, src, (size_t)bytes);
                            } else {
                                const auto* srow = static_cast<const uint8_t*>(src);
                                auto* drow = static_cast<uint8_t*>(mapped);
                                for (uint32_t y = 0; y < row_count; ++y)
                                    std::memcpy(drow + (size_t)y * row_bytes, srow + (size_t)y * src_pitch, (size_t)row_bytes);
                            }
                            vkUnmapMemory(g->device, smem);
                            end_active_rp_locked();
                            const VkImageLayout old_l = tm.layout;
                            one_shot("tex_upd_sub", [&](VkCommandBuffer cmd) {
                                image_barrier(cmd, tm.image, old_l, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                                              old_l == VK_IMAGE_LAYOUT_UNDEFINED ? VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT : VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                                              VK_PIPELINE_STAGE_TRANSFER_BIT,
                                              old_l == VK_IMAGE_LAYOUT_UNDEFINED ? 0u : (VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT),
                                              VK_ACCESS_TRANSFER_WRITE_BIT);
                                VkBufferImageCopy region{};
                                region.imageSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1};
                                region.imageOffset = {(int32_t)x0, (int32_t)y0, 0};
                                region.imageExtent = {cw, ch, 1};
                                vkCmdCopyBufferToImage(cmd, staging, tm.image,
                                                       VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1, &region);
                                image_barrier(cmd, tm.image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
                                              VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                                              VK_ACCESS_TRANSFER_WRITE_BIT, VK_ACCESS_SHADER_READ_BIT);
                            });
                            tm.layout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
                        }
                    }
                }
                if (staging) vkDestroyBuffer(g->device, staging, nullptr);
                if (smem) vkFreeMemory(g->device, smem, nullptr);
            }
        }
    }
    c.rax = S_OK;
    return S_OK;
}

static bool is_depth_vk(VkFormat f) {
    return f == VK_FORMAT_D32_SFLOAT || f == VK_FORMAT_D32_SFLOAT_S8_UINT ||
           f == VK_FORMAT_D24_UNORM_S8_UINT || f == VK_FORMAT_D16_UNORM ||
           f == VK_FORMAT_D16_UNORM_S8_UINT;
}

static VkFormat dxgi_vertex_to_vk(uint32_t fmt, uint32_t& byte_sz) {
    switch (fmt) {
        case 2:  byte_sz = 16; return VK_FORMAT_R32G32B32A32_SFLOAT;
        case 3:  byte_sz = 16; return VK_FORMAT_R32G32B32A32_UINT;
        case 4:  byte_sz = 16; return VK_FORMAT_R32G32B32A32_SINT;
        case 6:  byte_sz = 12; return VK_FORMAT_R32G32B32_SFLOAT;
        case 7:  byte_sz = 12; return VK_FORMAT_R32G32B32_UINT;
        case 8:  byte_sz = 12; return VK_FORMAT_R32G32B32_SINT;
        case 10: byte_sz = 8;  return VK_FORMAT_R16G16B16A16_SFLOAT;
        case 11: byte_sz = 8;  return VK_FORMAT_R16G16B16A16_UNORM;
        case 12: byte_sz = 8;  return VK_FORMAT_R16G16B16A16_UINT;
        case 13: byte_sz = 8;  return VK_FORMAT_R16G16B16A16_SNORM;
        case 14: byte_sz = 8;  return VK_FORMAT_R16G16B16A16_SINT;
        case 16: byte_sz = 8;  return VK_FORMAT_R32G32_SFLOAT;
        case 17: byte_sz = 8;  return VK_FORMAT_R32G32_UINT;
        case 18: byte_sz = 8;  return VK_FORMAT_R32G32_SINT;
        case 24: byte_sz = 4;  return VK_FORMAT_A2B10G10R10_UNORM_PACK32;
        case 28: byte_sz = 4;  return VK_FORMAT_R8G8B8A8_UNORM;
        case 30: byte_sz = 4;  return VK_FORMAT_R8G8B8A8_UINT;
        case 31: byte_sz = 4;  return VK_FORMAT_R8G8B8A8_SNORM;
        case 32: byte_sz = 4;  return VK_FORMAT_R8G8B8A8_SINT;
        case 34: byte_sz = 4;  return VK_FORMAT_R16G16_SFLOAT;
        case 35: byte_sz = 4;  return VK_FORMAT_R16G16_UNORM;
        case 36: byte_sz = 4;  return VK_FORMAT_R16G16_UINT;
        case 37: byte_sz = 4;  return VK_FORMAT_R16G16_SNORM;
        case 38: byte_sz = 4;  return VK_FORMAT_R16G16_SINT;
        case 41: byte_sz = 4;  return VK_FORMAT_R32_SFLOAT;
        case 42: byte_sz = 4;  return VK_FORMAT_R32_UINT;
        case 43: byte_sz = 4;  return VK_FORMAT_R32_SINT;
        case 49: byte_sz = 2;  return VK_FORMAT_R8G8_UNORM;
        case 50: byte_sz = 2;  return VK_FORMAT_R8G8_UINT;
        case 54: byte_sz = 2;  return VK_FORMAT_R16_SFLOAT;
        case 56: byte_sz = 2;  return VK_FORMAT_R16_UNORM;
        case 57: byte_sz = 2;  return VK_FORMAT_R16_UINT;
        case 61: byte_sz = 1;  return VK_FORMAT_R8_UNORM;
        case 62: byte_sz = 1;  return VK_FORMAT_R8_UINT;
        case 87: byte_sz = 4;  return VK_FORMAT_B8G8R8A8_UNORM;
        default: byte_sz = 4;  return VK_FORMAT_UNDEFINED;
    }
}

static VkBlendFactor dxgi_blend_to_vk(uint32_t b, bool alpha) {
    switch (b) {
        case 1: return VK_BLEND_FACTOR_ZERO;
        case 2: return VK_BLEND_FACTOR_ONE;
        case 3: return VK_BLEND_FACTOR_SRC_COLOR;
        case 4: return VK_BLEND_FACTOR_ONE_MINUS_SRC_COLOR;
        case 5: return VK_BLEND_FACTOR_SRC_ALPHA;
        case 6: return VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA;
        case 7: return VK_BLEND_FACTOR_DST_ALPHA;
        case 8: return VK_BLEND_FACTOR_ONE_MINUS_DST_ALPHA;
        case 9: return VK_BLEND_FACTOR_DST_COLOR;
        case 10: return VK_BLEND_FACTOR_ONE_MINUS_DST_COLOR;
        case 11: return VK_BLEND_FACTOR_SRC_ALPHA_SATURATE;
        case 14: return VK_BLEND_FACTOR_CONSTANT_COLOR;
        case 15: return VK_BLEND_FACTOR_ONE_MINUS_CONSTANT_COLOR;
        case 16: return (g && g->has_dual_src_blend) ? VK_BLEND_FACTOR_SRC1_COLOR : VK_BLEND_FACTOR_SRC_COLOR;
        case 17: return (g && g->has_dual_src_blend) ? VK_BLEND_FACTOR_ONE_MINUS_SRC1_COLOR : VK_BLEND_FACTOR_ONE_MINUS_SRC_COLOR;
        case 18: return (g && g->has_dual_src_blend) ? VK_BLEND_FACTOR_SRC1_ALPHA : VK_BLEND_FACTOR_SRC_ALPHA;
        case 19: return (g && g->has_dual_src_blend) ? VK_BLEND_FACTOR_ONE_MINUS_SRC1_ALPHA : VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA;
        default: return alpha ? VK_BLEND_FACTOR_ONE : VK_BLEND_FACTOR_ZERO;
    }
}

static VkBlendOp dxgi_blend_op_to_vk(uint32_t op) {
    switch (op) {
        case 2: return VK_BLEND_OP_SUBTRACT;
        case 3: return VK_BLEND_OP_REVERSE_SUBTRACT;
        case 4: return VK_BLEND_OP_MIN;
        case 5: return VK_BLEND_OP_MAX;
        default: return VK_BLEND_OP_ADD;
    }
}

static VkSampler get_vk_sampler_locked(uint64_t handle) {
    if (!g || !handle) return g ? g->dummy_sampler : VK_NULL_HANDLE;
    auto it = g->samplers.find(handle);
    if (it == g->samplers.end()) return g->dummy_sampler;
    if (it->second.sampler) return it->second.sampler;
    const uint8_t* d = it->second.desc_bytes;
    uint32_t filter = 0, addr_u = 3, addr_v = 3, addr_w = 3, max_aniso = 1;
    float min_lod = 0.0f, max_lod = 16.0f;
    std::memcpy(&filter, d + 0, 4);
    std::memcpy(&addr_u, d + 4, 4);
    std::memcpy(&addr_v, d + 8, 4);
    std::memcpy(&addr_w, d + 12, 4);
    std::memcpy(&max_aniso, d + 20, 4);
    std::memcpy(&min_lod, d + 44, 4);
    std::memcpy(&max_lod, d + 48, 4);
    auto map_addr = [](uint32_t a) -> VkSamplerAddressMode {
        if (a == 1) return VK_SAMPLER_ADDRESS_MODE_REPEAT;
        if (a == 2) return VK_SAMPLER_ADDRESS_MODE_MIRRORED_REPEAT;
        if (a == 4) return VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_BORDER;
        return VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
    };
    const bool lin_mag = (filter & 0x04u) != 0;
    const bool lin_min = (filter & 0x10u) != 0;
    const bool lin_mip = (filter & 0x01u) != 0;
    VkSamplerCreateInfo sci{VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO};
    sci.magFilter = lin_mag ? VK_FILTER_LINEAR : VK_FILTER_NEAREST;
    sci.minFilter = lin_min ? VK_FILTER_LINEAR : VK_FILTER_NEAREST;
    sci.mipmapMode = lin_mip ? VK_SAMPLER_MIPMAP_MODE_LINEAR : VK_SAMPLER_MIPMAP_MODE_NEAREST;
    sci.addressModeU = map_addr(addr_u);
    sci.addressModeV = map_addr(addr_v);
    sci.addressModeW = map_addr(addr_w);
    sci.maxAnisotropy = (float)std::max(1u, std::min(max_aniso, 8u));
    sci.minLod = std::max(0.0f, min_lod);
    sci.maxLod = std::max(sci.minLod, std::min(max_lod, 16.0f));
    VkSampler s = VK_NULL_HANDLE;
    if (vkCreateSampler(g->device, &sci, nullptr, &s) == VK_SUCCESS) {
        it->second.sampler = s;
        return s;
    }
    return g->dummy_sampler;
}

static VkImageView get_tex_rtv_view_locked(TextureMeta& tm, uint32_t mip = 0u, uint32_t first_slice = 0u) {
    if (!g || !g->device || !tm.image || tm.swapchain_owned) return VK_NULL_HANDLE;
    if (is_depth_vk(tm.vk_format) || !(tm.usage & VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT)) return VK_NULL_HANDLE;
    const uint32_t eff_mip = std::min(mip, std::max(1u, tm.alloc_mips) - 1u);
    const uint32_t eff_sl  = std::min(first_slice, std::max(1u, tm.array_layers) - 1u);
    if (eff_mip == 0u && eff_sl == 0u) {
        if (tm.rtv_view) return tm.rtv_view;
        VkImageViewCreateInfo vi{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};
        vi.image = tm.image;
        vi.viewType = VK_IMAGE_VIEW_TYPE_2D;
        vi.format = tm.vk_format;
        vi.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
        if (vkCreateImageView(g->device, &vi, nullptr, &tm.rtv_view) != VK_SUCCESS) return VK_NULL_HANDLE;
        return tm.rtv_view;
    }
    const uint64_t key = (1ull << 60) | ((uint64_t)eff_mip << 32) | (uint64_t)eff_sl;
    auto it = tm.sub_views.find(key);
    if (it != tm.sub_views.end()) return it->second;
    VkImageViewCreateInfo vi{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};
    vi.image = tm.image;
    vi.viewType = VK_IMAGE_VIEW_TYPE_2D;
    vi.format = tm.vk_format;
    vi.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, eff_mip, 1, eff_sl, 1};
    VkImageView v = VK_NULL_HANDLE;
    if (vkCreateImageView(g->device, &vi, nullptr, &v) != VK_SUCCESS) return VK_NULL_HANDLE;
    tm.sub_views[key] = v;
    return v;
}

static VkImageView get_tex_dsv_view_locked(TextureMeta& tm, uint32_t mip = 0u, uint32_t first_slice = 0u) {
    if (!g || !g->device || !tm.image || tm.swapchain_owned) return VK_NULL_HANDLE;
    if (!is_depth_vk(tm.vk_format) || !(tm.usage & VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT)) return VK_NULL_HANDLE;
    const uint32_t eff_mip = std::min(mip, std::max(1u, tm.alloc_mips) - 1u);
    const uint32_t eff_sl  = std::min(first_slice, std::max(1u, tm.array_layers) - 1u);
    if (eff_mip == 0u && eff_sl == 0u) {
        if (tm.dsv_view) return tm.dsv_view;
        VkImageViewCreateInfo vi{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};
        vi.image = tm.image;
        vi.viewType = VK_IMAGE_VIEW_TYPE_2D;
        vi.format = tm.vk_format;
        vi.subresourceRange = {depth_aspect_vk(tm.vk_format), 0, 1, 0, 1};
        if (vkCreateImageView(g->device, &vi, nullptr, &tm.dsv_view) != VK_SUCCESS) return VK_NULL_HANDLE;
        return tm.dsv_view;
    }
    const uint64_t key = (2ull << 60) | ((uint64_t)eff_mip << 32) | (uint64_t)eff_sl;
    auto it = tm.sub_views.find(key);
    if (it != tm.sub_views.end()) return it->second;
    VkImageViewCreateInfo vi{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};
    vi.image = tm.image;
    vi.viewType = VK_IMAGE_VIEW_TYPE_2D;
    vi.format = tm.vk_format;
    vi.subresourceRange = {depth_aspect_vk(tm.vk_format), eff_mip, 1, eff_sl, 1};
    VkImageView v = VK_NULL_HANDLE;
    if (vkCreateImageView(g->device, &vi, nullptr, &v) != VK_SUCCESS) return VK_NULL_HANDLE;
    tm.sub_views[key] = v;
    return v;
}

static VkRenderPass get_off_render_pass_locked(uint32_t num_color, const VkFormat* color_fmts, VkFormat depth_fmt, uint32_t gen_rt_mask = 0u) {
    uint64_t key = 1469598103934665603ull;
    auto mix = [&](uint64_t v) { key ^= v; key *= 1099511628211ull; };
    mix(num_color);
    mix(gen_rt_mask);
    for (uint32_t i = 0; i < num_color; ++i) mix((uint64_t)color_fmts[i]);
    mix((uint64_t)depth_fmt);
    auto it = g->off_rp_cache.find(key);
    if (it != g->off_rp_cache.end()) return it->second;

    VkAttachmentDescription atts[9]{};
    VkAttachmentReference crefs[8]{};
    uint32_t natt = 0;
    for (uint32_t i = 0; i < num_color; ++i) {
        auto& a = atts[natt];
        const VkImageLayout il = (gen_rt_mask & (1u << i)) ? VK_IMAGE_LAYOUT_GENERAL : VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;
        a.format = color_fmts[i];
        a.samples = VK_SAMPLE_COUNT_1_BIT;
        a.loadOp = VK_ATTACHMENT_LOAD_OP_LOAD;
        a.storeOp = VK_ATTACHMENT_STORE_OP_STORE;
        a.stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
        a.stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
        a.initialLayout = il;
        a.finalLayout = il;
        crefs[i] = {natt, il};
        natt++;
    }
    VkAttachmentReference dref{};
    const bool has_d = (depth_fmt != VK_FORMAT_UNDEFINED);
    if (has_d) {
        auto& a = atts[natt];
        a.format = depth_fmt;
        a.samples = VK_SAMPLE_COUNT_1_BIT;
        a.loadOp = VK_ATTACHMENT_LOAD_OP_LOAD;
        a.storeOp = VK_ATTACHMENT_STORE_OP_STORE;
        const bool has_s = (depth_aspect_vk(depth_fmt) & VK_IMAGE_ASPECT_STENCIL_BIT) != 0;
        a.stencilLoadOp = has_s ? VK_ATTACHMENT_LOAD_OP_LOAD : VK_ATTACHMENT_LOAD_OP_DONT_CARE;
        a.stencilStoreOp = has_s ? VK_ATTACHMENT_STORE_OP_STORE : VK_ATTACHMENT_STORE_OP_DONT_CARE;
        a.initialLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;
        a.finalLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;
        dref = {natt, VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL};
        natt++;
    }
    VkSubpassDescription sp{};
    sp.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS;
    sp.colorAttachmentCount = num_color;
    sp.pColorAttachments = num_color ? crefs : nullptr;
    sp.pDepthStencilAttachment = has_d ? &dref : nullptr;

    VkSubpassDependency dep{};
    dep.srcSubpass = VK_SUBPASS_EXTERNAL;
    dep.dstSubpass = 0;
    dep.srcStageMask = VK_PIPELINE_STAGE_ALL_GRAPHICS_BIT | VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_TRANSFER_BIT;
    dep.dstStageMask = VK_PIPELINE_STAGE_ALL_GRAPHICS_BIT;
    dep.srcAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT | VK_ACCESS_TRANSFER_WRITE_BIT |
                        VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT | VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT;
    dep.dstAccessMask = VK_ACCESS_COLOR_ATTACHMENT_READ_BIT | VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT |
                        (has_d ? (VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_READ_BIT | VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT) : 0);

    VkRenderPassCreateInfo rpci{VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO};
    rpci.attachmentCount = natt;
    rpci.pAttachments = atts;
    rpci.subpassCount = 1;
    rpci.pSubpasses = &sp;
    rpci.dependencyCount = 1;
    rpci.pDependencies = &dep;
    VkRenderPass rp = VK_NULL_HANDLE;
    if (!ok(vkCreateRenderPass(g->device, &rpci, nullptr, &rp), "vkCreateRenderPass(offscreen)")) return VK_NULL_HANDLE;
    g->off_rp_cache[key] = rp;
    return rp;
}

static VkFramebuffer get_off_framebuffer_locked(VkRenderPass rp, uint32_t w, uint32_t h,
                                                uint32_t num_color, const VkImageView* color_views,
                                                VkImageView depth_view) {
    uint64_t key = 1469598103934665603ull;
    auto mix = [&](uint64_t v) { key ^= v; key *= 1099511628211ull; };
    mix((uint64_t)rp); mix(w); mix(h); mix(num_color);
    VkImageView views[9]{};
    uint32_t n = 0;
    for (uint32_t i = 0; i < num_color; ++i) { views[n++] = color_views[i]; mix((uint64_t)color_views[i]); }
    if (depth_view) { views[n++] = depth_view; mix((uint64_t)depth_view); }
    auto it = g->off_fb_cache.find(key);
    if (it != g->off_fb_cache.end()) return it->second.fb;

    VkFramebufferCreateInfo fbi{VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO};
    fbi.renderPass = rp;
    fbi.attachmentCount = n;
    fbi.pAttachments = views;
    fbi.width = w;
    fbi.height = h;
    fbi.layers = 1;
    VkFramebuffer fb = VK_NULL_HANDLE;
    if (!ok(vkCreateFramebuffer(g->device, &fbi, nullptr, &fb), "vkCreateFramebuffer(offscreen)")) return VK_NULL_HANDLE;
    VkState::OffFbEntry fe{};
    fe.fb = fb;
    fe.nviews = n;
    for (uint32_t i = 0; i < n; ++i) fe.views[i] = views[i];
    g->off_fb_cache[key] = fe;
    return fb;
}

static VkImageView get_tex_srv_view_locked(TextureMeta& tm, uint32_t want_dim = 1u, bool want_arr = false,
                                           uint32_t srv_dxgi_fmt = 0u, uint32_t sampled_type = 0u,
                                           uint32_t base_mip = 0u, uint32_t mip_cnt = 0u,
                                           uint32_t first_slice = 0u, uint32_t slice_cnt = 0u) {
    if (!g || !g->device || !tm.image || tm.swapchain_owned) return VK_NULL_HANDLE;
    if (tm.layout != VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL &&
        tm.layout != VK_IMAGE_LAYOUT_DEPTH_STENCIL_READ_ONLY_OPTIMAL &&
        tm.layout != VK_IMAGE_LAYOUT_GENERAL) {
        return VK_NULL_HANDLE;
    }
    const bool is_d = is_depth_vk(tm.vk_format);
    const bool want_stencil = is_d && ((depth_aspect_vk(tm.vk_format) & VK_IMAGE_ASPECT_STENCIL_BIT) != 0u) &&
                              (srv_dxgi_fmt == 21u || srv_dxgi_fmt == 46u || sampled_type == 2u);
    const VkImageAspectFlags asp = is_d ? (want_stencil ? VK_IMAGE_ASPECT_STENCIL_BIT : VK_IMAGE_ASPECT_DEPTH_BIT)
                                        : VK_IMAGE_ASPECT_COLOR_BIT;
    const uint32_t lvl_cnt = std::max(1u, tm.alloc_mips);
    const uint32_t arr_cnt = std::max(1u, tm.array_layers);
    const uint32_t eff_bm = std::min(base_mip, lvl_cnt - 1u);
    const uint32_t eff_mc = (mip_cnt == 0u || mip_cnt == 0xFFFFFFFFu)
                                ? (lvl_cnt - eff_bm)
                                : std::max(1u, std::min(mip_cnt, lvl_cnt - eff_bm));
    const uint32_t eff_fs = std::min(first_slice, arr_cnt - 1u);
    const uint32_t eff_sc = (slice_cnt == 0u || slice_cnt == 0xFFFFFFFFu)
                                ? (arr_cnt - eff_fs)
                                : std::max(1u, std::min(slice_cnt, arr_cnt - eff_fs));
    const bool sub_custom = (want_dim == 1u && !want_arr && !tm.is_3d &&
                             (eff_bm != 0u || eff_mc != lvl_cnt || eff_fs != 0u));
    if (sub_custom) {
        const uint64_t key = (3ull << 60) | ((uint64_t)(want_stencil ? 1u : 0u) << 56) |
                             ((uint64_t)((tm.dxgi_format == 65 || srv_dxgi_fmt == 65u) ? 1u : 0u) << 55) |
                             ((uint64_t)eff_bm << 32) | ((uint64_t)eff_mc << 20) | (uint64_t)eff_fs;
        auto sit = tm.sub_views.find(key);
        if (sit != tm.sub_views.end()) return sit->second;
        VkImageViewCreateInfo vi{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};
        vi.image = tm.image;
        vi.viewType = VK_IMAGE_VIEW_TYPE_2D;
        vi.format = tm.vk_format;
        if ((tm.dxgi_format == 65 || srv_dxgi_fmt == 65u) && !is_d) {
            vi.components = {VK_COMPONENT_SWIZZLE_ZERO, VK_COMPONENT_SWIZZLE_ZERO,
                             VK_COMPONENT_SWIZZLE_ZERO, VK_COMPONENT_SWIZZLE_R};
        }
        vi.subresourceRange = {asp, eff_bm, eff_mc, eff_fs, 1};
        VkImageView v = VK_NULL_HANDLE;
        if (vkCreateImageView(g->device, &vi, nullptr, &v) != VK_SUCCESS) return VK_NULL_HANDLE;
        tm.sub_views[key] = v;
        return v;
    }
    if (want_stencil && want_dim == 1u && !want_arr) {
        if (tm.srv_view_stencil) return tm.srv_view_stencil;
        VkImageViewCreateInfo vi{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};
        vi.image = tm.image; vi.viewType = VK_IMAGE_VIEW_TYPE_2D; vi.format = tm.vk_format;
        vi.subresourceRange = {VK_IMAGE_ASPECT_STENCIL_BIT, 0, 1, 0, 1};
        if (vkCreateImageView(g->device, &vi, nullptr, &tm.srv_view_stencil) != VK_SUCCESS) return VK_NULL_HANDLE;
        static bool s_st_log = false;
        if (!s_st_log) { s_st_log = true;
        VKLOG("SRV-STENCIL created: %ux%u tex_dxgi=%d srv_dxgi=%u vk=%d st=%u [REAL]",
              tm.width, tm.height, tm.dxgi_format, srv_dxgi_fmt, (int)tm.vk_format, sampled_type); }
        return tm.srv_view_stencil;
    }
    if (want_dim == 2u) {
        if (!tm.is_3d) return VK_NULL_HANDLE;
        if (tm.srv_view) return tm.srv_view;
        VkImageViewCreateInfo vi{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};
        vi.image = tm.image; vi.viewType = VK_IMAGE_VIEW_TYPE_3D; vi.format = tm.vk_format;
        vi.subresourceRange = {asp, 0, 1, 0, 1};
        if (vkCreateImageView(g->device, &vi, nullptr, &tm.srv_view) != VK_SUCCESS) return VK_NULL_HANDLE;
        return tm.srv_view;
    }
    if (tm.is_3d) return VK_NULL_HANDLE;
    if (want_dim == 3u) {
        if (!tm.is_cube || tm.array_layers < 6u) return VK_NULL_HANDLE;
        if (want_arr) {
            if (!g->has_cube_array) return VK_NULL_HANDLE;
            if (tm.srv_view_cube_arr) return tm.srv_view_cube_arr;
            VkImageViewCreateInfo vi{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};
            vi.image = tm.image; vi.viewType = VK_IMAGE_VIEW_TYPE_CUBE_ARRAY; vi.format = tm.vk_format;
            vi.subresourceRange = {asp, 0, lvl_cnt, 0, (tm.array_layers / 6u) * 6u};
            if (vkCreateImageView(g->device, &vi, nullptr, &tm.srv_view_cube_arr) != VK_SUCCESS) return VK_NULL_HANDLE;
            return tm.srv_view_cube_arr;
        }
        if (tm.srv_view_cube) return tm.srv_view_cube;
        VkImageViewCreateInfo vi{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};
        vi.image = tm.image; vi.viewType = VK_IMAGE_VIEW_TYPE_CUBE; vi.format = tm.vk_format;
        vi.subresourceRange = {asp, 0, lvl_cnt, 0, 6};
        if (vkCreateImageView(g->device, &vi, nullptr, &tm.srv_view_cube) != VK_SUCCESS) return VK_NULL_HANDLE;
        return tm.srv_view_cube;
    }
    if (want_dim == 1u && want_arr) {
        if (tm.srv_view_2d_arr) return tm.srv_view_2d_arr;
        VkImageViewCreateInfo vi{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};
        vi.image = tm.image; vi.viewType = VK_IMAGE_VIEW_TYPE_2D_ARRAY; vi.format = tm.vk_format;
        vi.subresourceRange = {asp, 0, lvl_cnt, 0, std::max(1u, tm.array_layers)};
        if (vkCreateImageView(g->device, &vi, nullptr, &tm.srv_view_2d_arr) != VK_SUCCESS) return VK_NULL_HANDLE;
        return tm.srv_view_2d_arr;
    }
    // D3D11 DXGI_FORMAT_A8_UNORM (65) samples as (0, 0, 0, A); VK_FORMAT_R8_UNORM defaults to (R, 0, 0, 1).
    if ((tm.dxgi_format == 65 || srv_dxgi_fmt == 65u) && !is_d) {
        if (tm.srv_view_a8) return tm.srv_view_a8;
        VkImageViewCreateInfo vi{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};
        vi.image = tm.image;
        vi.viewType = VK_IMAGE_VIEW_TYPE_2D;
        vi.format = tm.vk_format;
        vi.components = {VK_COMPONENT_SWIZZLE_ZERO, VK_COMPONENT_SWIZZLE_ZERO,
                         VK_COMPONENT_SWIZZLE_ZERO, VK_COMPONENT_SWIZZLE_R};
        vi.subresourceRange = {asp, 0, lvl_cnt, 0, 1};
        if (vkCreateImageView(g->device, &vi, nullptr, &tm.srv_view_a8) != VK_SUCCESS) return VK_NULL_HANDLE;
        static bool s_a8_log = false;
        if (!s_a8_log) {
            s_a8_log = true;
            VKLOG("SRV-A8 swizzle created: %ux%u tex_dxgi=%d srv_dxgi=%u vk=%d [REAL]",
                  tm.width, tm.height, tm.dxgi_format, srv_dxgi_fmt, (int)tm.vk_format);
        }
        return tm.srv_view_a8;
    }
    if (tm.srv_view) return tm.srv_view;
    VkImageViewCreateInfo vi{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};
    vi.image = tm.image;
    vi.viewType = VK_IMAGE_VIEW_TYPE_2D;
    vi.format = tm.vk_format;
    vi.subresourceRange = {asp, 0, lvl_cnt, 0, 1};
    if (vkCreateImageView(g->device, &vi, nullptr, &tm.srv_view) != VK_SUCCESS) return VK_NULL_HANDLE;
    return tm.srv_view;
}

static VkImageView get_tex_uav_view_locked(TextureMeta& tm, uint32_t want_dim = 1u) {
    if (!g || !g->device || !tm.image || tm.swapchain_owned) return VK_NULL_HANDLE;
    if ((tm.usage & VK_IMAGE_USAGE_STORAGE_BIT) == 0u || is_depth_vk(tm.vk_format)) return VK_NULL_HANDLE;
    if (want_dim == 2u) { if (!tm.is_3d) return VK_NULL_HANDLE; }
    else { if (tm.is_3d) return VK_NULL_HANDLE; }
    if (tm.uav_view) return tm.uav_view;
    VkImageViewCreateInfo vi{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};
    vi.image = tm.image;
    vi.viewType = tm.is_3d ? VK_IMAGE_VIEW_TYPE_3D : VK_IMAGE_VIEW_TYPE_2D;
    vi.format = tm.vk_format;
    vi.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
    if (vkCreateImageView(g->device, &vi, nullptr, &tm.uav_view) != VK_SUCCESS) return VK_NULL_HANDLE;
    return tm.uav_view;
}

static VkImageView dummy_srv_for_dim_locked(uint32_t dim, bool arrayed) {
    if (dim == 2u && g->dummy_3d_view) return g->dummy_3d_view;
    if (dim == 3u) {
        if (arrayed && g->dummy_cube_arr_view) return g->dummy_cube_arr_view;
        if (g->dummy_cube_view) return g->dummy_cube_view;
    }
    if (dim == 1u && arrayed && g->dummy_2d_arr_view) return g->dummy_2d_arr_view;
    return g->dummy_image_view;
}

static bool compute_buf_view_range(const BufferMeta& bm, uint32_t dxgi_fmt, uint32_t eff_dxgi,
                                   uint32_t view_dim, uint32_t first_elem, uint32_t num_elems,
                                   uint32_t buf_flags, bool is_texel, uint64_t max_bytes,
                                   uint64_t& out_off, uint64_t& out_rng) {
    out_off = 0;
    out_rng = 0;
    if (!g || bm.size == 0) return false;
    uint32_t misc = 0, struct_stride = 0;
    if (bm.has_desc) {
        std::memcpy(&misc, bm.desc_bytes + 16, 4);
        std::memcpy(&struct_stride, bm.desc_bytes + 20, 4);
    }
    const bool is_raw = (buf_flags & 1u) != 0u;
    uint32_t stride = 0u;
    if (is_raw) {
        stride = 4u;
    } else if (dxgi_fmt != 0u) {
        stride = dxgi_uncompressed_bpp(dxgi_fmt);
    } else if ((misc & 0x40u) != 0u && struct_stride > 0u) {
        stride = struct_stride;
    }
    if (stride == 0u) stride = is_texel ? dxgi_uncompressed_bpp(eff_dxgi) : 4u;
    if (stride == 0u) stride = 4u;

    uint64_t off = (uint64_t)first_elem * (uint64_t)stride;
    if (off >= bm.size) return false;
    uint64_t rem = bm.size - off;
    uint64_t rng = (num_elems > 0u) ? std::min<uint64_t>((uint64_t)num_elems * (uint64_t)stride, rem) : rem;

    const uint64_t min_align = is_texel ? g->min_tb_align : g->min_ssbo_align;
    const uint32_t texel_bpp = is_texel ? std::max(1u, dxgi_uncompressed_bpp(eff_dxgi)) : 1u;
    if (off > 0u && (off % min_align) != 0u) {
        static uint32_t s_unalign = 0;
        if (s_unalign++ < 16u) {
            VKWARN("buf view unaligned offset: sz=%llu dim=%u fmt=%u eff=%u fe=%u ne=%u fl=0x%x stride=%u off=%llu rng=%llu minAlign=%llu",
                   (unsigned long long)bm.size, view_dim, dxgi_fmt, eff_dxgi,
                   first_elem, num_elems, buf_flags, stride,
                   (unsigned long long)off, (unsigned long long)rng, (unsigned long long)min_align);
        }
        // Keep Vulkan spec valid by falling back to offset=0 covering the requested end.
        rng = std::min<uint64_t>(off + rng, bm.size);
        off = 0u;
    }
    if (is_texel && (off % texel_bpp) != 0u) {
        rng = std::min<uint64_t>(off + rng, bm.size);
        off = 0u;
    }
    if (rng > max_bytes) {
        static uint32_t s_clamp_logs = 0;
        if (s_clamp_logs++ < 8u) {
            VKWARN("buf view clamped: off=%llu rng=%llu > max=%llu (sz=%llu texel=%d fmt=%u)",
                   (unsigned long long)off, (unsigned long long)rng, (unsigned long long)max_bytes,
                   (unsigned long long)bm.size, is_texel ? 1 : 0, eff_dxgi);
        }
        rng = max_bytes;
    }
    if (is_texel) rng = (rng / texel_bpp) * texel_bpp;
    if (rng == 0u) return false;
    out_off = off;
    out_rng = rng;
    return true;
}

static VkBufferView get_buf_texel_view_locked(BufferMeta& bm, uint32_t dxgi_fmt, bool is_storage,
                                              uint32_t sampled_type, uint32_t view_dim,
                                              uint32_t first_elem, uint32_t num_elems, uint32_t buf_flags) {
    if (!g || !g->device || !g->physical || !bm.buffer || bm.size == 0) return VK_NULL_HANDLE;
    const uint64_t need_bind = is_storage ? 0x80ull : 0x8ull;
    if ((bm.bind_flags & need_bind) == 0ull) return VK_NULL_HANDLE;
    uint32_t eff_dxgi = dxgi_fmt;
    if (eff_dxgi == 0u || (eff_dxgi == 39u && sampled_type != 0u)) {
        // Structured/raw buffers have DXGI_FORMAT_UNKNOWN (0) or R32_TYPELESS (39); match SPIR-V OpTypeImage sampled type.
        eff_dxgi = (sampled_type == 2u) ? 42u : (sampled_type == 1u ? 43u : 2u);
    }
    VkFormat vf = dxgi_to_vk(eff_dxgi, g->tier.astc_block);
    const uint32_t bpp = dxgi_uncompressed_bpp(eff_dxgi);
    if (vf == VK_FORMAT_UNDEFINED || bpp == 0u) return VK_NULL_HANDLE;
    uint64_t max_bytes = (uint64_t)g->max_texel_buf_elems * (uint64_t)bpp;
    uint64_t voff = 0, vrng = 0;
    if (!compute_buf_view_range(bm, dxgi_fmt, eff_dxgi, view_dim, first_elem, num_elems, buf_flags,
                                true, max_bytes, voff, vrng))
        return VK_NULL_HANDLE;
    const TexelViewKey key{voff, vrng, eff_dxgi, is_storage ? 1u : 0u};
    auto it = bm.texel_views.find(key);
    if (it != bm.texel_views.end()) return it->second;
    VkFormatProperties fp{};
    vkGetPhysicalDeviceFormatProperties(g->physical, vf, &fp);
    const VkFormatFeatureFlags need = is_storage ? VK_FORMAT_FEATURE_STORAGE_TEXEL_BUFFER_BIT
                                                 : VK_FORMAT_FEATURE_UNIFORM_TEXEL_BUFFER_BIT;
    if ((fp.bufferFeatures & need) == 0u) { bm.texel_views[key] = VK_NULL_HANDLE; return VK_NULL_HANDLE; }
    VkBufferViewCreateInfo bvci{VK_STRUCTURE_TYPE_BUFFER_VIEW_CREATE_INFO};
    bvci.buffer = bm.buffer;
    bvci.format = vf;
    bvci.offset = voff;
    bvci.range = vrng;
    VkBufferView bv = VK_NULL_HANDLE;
    if (vkCreateBufferView(g->device, &bvci, nullptr, &bv) != VK_SUCCESS) bv = VK_NULL_HANDLE;
    bm.texel_views[key] = bv;
    return bv;
}

static VkDescriptorSetLayout get_dsl_locked(uint32_t set_idx, const ShaderReflection* refl, VkShaderStageFlags stage_flags) {
    uint64_t key = 1469598103934665603ull ^ ((uint64_t)set_idx << 8) ^ (uint64_t)stage_flags;
    if (refl) {
        for (const auto& b : refl->bindings) {
            if (b.set != set_idx) continue;
            key ^= ((uint64_t)b.binding << 16) ^ (uint64_t)b.type;
            key *= 1099511628211ull;
        }
    }
    auto it = g->dsl_cache.find(key);
    if (it != g->dsl_cache.end()) return it->second;
    std::vector<VkDescriptorSetLayoutBinding> lbs;
    if (refl) {
        for (const auto& b : refl->bindings) {
            if (b.set != set_idx) continue;
            VkDescriptorSetLayoutBinding lb{};
            lb.binding = b.binding;
            lb.descriptorType = b.type;
            lb.descriptorCount = 1;
            lb.stageFlags = stage_flags;
            lbs.push_back(lb);
        }
    }
    VkDescriptorSetLayoutCreateInfo ci{VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO};
    ci.bindingCount = (uint32_t)lbs.size();
    ci.pBindings = lbs.empty() ? nullptr : lbs.data();
    VkDescriptorSetLayout dsl = VK_NULL_HANDLE;
    if (!ok(vkCreateDescriptorSetLayout(g->device, &ci, nullptr, &dsl), "vkCreateDescriptorSetLayout"))
        return VK_NULL_HANDLE;
    g->dsl_cache[key] = dsl;
    return dsl;
}

static VkPipelineLayout get_pipe_layout_locked(VkDescriptorSetLayout d0, VkDescriptorSetLayout d1, VkDescriptorSetLayout d2) {
    PipeLayoutKey k{d0, d1, d2};
    auto it = g->pl_cache.find(k);
    if (it != g->pl_cache.end()) return it->second;
    VkDescriptorSetLayout arr[3];
    uint32_t cnt = 0;
    if (d0 && d1 && d2) { arr[0] = d0; arr[1] = d1; arr[2] = d2; cnt = 3; } // compute: set 2
    else if (d0 && d1) { arr[0] = d0; arr[1] = d1; cnt = 2; }                // gfx: set 0, 1
    else if (d2) { arr[0] = d2; cnt = 1; }
    VkPipelineLayoutCreateInfo ci{VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO};
    ci.setLayoutCount = cnt;
    ci.pSetLayouts = arr;
    VkPipelineLayout pl = VK_NULL_HANDLE;
    if (!ok(vkCreatePipelineLayout(g->device, &ci, nullptr, &pl), "vkCreatePipelineLayout"))
        return VK_NULL_HANDLE;
    g->pl_cache[k] = pl;
    return pl;
}

static VkDescriptorSet alloc_and_write_set_locked(VkDescriptorPool pool, VkDescriptorSetLayout dsl,
                                                  uint32_t set_idx, const ShaderReflection& refl,
                                                  const ContextState& st, bool diag_log, const char* tag,
                                                  uint32_t num_active_rt = 0, const uint64_t* active_rt_res = nullptr,
                                                  std::vector<uint64_t>* out_uav_tex = nullptr,
                                                  uint64_t active_dsv_res = 0,
                                                  const uint32_t* active_rt_mip = nullptr,
                                                  const uint32_t* active_rt_slice = nullptr,
                                                  uint32_t gen_rt_mask = 0u) {
    if (!pool || !dsl) return VK_NULL_HANDLE;
    VkDescriptorSetAllocateInfo ai{VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO};
    ai.descriptorPool = pool;
    ai.descriptorSetCount = 1;
    ai.pSetLayouts = &dsl;
    VkDescriptorSet ds = VK_NULL_HANDLE;
    if (vkAllocateDescriptorSets(g->device, &ai, &ds) != VK_SUCCESS) return VK_NULL_HANDLE;

    const uint64_t* cbs = (set_idx == 0) ? st.vs_cb : (set_idx == 1 ? st.ps_cb : st.cs_cb);
    const uint64_t* srvs = (set_idx == 0) ? st.vs_srv : (set_idx == 1 ? st.ps_srv : st.cs_srv);
    const uint64_t* samps = (set_idx == 0) ? st.vs_samp : (set_idx == 1 ? st.ps_samp : st.cs_samp);

    auto& binfos = g->sc_binfos;
    auto& iinfos = g->sc_iinfos;
    auto& tvinfos = g->sc_tvinfos;
    auto& writes = g->sc_writes;
    binfos.clear(); iinfos.clear(); tvinfos.clear(); writes.clear();
    if (binfos.capacity() < refl.bindings.size()) binfos.reserve(refl.bindings.size());
    if (iinfos.capacity() < refl.bindings.size()) iinfos.reserve(refl.bindings.size());
    if (tvinfos.capacity() < refl.bindings.size()) tvinfos.reserve(refl.bindings.size());
    if (writes.capacity() < refl.bindings.size()) writes.reserve(refl.bindings.size());

    auto& summary = g->sc_summary;
    if (diag_log) summary.clear();
    auto& cs_uav_set = g->sc_cs_uav_set;
    cs_uav_set.clear();
    if (set_idx == 2u) {
        for (const auto& rb0 : refl.bindings) {
            if (rb0.set == 2u && rb0.type == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE &&
                rb0.binding >= 500u && rb0.binding < 564u && st.cs_uav[rb0.binding - 500u]) {
                auto uit0 = g->uavs.find(st.cs_uav[rb0.binding - 500u]);
                if (uit0 != g->uavs.end() && uit0->second.resource)
                    cs_uav_set.push_back(uit0->second.resource);
            }
        }
    }
    for (const auto& rb : refl.bindings) {
        if (rb.set != set_idx) continue;
        VkWriteDescriptorSet w{VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET};
        w.dstSet = ds;
        w.dstBinding = rb.binding;
        w.descriptorCount = 1;
        w.descriptorType = rb.type;
        if (rb.type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER) {
            VkBuffer buf = g->dummy_buffer;
            VkDeviceSize rng = 256;
            bool real = false;
            if (rb.binding < 16u && cbs[rb.binding]) {
                auto bit = g->buffers.find(cbs[rb.binding]);
                if (bit != g->buffers.end() && bit->second.buffer) {
                    buf = bit->second.buffer;
                    rng = std::min<VkDeviceSize>(bit->second.size, g->max_ubo_range);
                    real = true;
                }
            }
            binfos.push_back({buf, 0, rng});
            w.pBufferInfo = &binfos.back();
            if (diag_log) { char t[48]; std::snprintf(t, sizeof(t), " b%u=%s(%llu)", rb.binding, real ? "R" : "D", (unsigned long long)rng); summary += t; }
        } else if (rb.type == VK_DESCRIPTOR_TYPE_SAMPLER) {
            const uint32_t slot = rb.binding >= 16u ? rb.binding - 16u : 0u;
            VkSampler s = (slot < 16u && samps[slot]) ? get_vk_sampler_locked(samps[slot]) : g->dummy_sampler;
            iinfos.push_back({s, VK_NULL_HANDLE, VK_IMAGE_LAYOUT_UNDEFINED});
            w.pImageInfo = &iinfos.back();
            if (diag_log) { char t[32]; std::snprintf(t, sizeof(t), " s%u=%s", slot, (slot < 16u && samps[slot]) ? "R" : "D"); summary += t; }
        } else if (rb.type == VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE) {
            const uint32_t slot = rb.binding >= 100u ? rb.binding - 100u : 0u;
            VkImageView view = dummy_srv_for_dim_locked(rb.dim, rb.arrayed);
            VkImageLayout srv_layout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
            bool real = false;
            bool dsv_haz = false;
            bool rt_haz = false;
            uint32_t tw = 0, th = 0;
            int rfmt = -1;
            if (slot < 128u && srvs[slot] && (rb.dim == 1u || rb.dim == 2u || rb.dim == 3u)) {
                auto sit = g->srvs.find(srvs[slot]);
                if (sit != g->srvs.end()) {
                    bool disjoint_rt_ok = false;
                    auto tit = g->textures.find(sit->second.resource);
                    for (uint32_t ai = 0; ai < num_active_rt; ++ai) {
                        if (active_rt_res && active_rt_res[ai] == sit->second.resource) {
                            bool disj = false;
                            if (active_rt_mip && tit != g->textures.end() && (gen_rt_mask & (1u << ai))) {
                                const uint32_t lc = std::max(1u, tit->second.alloc_mips);
                                const uint32_t s_bm = std::min(sit->second.base_mip, lc - 1u);
                                const uint32_t s_mc = (sit->second.mip_cnt == 0u || sit->second.mip_cnt == 0xFFFFFFFFu)
                                                          ? (lc - s_bm)
                                                          : std::max(1u, std::min(sit->second.mip_cnt, lc - s_bm));
                                const uint32_t r_m = active_rt_mip[ai];
                                if (r_m < s_bm || r_m >= s_bm + s_mc) disj = true;
                                else if (active_rt_slice && tit->second.array_layers > 1u) {
                                    const uint32_t ac = std::max(1u, tit->second.array_layers);
                                    const uint32_t s_fs = std::min(sit->second.first_slice, ac - 1u);
                                    const uint32_t s_sc = (sit->second.slice_cnt == 0u || sit->second.slice_cnt == 0xFFFFFFFFu)
                                                              ? (ac - s_fs)
                                                              : std::max(1u, std::min(sit->second.slice_cnt, ac - s_fs));
                                    const uint32_t r_s = active_rt_slice[ai];
                                    if (r_s < s_fs || r_s >= s_fs + s_sc) disj = true;
                                }
                            }
                            if (disj) { disjoint_rt_ok = true; }
                            else { rt_haz = true; break; }
                        }
                    }
                    if (active_dsv_res && active_dsv_res == sit->second.resource) {
                        dsv_haz = true;
                    }
                    if (!rt_haz && !dsv_haz && tit != g->textures.end()) {
                        VkImageView v = get_tex_srv_view_locked(tit->second, rb.dim, rb.arrayed,
                                                                sit->second.dxgi_format, rb.img_sampled_type,
                                                                sit->second.base_mip, sit->second.mip_cnt,
                                                                sit->second.first_slice, sit->second.slice_cnt);
                        if (v) {
                            view = v; real = true; tw = tit->second.width; th = tit->second.height; rfmt = tit->second.dxgi_format;
                            if (disjoint_rt_ok || tit->second.layout == VK_IMAGE_LAYOUT_GENERAL) srv_layout = VK_IMAGE_LAYOUT_GENERAL;
                            else if (is_depth_vk(tit->second.vk_format)) srv_layout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_READ_ONLY_OPTIMAL;
                            if (!cs_uav_set.empty() &&
                                std::find(cs_uav_set.begin(), cs_uav_set.end(), sit->second.resource) != cs_uav_set.end()) {
                                srv_layout = VK_IMAGE_LAYOUT_GENERAL;
                            }
                        }
                    }
                }
            }
            iinfos.push_back({VK_NULL_HANDLE, view, srv_layout});
            w.pImageInfo = &iinfos.back();
            if (diag_log) { char t[64]; std::snprintf(t, sizeof(t), " t%u=%s(%ux%u f%d d%u%s)", slot, real ? "R" : "D", tw, th, rfmt, rb.dim, rb.arrayed ? "a" : ""); summary += t; }
        } else if (rb.type == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER) {
            VkBuffer buf = g->dummy_buffer;
            VkDeviceSize off = 0;
            VkDeviceSize rng = 256;
            bool real = false;
            uint64_t res = 0;
            uint32_t dfmt = 0, vdim = 0, fe = 0, ne = 0, bfl = 0;
            if (rb.binding >= 600u && rb.binding < 664u) {
                const uint32_t uslot = rb.binding - 600u;
                const uint64_t uhandle = (set_idx == 1u && uslot < 8u) ? st.om_uav[uslot] : st.cs_uav[uslot];
                auto uit = g->uavs.find(uhandle);
                if (uit != g->uavs.end()) {
                    res = uit->second.resource; dfmt = uit->second.dxgi_format; vdim = uit->second.view_dim;
                    fe = uit->second.first_elem; ne = uit->second.num_elems; bfl = uit->second.buf_flags;
                }
            } else if (rb.binding >= 300u && rb.binding < 428u) {
                auto sit = g->srvs.find(srvs[rb.binding - 300u]);
                if (sit != g->srvs.end()) {
                    res = sit->second.resource; dfmt = sit->second.dxgi_format; vdim = sit->second.view_dim;
                    fe = sit->second.first_elem; ne = sit->second.num_elems; bfl = sit->second.buf_flags;
                }
            }
            if (res) {
                auto bit = g->buffers.find(res);
                if (bit != g->buffers.end() && bit->second.buffer) {
                    uint64_t voff = 0, vrng = 0;
                    if (compute_buf_view_range(bit->second, dfmt, dfmt, vdim, fe, ne, bfl,
                                               false, g->max_ssbo_range, voff, vrng)) {
                        buf = bit->second.buffer;
                        off = voff;
                        rng = vrng;
                        real = true;
                    }
                }
            }
            binfos.push_back({buf, off, rng});
            w.pBufferInfo = &binfos.back();
            if (diag_log) { char t[64]; std::snprintf(t, sizeof(t), " ssbo%u=%s(%llu+%llu)", rb.binding, real ? "R" : "D", (unsigned long long)off, (unsigned long long)rng); summary += t; }
        } else if (rb.type == VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER) {
            iinfos.push_back({g->dummy_sampler, dummy_srv_for_dim_locked(rb.dim, rb.arrayed), VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL});
            w.pImageInfo = &iinfos.back();
        } else if (rb.type == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE && g->dummy_storage_image_view) {
            VkImageView uview = (rb.dim == 2u && g->dummy_storage_3d_view) ? g->dummy_storage_3d_view : g->dummy_storage_image_view;
            bool real = false;
            uint32_t tw = 0, th = 0;
            uint32_t slot = (rb.binding >= 500u && rb.binding < 564u) ? (rb.binding - 500u) : UINT32_MAX;
            const uint64_t uhandle_img = (slot < 64u) ? ((set_idx == 1u && slot < 8u) ? st.om_uav[slot] : st.cs_uav[slot]) : 0ull;
            if (uhandle_img && (rb.dim == 1u || rb.dim == 2u) && !rb.arrayed) {
                auto uit = g->uavs.find(uhandle_img);
                if (uit != g->uavs.end()) {
                    auto tit = g->textures.find(uit->second.resource);
                    if (tit != g->textures.end()) {
                        VkImageView v = get_tex_uav_view_locked(tit->second, rb.dim);
                        if (v) {
                            uview = v;
                            real = true;
                            tw = tit->second.width;
                            th = tit->second.height;
                            if (out_uav_tex) out_uav_tex->push_back(uit->second.resource);
                        }
                    }
                }
            }
            iinfos.push_back({VK_NULL_HANDLE, uview, VK_IMAGE_LAYOUT_GENERAL});
            w.pImageInfo = &iinfos.back();
            if (diag_log) { char t[48]; std::snprintf(t, sizeof(t), " u%u=%s(%ux%u)", slot < 64u ? slot : rb.binding, real ? "R" : "D", tw, th); summary += t; }
        } else if ((rb.type == VK_DESCRIPTOR_TYPE_UNIFORM_TEXEL_BUFFER ||
                    rb.type == VK_DESCRIPTOR_TYPE_STORAGE_TEXEL_BUFFER) && g->dummy_texel_buf_view) {
            const bool is_st = (rb.type == VK_DESCRIPTOR_TYPE_STORAGE_TEXEL_BUFFER);
            VkBufferView tv = g->dummy_texel_buf_view;
            bool real = false;
            uint32_t dfmt = 0, vdim = 0, fe = 0, ne = 0, bfl = 0;
            uint64_t bsz = 0;
            uint64_t res = 0;
            if (!is_st && rb.binding >= 300u && rb.binding < 428u && srvs[rb.binding - 300u]) {
                auto sit = g->srvs.find(srvs[rb.binding - 300u]);
                if (sit != g->srvs.end()) {
                    res = sit->second.resource; dfmt = sit->second.dxgi_format; vdim = sit->second.view_dim;
                    fe = sit->second.first_elem; ne = sit->second.num_elems; bfl = sit->second.buf_flags;
                }
            } else if (is_st && rb.binding >= 500u && rb.binding < 564u) {
                const uint32_t us = rb.binding - 500u;
                const uint64_t uh = (set_idx == 1u && us < 8u) ? st.om_uav[us] : st.cs_uav[us];
                if (uh) {
                    auto uit = g->uavs.find(uh);
                    if (uit != g->uavs.end()) {
                        res = uit->second.resource; dfmt = uit->second.dxgi_format; vdim = uit->second.view_dim;
                        fe = uit->second.first_elem; ne = uit->second.num_elems; bfl = uit->second.buf_flags;
                    }
                }
            } else if (is_st && rb.binding >= 600u && rb.binding < 664u) {
                const uint32_t us = rb.binding - 600u;
                const uint64_t uh = (set_idx == 1u && us < 8u) ? st.om_uav[us] : st.cs_uav[us];
                if (uh) {
                    auto uit = g->uavs.find(uh);
                    if (uit != g->uavs.end()) {
                        res = uit->second.resource; dfmt = uit->second.dxgi_format; vdim = uit->second.view_dim;
                        fe = uit->second.first_elem; ne = uit->second.num_elems; bfl = uit->second.buf_flags;
                    }
                }
            }
            if (res) {
                auto bit = g->buffers.find(res);
                if (bit != g->buffers.end()) {
                    bsz = bit->second.size;
                    VkBufferView real_tv = get_buf_texel_view_locked(bit->second, dfmt, is_st, rb.img_sampled_type, vdim, fe, ne, bfl);
                    if (real_tv) { tv = real_tv; real = true; }
                }
            }
            tvinfos.push_back(tv);
            w.pTexelBufferView = &tvinfos.back();
            if (diag_log) { char t[48]; std::snprintf(t, sizeof(t), " tb%u=%s(%llu)", rb.binding, real ? "R" : "D", (unsigned long long)bsz); summary += t; }
        } else {
            continue;
        }
        writes.push_back(w);
    }
    if (!writes.empty()) vkUpdateDescriptorSets(g->device, (uint32_t)writes.size(), writes.data(), 0, nullptr);
    if (diag_log && !summary.empty()) VKLOG("  bind %s set%u:%s", tag, set_idx, summary.c_str());
    return ds;
}

static VkStencilOp d3d_stencil_op_to_vk(uint32_t op) {
    switch (op) {
        case 2: return VK_STENCIL_OP_ZERO;
        case 3: return VK_STENCIL_OP_REPLACE;
        case 4: return VK_STENCIL_OP_INCREMENT_AND_CLAMP;
        case 5: return VK_STENCIL_OP_DECREMENT_AND_CLAMP;
        case 6: return VK_STENCIL_OP_INVERT;
        case 7: return VK_STENCIL_OP_INCREMENT_AND_WRAP;
        case 8: return VK_STENCIL_OP_DECREMENT_AND_WRAP;
        default: return VK_STENCIL_OP_KEEP;
    }
}

static VkCompareOp d3d_cmp_to_vk(uint32_t fn) {
    static const VkCompareOp kCmp[9] = {
        VK_COMPARE_OP_ALWAYS,
        VK_COMPARE_OP_NEVER,            // 1 D3D11_COMPARISON_NEVER
        VK_COMPARE_OP_LESS,             // 2 LESS
        VK_COMPARE_OP_EQUAL,            // 3 EQUAL
        VK_COMPARE_OP_LESS_OR_EQUAL,    // 4 LESS_EQUAL
        VK_COMPARE_OP_GREATER,          // 5 GREATER
        VK_COMPARE_OP_NOT_EQUAL,        // 6 NOT_EQUAL
        VK_COMPARE_OP_GREATER_OR_EQUAL, // 7 GREATER_EQUAL
        VK_COMPARE_OP_ALWAYS,           // 8 ALWAYS
    };
    return (fn >= 1u && fn <= 8u) ? kCmp[fn] : VK_COMPARE_OP_LESS_OR_EQUAL;
}

static VkPipeline get_gfx_pipeline_locked(uint64_t vs_hash, const ShaderMeta& vs,
                                          uint64_t ps_hash, const ShaderMeta* ps,
                                          const ContextState& st, VkPipelineLayout pl,
                                          VkRenderPass target_rp, uint32_t num_color, bool has_depth) {
    uint64_t key = 1469598103934665603ull;
    auto mix = [&](uint64_t v) { key ^= v; key *= 1099511628211ull; };
    auto mix_bytes = [&](const uint8_t* p, size_t n) {
        for (size_t i = 0; i < n; ++i) { key ^= p[i]; key *= 1099511628211ull; }
    };
    mix(vs_hash); mix(ps_hash); mix(st.topology); mix(st.input_layout);
    mix((uint64_t)target_rp); mix(num_color); mix(has_depth ? 1ull : 0ull);
    if (st.blend_state) {
        auto bit = g->blend_states.find(st.blend_state);
        if (bit != g->blend_states.end()) {
            uint32_t ind = 0;
            std::memcpy(&ind, bit->second.desc_bytes + 4, 4);
            mix_bytes(bit->second.desc_bytes, ind ? 264u : 40u);
        }
    }
    if (st.rs_state) {
        auto rit = g->rs_states.find(st.rs_state);
        if (rit != g->rs_states.end()) mix_bytes(rit->second.desc_bytes, 40u);
    }
    if (has_depth && st.ds_state) {
        auto dit = g->ds_states.find(st.ds_state);
        if (dit != g->ds_states.end()) mix_bytes(dit->second.desc_bytes, 52u);
    }
    for (int i = 0; i < 8; ++i) mix(st.vb_strides[i]);
    auto it = g->gfx_pipe_cache.find(key);
    if (it != g->gfx_pipe_cache.end()) return it->second;

    VkShaderModule vs_mod = VK_NULL_HANDLE;
    VkShaderModule ps_mod = VK_NULL_HANDLE;
    auto destroy_tmp_mods = [&]() {
        if (vs_mod) { vkDestroyShaderModule(g->device, vs_mod, nullptr); vs_mod = VK_NULL_HANDLE; }
        if (ps_mod) { vkDestroyShaderModule(g->device, ps_mod, nullptr); ps_mod = VK_NULL_HANDLE; }
    };
    {
        std::vector<uint32_t> spv;
        if (load_spirv_from_pack(vs_hash, 0u, spv)) vs_mod = create_module(spv.data(), spv.size());
        if (!vs_mod) {
            g->counters.pipe_fails++;
            VKWARN("lazy VS create_module failed vs=%016llx", (unsigned long long)vs_hash);
            return VK_NULL_HANDLE;
        }
    }
    VkPipelineShaderStageCreateInfo stages[2]{};
    uint32_t stage_cnt = 1u;
    stages[0].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    stages[0].stage = VK_SHADER_STAGE_VERTEX_BIT;
    stages[0].module = vs_mod;
    stages[0].pName = "main";
    if (ps && ps->is_real && ps_hash) {
        std::vector<uint32_t> spv;
        if (load_spirv_from_pack(ps_hash, 1u, spv)) ps_mod = create_module(spv.data(), spv.size());
        if (!ps_mod) {
            destroy_tmp_mods();
            g->counters.pipe_fails++;
            VKWARN("lazy PS create_module failed ps=%016llx", (unsigned long long)ps_hash);
            return VK_NULL_HANDLE;
        }
        stages[1].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        stages[1].stage = VK_SHADER_STAGE_FRAGMENT_BIT;
        stages[1].module = ps_mod;
        stages[1].pName = "main";
        stage_cnt = 2u;
    }

    std::vector<VkVertexInputBindingDescription> vbinds;
    std::vector<VkVertexInputAttributeDescription> vattrs;
    if (!vs.refl.inputs.empty() && st.input_layout) {
        auto ilit = g->input_layouts.find(st.input_layout);
        if (ilit != g->input_layouts.end()) {
            uint32_t running_off[8]{};
            bool used_slot[8]{};
            bool inst_slot[8]{};
            for (const auto& el : ilit->second.elements) {
                uint32_t bsz = 4;
                VkFormat vf = dxgi_vertex_to_vk(el.dxgi_format, bsz);
                uint32_t off = el.aligned_byte_offset;
                const uint32_t sl = el.input_slot < 8u ? el.input_slot : 0u;
                if (off == 0xFFFFFFFFu) off = running_off[sl];
                running_off[sl] = off + bsz;
                int32_t loc = el.location;
                // Prefer the live VS DXBC ISGN (works even if CreateInputLayout used dummy bytecode).
                if (loc < 0 && !vs.isgn.empty()) {
                    for (const auto& ip : vs.isgn) {
                        if (ip.semantic_index == el.semantic_index &&
                            strcasecmp(ip.semantic_name.c_str(), el.semantic_name.c_str()) == 0) {
                            loc = (int32_t)ip.reg;
                            break;
                        }
                    }
                }
                if (loc < 0 || vf == VK_FORMAT_UNDEFINED) continue;
                bool needed = false;
                for (const auto& ri : vs.refl.inputs) if (ri.location == (uint32_t)loc) { needed = true; break; }
                if (!needed) continue;
                vattrs.push_back({(uint32_t)loc, sl, vf, off});
                used_slot[sl] = true;
                if (el.input_slot_class == 1u) inst_slot[sl] = true;
            }
            for (uint32_t sl = 0; sl < 8u; ++sl) {
                if (!used_slot[sl]) continue;
                uint32_t stride = st.vb_strides[sl] ? st.vb_strides[sl] : running_off[sl];
                vbinds.push_back({sl, stride, inst_slot[sl] ? VK_VERTEX_INPUT_RATE_INSTANCE : VK_VERTEX_INPUT_RATE_VERTEX});
            }
        }
    }
    VkPipelineVertexInputStateCreateInfo vi{VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO};
    vi.vertexBindingDescriptionCount = (uint32_t)vbinds.size();
    vi.pVertexBindingDescriptions = vbinds.empty() ? nullptr : vbinds.data();
    vi.vertexAttributeDescriptionCount = (uint32_t)vattrs.size();
    vi.pVertexAttributeDescriptions = vattrs.empty() ? nullptr : vattrs.data();

    VkPrimitiveTopology topo = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;
    if (st.topology == 1) topo = VK_PRIMITIVE_TOPOLOGY_POINT_LIST;
    else if (st.topology == 2) topo = VK_PRIMITIVE_TOPOLOGY_LINE_LIST;
    else if (st.topology == 3) topo = VK_PRIMITIVE_TOPOLOGY_LINE_STRIP;
    else if (st.topology == 5) topo = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_STRIP;
    VkPipelineInputAssemblyStateCreateInfo ia{VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO};
    ia.topology = topo;

    VkPipelineViewportStateCreateInfo vp{VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO};
    vp.viewportCount = 1;
    vp.scissorCount = 1;

    VkCullModeFlags cull = VK_CULL_MODE_NONE;
    VkFrontFace ff = VK_FRONT_FACE_CLOCKWISE;
    VkPolygonMode poly = VK_POLYGON_MODE_FILL;
    VkBool32 depth_clamp = VK_FALSE;
    VkBool32 depth_bias_en = VK_FALSE;
    float bias_const = 0.0f, bias_clamp = 0.0f, bias_slope = 0.0f;
    if (st.rs_state) {
        auto rit = g->rs_states.find(st.rs_state);
        if (rit != g->rs_states.end()) {
            const uint8_t* rd = rit->second.desc_bytes;
            uint32_t fm = 3, cm = 1, ccw = 0, dclip = 1;
            int32_t dbias = 0;
            std::memcpy(&fm, rd + 0, 4);
            std::memcpy(&cm, rd + 4, 4);
            std::memcpy(&ccw, rd + 8, 4);
            std::memcpy(&dbias, rd + 12, 4);
            std::memcpy(&bias_clamp, rd + 16, 4);
            std::memcpy(&bias_slope, rd + 20, 4);
            std::memcpy(&dclip, rd + 24, 4);
            if (fm == 2u) poly = VK_POLYGON_MODE_LINE;
            if (cm == 2) cull = VK_CULL_MODE_FRONT_BIT;
            else if (cm == 3) cull = VK_CULL_MODE_BACK_BIT;
            ff = ccw ? VK_FRONT_FACE_COUNTER_CLOCKWISE : VK_FRONT_FACE_CLOCKWISE;
            depth_clamp = (dclip == 0u) ? VK_TRUE : VK_FALSE;
            if (dbias != 0 || bias_slope != 0.0f) {
                depth_bias_en = VK_TRUE;
                bias_const = (float)dbias;
            }
        }
    }
    VkPipelineRasterizationStateCreateInfo rs{VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO};
    rs.depthClampEnable = depth_clamp;
    rs.polygonMode = poly;
    rs.cullMode = cull;
    rs.frontFace = ff;
    rs.depthBiasEnable = depth_bias_en;
    rs.depthBiasConstantFactor = bias_const;
    rs.depthBiasClamp = bias_clamp;
    rs.depthBiasSlopeFactor = bias_slope;
    rs.lineWidth = 1.0f;

    VkPipelineMultisampleStateCreateInfo ms{VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO};
    ms.rasterizationSamples = VK_SAMPLE_COUNT_1_BIT;

    VkPipelineColorBlendAttachmentState cbas[8]{};
    const uint32_t cb_count = std::min(num_color, 8u);
    for (uint32_t i = 0; i < std::max(1u, cb_count); ++i) {
        cbas[i].colorWriteMask = VK_COLOR_COMPONENT_R_BIT | VK_COLOR_COMPONENT_G_BIT |
                                 VK_COLOR_COMPONENT_B_BIT | VK_COLOR_COMPONENT_A_BIT;
    }
    if (st.blend_state) {
        auto bit = g->blend_states.find(st.blend_state);
        if (bit != g->blend_states.end()) {
            uint32_t ind = 0;
            std::memcpy(&ind, bit->second.desc_bytes + 4, 4);
            for (uint32_t i = 0; i < std::max(1u, cb_count); ++i) {
                const uint8_t* rtb = bit->second.desc_bytes + 8 + (ind ? (i * 32u) : 0u);
                uint32_t ben = 0, sb = 2, db = 1, bo = 1, sba = 2, dba = 1, boa = 1;
                std::memcpy(&ben, rtb + 0, 4);
                std::memcpy(&sb, rtb + 4, 4);
                std::memcpy(&db, rtb + 8, 4);
                std::memcpy(&bo, rtb + 12, 4);
                std::memcpy(&sba, rtb + 16, 4);
                std::memcpy(&dba, rtb + 20, 4);
                std::memcpy(&boa, rtb + 24, 4);
                cbas[i].colorWriteMask = (VkColorComponentFlags)(rtb[28] & 0xFu);
                if (ben) {
                    cbas[i].blendEnable = VK_TRUE;
                    cbas[i].srcColorBlendFactor = dxgi_blend_to_vk(sb, false);
                    cbas[i].dstColorBlendFactor = dxgi_blend_to_vk(db, false);
                    cbas[i].colorBlendOp = dxgi_blend_op_to_vk(bo);
                    cbas[i].srcAlphaBlendFactor = dxgi_blend_to_vk(sba, true);
                    cbas[i].dstAlphaBlendFactor = dxgi_blend_to_vk(dba, true);
                    cbas[i].alphaBlendOp = dxgi_blend_op_to_vk(boa);
                }
            }
        }
    }
    VkPipelineColorBlendStateCreateInfo cb{VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO};
    cb.attachmentCount = cb_count;
    cb.pAttachments = cb_count ? cbas : nullptr;

    VkPipelineDepthStencilStateCreateInfo dss{VK_STRUCTURE_TYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO};
    dss.depthTestEnable = VK_FALSE;
    dss.depthWriteEnable = VK_FALSE;
    dss.depthCompareOp = VK_COMPARE_OP_ALWAYS;
    if (has_depth && st.ds_state) {
        auto dit = g->ds_states.find(st.ds_state);
        if (dit != g->ds_states.end()) {
            const uint8_t* dd = dit->second.desc_bytes;
            uint32_t d_en = 0, d_wr = 0, d_fn = 2, st_en = 0;
            std::memcpy(&d_en, dd + 0, 4);
            std::memcpy(&d_wr, dd + 4, 4);
            std::memcpy(&d_fn, dd + 8, 4);
            std::memcpy(&st_en, dd + 12, 4);
            dss.depthTestEnable = d_en ? VK_TRUE : VK_FALSE;
            dss.depthWriteEnable = (d_en && d_wr) ? VK_TRUE : VK_FALSE;
            dss.depthCompareOp = d3d_cmp_to_vk(d_fn);
            if (st_en) {
                const uint32_t rmask = dd[16];
                const uint32_t wmask = dd[17];
                uint32_t f_fail = 1, f_dfail = 1, f_pass = 1, f_fn = 8;
                uint32_t b_fail = 1, b_dfail = 1, b_pass = 1, b_fn = 8;
                std::memcpy(&f_fail, dd + 20, 4);
                std::memcpy(&f_dfail, dd + 24, 4);
                std::memcpy(&f_pass, dd + 28, 4);
                std::memcpy(&f_fn, dd + 32, 4);
                std::memcpy(&b_fail, dd + 36, 4);
                std::memcpy(&b_dfail, dd + 40, 4);
                std::memcpy(&b_pass, dd + 44, 4);
                std::memcpy(&b_fn, dd + 48, 4);
                dss.stencilTestEnable = VK_TRUE;
                dss.front = {d3d_stencil_op_to_vk(f_fail), d3d_stencil_op_to_vk(f_pass),
                             d3d_stencil_op_to_vk(f_dfail), d3d_cmp_to_vk(f_fn), rmask, wmask, 0u};
                dss.back  = {d3d_stencil_op_to_vk(b_fail), d3d_stencil_op_to_vk(b_pass),
                             d3d_stencil_op_to_vk(b_dfail), d3d_cmp_to_vk(b_fn), rmask, wmask, 0u};
            }
        }
    }

    VkDynamicState dyn[4] = {VK_DYNAMIC_STATE_VIEWPORT, VK_DYNAMIC_STATE_SCISSOR,
                             VK_DYNAMIC_STATE_BLEND_CONSTANTS, VK_DYNAMIC_STATE_STENCIL_REFERENCE};
    VkPipelineDynamicStateCreateInfo ds{VK_STRUCTURE_TYPE_PIPELINE_DYNAMIC_STATE_CREATE_INFO};
    ds.dynamicStateCount = 4;
    ds.pDynamicStates = dyn;

    VkGraphicsPipelineCreateInfo pci{VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO};
    pci.stageCount = stage_cnt;
    pci.pStages = stages;
    pci.pVertexInputState = &vi;
    pci.pInputAssemblyState = &ia;
    pci.pViewportState = &vp;
    pci.pRasterizationState = &rs;
    pci.pMultisampleState = &ms;
    pci.pDepthStencilState = has_depth ? &dss : nullptr;
    pci.pColorBlendState = &cb;
    pci.pDynamicState = &ds;
    pci.layout = pl;
    pci.renderPass = target_rp;
    pci.subpass = 0;

    VkPipeline pipe = VK_NULL_HANDLE;
    VkResult res = VK_ERROR_UNKNOWN;
    {
        std::lock_guard<std::mutex> plk(g->pipeline_mtx);
        res = vkCreateGraphicsPipelines(g->device, g->pipeline_cache, 1, &pci, nullptr, &pipe);
    }
    if ((res != VK_SUCCESS || !pipe) && num_color == 0u && stage_cnt == 2u) {
        // D3D11 depth/stencil-only passes sometimes leave an unrelated PS bound whose inputs
        // are missing from the VS; Vulkan rejects interface mismatch with -13. Retry VS-only.
        pci.stageCount = 1u;
        {
            std::lock_guard<std::mutex> plk(g->pipeline_mtx);
            res = vkCreateGraphicsPipelines(g->device, g->pipeline_cache, 1, &pci, nullptr, &pipe);
        }
    }
    destroy_tmp_mods();
    if (res != VK_SUCCESS || !pipe) {
        g->counters.pipe_fails++;
        VKWARN("vkCreateGraphicsPipelines failed (%d) vs=%016llx ps=%016llx topo=%u il=%zu nrt=%u d=%d",
               (int)res, (unsigned long long)vs_hash, (unsigned long long)ps_hash, st.topology, vattrs.size(), num_color, (int)has_depth);
        return VK_NULL_HANDLE;
    }
    g->gfx_pipe_cache[key] = pipe;
    g->pipelines_created++;
    if (++g->pipelines_since_flush >= 16u) flush_pipeline_cache_locked("16-pipes");
    VKLOG("gfx pipeline compiled #%llu: vs=%016llx ps=%016llx topo=%u attrs=%zu blend=%d sten=%d nrt=%u [REAL]",
          (unsigned long long)g->pipelines_created, (unsigned long long)vs_hash,
          (unsigned long long)ps_hash, st.topology, vattrs.size(), (int)cbas[0].blendEnable, (int)dss.stencilTestEnable, cb_count);
    return pipe;
}

static void collect_srv_needs_transition_locked(uint32_t set_idx, const ShaderReflection& refl,
                                                const ContextState& st, uint32_t num_active_rt,
                                                const uint64_t* active_rt_res, uint64_t active_dsv_res,
                                                const std::vector<uint64_t>& skip_set,
                                                std::vector<uint64_t>& out_tex,
                                                const uint32_t* active_rt_mip = nullptr,
                                                const uint32_t* active_rt_slice = nullptr,
                                                uint32_t* out_gen_rt_mask = nullptr) {
    const uint64_t* srvs = (set_idx == 0) ? st.vs_srv : (set_idx == 1 ? st.ps_srv : st.cs_srv);
    for (const auto& rb : refl.bindings) {
        if (rb.set != set_idx || rb.type != VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE) continue;
        const uint32_t slot = rb.binding >= 100u ? rb.binding - 100u : 0u;
        if (slot >= 128u || !srvs[slot] || (rb.dim != 1u && rb.dim != 2u && rb.dim != 3u)) continue;
        auto sit = g->srvs.find(srvs[slot]);
        if (sit == g->srvs.end() || !sit->second.resource) continue;
        const uint64_t rh = sit->second.resource;
        bool haz = (active_dsv_res && active_dsv_res == rh);
        auto tit = g->textures.find(rh);
        if (tit == g->textures.end() || !tit->second.image || tit->second.swapchain_owned) continue;
        for (uint32_t ai = 0; ai < num_active_rt && !haz; ++ai) {
            if (active_rt_res && active_rt_res[ai] == rh) {
                bool disj = false;
                if (active_rt_mip && out_gen_rt_mask) {
                    const uint32_t lc = std::max(1u, tit->second.alloc_mips);
                    const uint32_t s_bm = std::min(sit->second.base_mip, lc - 1u);
                    const uint32_t s_mc = (sit->second.mip_cnt == 0u || sit->second.mip_cnt == 0xFFFFFFFFu)
                                              ? (lc - s_bm)
                                              : std::max(1u, std::min(sit->second.mip_cnt, lc - s_bm));
                    const uint32_t r_m = active_rt_mip[ai];
                    if (r_m < s_bm || r_m >= s_bm + s_mc) disj = true;
                    else if (active_rt_slice && tit->second.array_layers > 1u) {
                        const uint32_t ac = std::max(1u, tit->second.array_layers);
                        const uint32_t s_fs = std::min(sit->second.first_slice, ac - 1u);
                        const uint32_t s_sc = (sit->second.slice_cnt == 0u || sit->second.slice_cnt == 0xFFFFFFFFu)
                                                  ? (ac - s_fs)
                                                  : std::max(1u, std::min(sit->second.slice_cnt, ac - s_fs));
                        const uint32_t r_s = active_rt_slice[ai];
                        if (r_s < s_fs || r_s >= s_fs + s_sc) disj = true;
                    }
                }
                if (disj) { *out_gen_rt_mask |= (1u << ai); }
                else { haz = true; }
            }
        }
        if (haz) continue;
        if (!skip_set.empty() && std::find(skip_set.begin(), skip_set.end(), rh) != skip_set.end()) continue;
        if (dxgi_is_bcn((uint32_t)tit->second.dxgi_format) && tit->second.layout == VK_IMAGE_LAYOUT_UNDEFINED) continue;
        const VkImageLayout want = is_depth_vk(tit->second.vk_format)
                                       ? VK_IMAGE_LAYOUT_DEPTH_STENCIL_READ_ONLY_OPTIMAL
                                       : VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
        if (tit->second.layout != want && tit->second.layout != VK_IMAGE_LAYOUT_GENERAL) {
            out_tex.push_back(rh);
        }
    }
}

static void transition_srvs_for_read_locked(VkCommandBuffer cmd, const std::vector<uint64_t>& srv_tex,
                                            VkPipelineStageFlags dst_stage) {
    for (uint64_t rh : srv_tex) {
        auto tit = g->textures.find(rh);
        if (tit == g->textures.end() || !tit->second.image || tit->second.swapchain_owned) continue;
        const bool is_d = is_depth_vk(tit->second.vk_format);
        const VkImageLayout want = is_d ? VK_IMAGE_LAYOUT_DEPTH_STENCIL_READ_ONLY_OPTIMAL
                                        : VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
        if (tit->second.layout == want || tit->second.layout == VK_IMAGE_LAYOUT_GENERAL) continue;
        const bool undef = (tit->second.layout == VK_IMAGE_LAYOUT_UNDEFINED);
        const VkImageAspectFlags asp = is_d ? depth_aspect_vk(tit->second.vk_format) : VK_IMAGE_ASPECT_COLOR_BIT;
        image_barrier_aspect(cmd, tit->second.image, tit->second.layout, want,
                             undef ? VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT : VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                             dst_stage,
                             undef ? 0u : (VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT),
                             VK_ACCESS_SHADER_READ_BIT, asp);
        tit->second.layout = want;
    }
}

static bool try_execute_dispatch_locked(const ContextState& st, uint32_t gx, uint32_t gy, uint32_t gz,
                                        uint64_t indirect_buf = 0, uint32_t indirect_off = 0) {
    if (!g || !g->initialized || !st.cs) return false;
    VkBuffer ind_vkbuf = VK_NULL_HANDLE;
    if (indirect_buf) {
        auto bit = g->buffers.find(indirect_buf);
        if (bit == g->buffers.end() || !bit->second.buffer || (uint64_t)indirect_off + 12ull > bit->second.size) return false;
        ind_vkbuf = bit->second.buffer;
    } else {
        if (!gx || !gy || !gz) return false;
        if ((uint64_t)gx * gy * gz > (1ull << 20)) return false;
    }
    const uint64_t csh = obj(st.cs)->aux;
    auto csit = g->shaders.find(csh);
    if (csit == g->shaders.end() || !csit->second.is_real) return false;
    // CS SPIR-V uses DescriptorSet 2 (matching ac_dxbc2spv.c); provide empty sets 0 and 1.
    VkDescriptorSetLayout empty_dsl = get_dsl_locked(0, nullptr, VK_SHADER_STAGE_VERTEX_BIT);
    VkDescriptorSetLayout dsl2 = get_dsl_locked(2, &csit->second.refl, VK_SHADER_STAGE_COMPUTE_BIT);
    VkPipelineLayout pl = get_pipe_layout_locked(empty_dsl, empty_dsl, dsl2);
    if (!pl || !g->oneshot_desc_pool) return false;
    VkPipeline pipe = VK_NULL_HANDLE;
    auto pit = g->cs_pipe_cache.find(csh);
    if (pit != g->cs_pipe_cache.end()) {
        pipe = pit->second;
    } else {
        std::vector<uint32_t> spv;
        VkShaderModule cs_mod = VK_NULL_HANDLE;
        if (load_spirv_from_pack(csh, 2u, spv)) cs_mod = create_module(spv.data(), spv.size());
        if (!cs_mod) {
            g->counters.pipe_fails++;
            VKWARN("lazy CS create_module failed cs=%016llx", (unsigned long long)csh);
            return false;
        }
        VkComputePipelineCreateInfo ci{VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO};
        ci.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        ci.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT;
        ci.stage.module = cs_mod;
        ci.stage.pName = "main";
        ci.layout = pl;
        VkResult r = VK_ERROR_UNKNOWN;
        {
            std::lock_guard<std::mutex> plk(g->pipeline_mtx);
            r = vkCreateComputePipelines(g->device, g->pipeline_cache, 1, &ci, nullptr, &pipe);
        }
        vkDestroyShaderModule(g->device, cs_mod, nullptr);
        if (r != VK_SUCCESS || !pipe) {
            g->counters.pipe_fails++;
            VKWARN("vkCreateComputePipelines failed (%d) cs=%016llx", (int)r, (unsigned long long)csh);
            return false;
        }
        g->cs_pipe_cache[csh] = pipe;
        g->pipelines_created++;
        if (++g->pipelines_since_flush >= 16u) flush_pipeline_cache_locked("16-pipes-cs");
    }
    if (g->device_lost) return false;
    const bool diag = (g->counters.real_dispatches < 4u);
    const bool in_frame = (g->counters.real_draws > 0u);
    VkDescriptorPool cpool = in_frame ? g->desc_pool[g->frame_index] : g->oneshot_desc_pool;
    if (in_frame) {
        if (!ensure_frame_cmd_locked()) return false;
        end_active_rp_locked();
    } else {
        vkResetDescriptorPool(g->device, g->oneshot_desc_pool, 0);
    }
    auto& uav_tex = g->sc_uav_tex;
    uav_tex.clear();
    for (const auto& rb0 : csit->second.refl.bindings) {
        if (rb0.set == 2u && rb0.type == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE &&
            rb0.binding >= 500u && rb0.binding < 564u && st.cs_uav[rb0.binding - 500u]) {
            auto uit0 = g->uavs.find(st.cs_uav[rb0.binding - 500u]);
            if (uit0 != g->uavs.end() && uit0->second.resource) {
                auto tit0 = g->textures.find(uit0->second.resource);
                if (tit0 != g->textures.end() && tit0->second.image && (tit0->second.usage & VK_IMAGE_USAGE_STORAGE_BIT))
                    uav_tex.push_back(uit0->second.resource);
            }
        }
    }
    std::sort(uav_tex.begin(), uav_tex.end());
    uav_tex.erase(std::unique(uav_tex.begin(), uav_tex.end()), uav_tex.end());
    auto& srv_tex = g->sc_srv_tex;
    srv_tex.clear();
    collect_srv_needs_transition_locked(2u, csit->second.refl, st, 0u, nullptr, 0ull, uav_tex, srv_tex);
    std::sort(srv_tex.begin(), srv_tex.end());
    srv_tex.erase(std::unique(srv_tex.begin(), srv_tex.end()), srv_tex.end());
    if (in_frame && !srv_tex.empty()) {
        transition_srvs_for_read_locked(g->frame_cmd[g->frame_index], srv_tex, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT);
    }
    uav_tex.clear();
    VkDescriptorSet ds = alloc_and_write_set_locked(cpool, dsl2, 2, csit->second.refl, st, diag, "CS", 0u, nullptr, &uav_tex);
    if (!ds) return false;
    // Deduplicate UAV image handles before emitting layout barriers.
    std::sort(uav_tex.begin(), uav_tex.end());
    uav_tex.erase(std::unique(uav_tex.begin(), uav_tex.end()), uav_tex.end());
    g->last_cs_hash = csh;
    g->last_cs_gx = gx; g->last_cs_gy = gy; g->last_cs_gz = gz;
    auto record_cs = [&](VkCommandBuffer cmd) {
        if (!in_frame && !srv_tex.empty()) {
            transition_srvs_for_read_locked(cmd, srv_tex, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT);
        }
        for (uint64_t rh : uav_tex) {
            auto tit = g->textures.find(rh);
            if (tit != g->textures.end() && tit->second.image && tit->second.layout != VK_IMAGE_LAYOUT_GENERAL) {
                const bool undef = (tit->second.layout == VK_IMAGE_LAYOUT_UNDEFINED);
                image_barrier(cmd, tit->second.image,
                              tit->second.layout, VK_IMAGE_LAYOUT_GENERAL,
                              undef ? VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT : VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                              VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                              undef ? 0u : (VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT),
                              VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT);
                tit->second.layout = VK_IMAGE_LAYOUT_GENERAL;
            }
        }
        VkMemoryBarrier mb0{VK_STRUCTURE_TYPE_MEMORY_BARRIER};
        mb0.srcAccessMask = VK_ACCESS_MEMORY_WRITE_BIT;
        mb0.dstAccessMask = VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT;
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                             0, 1, &mb0, 0, nullptr, 0, nullptr);
        vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pipe);
        vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pl, 2, 1, &ds, 0, nullptr);
        if (ind_vkbuf) vkCmdDispatchIndirect(cmd, ind_vkbuf, indirect_off);
        else vkCmdDispatch(cmd, gx, gy, gz);
        for (uint64_t rh : uav_tex) {
            auto tit = g->textures.find(rh);
            if (tit != g->textures.end() && tit->second.image) {
                image_barrier(cmd, tit->second.image,
                              VK_IMAGE_LAYOUT_GENERAL, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
                              VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                              VK_PIPELINE_STAGE_VERTEX_SHADER_BIT | VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT |
                                  VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_TRANSFER_BIT,
                              VK_ACCESS_SHADER_WRITE_BIT,
                              VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_TRANSFER_READ_BIT);
                tit->second.layout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
            }
        }
        VkMemoryBarrier mb{VK_STRUCTURE_TYPE_MEMORY_BARRIER};
        mb.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT;
        mb.dstAccessMask = VK_ACCESS_HOST_READ_BIT | VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT |
                           VK_ACCESS_INDIRECT_COMMAND_READ_BIT | VK_ACCESS_INDEX_READ_BIT |
                           VK_ACCESS_UNIFORM_READ_BIT | VK_ACCESS_VERTEX_ATTRIBUTE_READ_BIT |
                           VK_ACCESS_TRANSFER_READ_BIT | VK_ACCESS_TRANSFER_WRITE_BIT |
                           VK_ACCESS_COLOR_ATTACHMENT_READ_BIT | VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                             VK_PIPELINE_STAGE_DRAW_INDIRECT_BIT | VK_PIPELINE_STAGE_ALL_GRAPHICS_BIT |
                             VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_TRANSFER_BIT |
                             VK_PIPELINE_STAGE_HOST_BIT,
                             0, 1, &mb, 0, nullptr, 0, nullptr);
    };
    bool submitted = true;
    if (in_frame) record_cs(g->frame_cmd[g->frame_index]);
    else submitted = one_shot("cs_dispatch", record_cs);
    if (!submitted) return false;
    const uint64_t nd = ++g->counters.real_dispatches;
    if (diag) {
        VKLOG("REAL DISPATCH #%llu: cs=%016llx (%u,%u,%u) [REAL:compute]",
              (unsigned long long)nd, (unsigned long long)csh, gx, gy, gz);
    }
    return true;
}

static bool try_execute_sc_draw_locked(const ContextState& st, CmdOpKind kind, uint32_t u0, uint32_t u1, uint32_t u2, uint32_t u3, uint64_t obj0) {
    if (!g || !g->initialized || g->device_lost || !st.vs) return false;
    bool has_rt0 = (st.bound_rtvs[0] != 0u);
    if (!has_rt0 && !st.bound_dsv) { g->counters.draws_null_rtv++; return false; }
    bool is_sc = false;
    if (has_rt0) {
        auto rit0 = g->rtvs.find(st.bound_rtvs[0]);
        if (rit0 == g->rtvs.end()) { g->counters.draws_offscreen++; return false; }
        is_sc = rit0->second.is_swapchain;
        if (!is_sc) g->counters.draws_offscreen++;
    } else {
        g->counters.draws_null_rtv++;
    }

    const uint64_t vsh = obj(st.vs)->aux;
    const uint64_t psh = st.ps ? obj(st.ps)->aux : 0ull;
    auto vsit = g->shaders.find(vsh);
    auto psit = st.ps ? g->shaders.find(psh) : g->shaders.end();
    const bool has_ps = (st.ps != 0u && psit != g->shaders.end() && psit->second.is_real);
    if (vsit == g->shaders.end() || !vsit->second.is_real || (st.ps != 0u && !has_ps)) {
        return false;
    }
    if (is_sc && !has_ps) return false;

    uint32_t num_color = 1u;
    uint32_t target_w = g->extent.width, target_h = g->extent.height;
    VkRenderPass target_rp = VK_NULL_HANDLE;
    VkFramebuffer target_fb = VK_NULL_HANDLE;
    VkFormat color_fmts[8]{};
    VkImageView color_views[8]{};
    uint64_t color_res[8]{};
    uint32_t color_mips[8]{};
    uint32_t color_slices[8]{};
    uint32_t gen_rt_mask = 0u;
    VkFormat depth_fmt = VK_FORMAT_UNDEFINED;
    VkImageView depth_view = VK_NULL_HANDLE;
    uint64_t depth_res = 0;

    if (!is_sc) {
        num_color = 0u;
        if (has_rt0) {
            const uint32_t max_rt = std::min<uint32_t>(std::max(1u, st.num_rtvs), 8u);
            for (uint32_t i = 0; i < max_rt; ++i) {
                if (!st.bound_rtvs[i]) break;
                auto rit = g->rtvs.find(st.bound_rtvs[i]);
                if (rit == g->rtvs.end() || rit->second.is_swapchain) break;
                auto tit = g->textures.find(rit->second.resource);
                if (tit == g->textures.end() || !tit->second.image) break;
                const uint32_t eff_mip = std::min(rit->second.mip, std::max(1u, tit->second.alloc_mips) - 1u);
                const uint32_t eff_sl  = std::min(rit->second.first_slice, std::max(1u, tit->second.array_layers) - 1u);
                const uint32_t mw = std::max(1u, tit->second.width >> eff_mip);
                const uint32_t mh = std::max(1u, tit->second.height >> eff_mip);
                if (i == 0u) { target_w = mw; target_h = mh; }
                else if (mw != target_w || mh != target_h) break;
                VkImageView rtv_v = get_tex_rtv_view_locked(tit->second, eff_mip, eff_sl);
                if (!rtv_v) break;
                color_fmts[num_color] = tit->second.vk_format;
                color_views[num_color] = rtv_v;
                color_res[num_color] = rit->second.resource;
                color_mips[num_color] = eff_mip;
                color_slices[num_color] = eff_sl;
                num_color++;
            }
        }
        if (st.bound_dsv) {
            auto dit = g->dsvs.find(st.bound_dsv);
            if (dit != g->dsvs.end()) {
                auto dtit = g->textures.find(dit->second.resource);
                if (dtit != g->textures.end() && dtit->second.image) {
                    const uint32_t dm = std::min(dit->second.mip, std::max(1u, dtit->second.alloc_mips) - 1u);
                    const uint32_t ds_sl = std::min(dit->second.first_slice, std::max(1u, dtit->second.array_layers) - 1u);
                    const uint32_t dw = std::max(1u, dtit->second.width >> dm);
                    const uint32_t dh = std::max(1u, dtit->second.height >> dm);
                    if (num_color == 0u || (dw == target_w && dh == target_h)) {
                        VkImageView dv = get_tex_dsv_view_locked(dtit->second, dm, ds_sl);
                        if (dv) {
                            depth_fmt = dtit->second.vk_format;
                            depth_view = dv;
                            depth_res = dit->second.resource;
                            if (num_color == 0u) { target_w = dw; target_h = dh; }
                        }
                    }
                }
            }
        }
        if ((num_color == 0u && depth_view == VK_NULL_HANDLE) || !target_w || !target_h) return false;
    }

    if (!ensure_frame_cmd_locked()) return false;
    auto& srv_tex = g->sc_srv_tex;
    srv_tex.clear();
    const auto& no_skip = g->sc_empty_skip;
    collect_srv_needs_transition_locked(0u, vsit->second.refl, st, is_sc ? 0u : num_color, is_sc ? nullptr : color_res, is_sc ? 0ull : depth_res, no_skip, srv_tex,
                                        is_sc ? nullptr : color_mips, is_sc ? nullptr : color_slices, is_sc ? nullptr : &gen_rt_mask);
    if (has_ps) {
        collect_srv_needs_transition_locked(1u, psit->second.refl, st, is_sc ? 0u : num_color, is_sc ? nullptr : color_res, is_sc ? 0ull : depth_res, no_skip, srv_tex,
                                            is_sc ? nullptr : color_mips, is_sc ? nullptr : color_slices, is_sc ? nullptr : &gen_rt_mask);
    }
    if (!is_sc) {
        target_rp = get_off_render_pass_locked(num_color, color_fmts, depth_fmt, gen_rt_mask);
        if (!target_rp) return false;
        target_fb = get_off_framebuffer_locked(target_rp, target_w, target_h, num_color, color_views, depth_view);
        if (!target_fb) return false;
    }
    bool need_rp_switch = is_sc ? (!g->active_is_sc || g->active_fb != g->framebuffers[g->image_index])
                                : (g->active_is_sc || g->active_rp != target_rp || g->active_fb != target_fb);
    if (!srv_tex.empty()) {
        std::sort(srv_tex.begin(), srv_tex.end());
        srv_tex.erase(std::unique(srv_tex.begin(), srv_tex.end()), srv_tex.end());
        if (gen_rt_mask) {
            for (uint32_t i = 0; i < num_color; ++i) {
                if (gen_rt_mask & (1u << i)) {
                    srv_tex.erase(std::remove(srv_tex.begin(), srv_tex.end(), color_res[i]), srv_tex.end());
                }
            }
        }
        end_active_rp_locked();
        need_rp_switch = true;
        if (!srv_tex.empty()) {
            transition_srvs_for_read_locked(g->frame_cmd[g->frame_index], srv_tex,
                                            VK_PIPELINE_STAGE_VERTEX_SHADER_BIT | VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT);
        }
    } else if (need_rp_switch) {
        end_active_rp_locked();
    }

    const VkRenderPass pipe_rp = is_sc ? (g->sc_rp_opened ? g->sc_load_rp : g->render_pass) : target_rp;
    const VkRenderPass exact_rp = (is_sc && g->active_is_sc && g->active_rp) ? g->active_rp : pipe_rp;
    VkDescriptorSetLayout dsl0 = get_dsl_locked(0, &vsit->second.refl, VK_SHADER_STAGE_VERTEX_BIT);
    VkDescriptorSetLayout dsl1 = get_dsl_locked(1, has_ps ? &psit->second.refl : nullptr, VK_SHADER_STAGE_FRAGMENT_BIT);
    VkPipelineLayout pl = get_pipe_layout_locked(dsl0, dsl1, VK_NULL_HANDLE);
    if (!pl) return false;
    VkPipeline pipe = get_gfx_pipeline_locked(vsh, vsit->second, has_ps ? psh : 0ull, has_ps ? &psit->second : nullptr, st, pl,
                                              exact_rp, num_color, depth_view != VK_NULL_HANDLE);
    if (!pipe) return false;

    const bool diag = is_sc ? (g->counters.real_draws < 8u) : (g->counters.offscreen_draws_real < 8u);
    VkDescriptorPool pool = g->desc_pool[g->frame_index];
    VkDescriptorSet ds0 = alloc_and_write_set_locked(pool, dsl0, 0, vsit->second.refl, st, diag,
                                                     is_sc ? "VS" : "OVS", is_sc ? 0u : num_color, is_sc ? nullptr : color_res, nullptr, is_sc ? 0ull : depth_res,
                                                     is_sc ? nullptr : color_mips, is_sc ? nullptr : color_slices, gen_rt_mask);
    ShaderReflection empty_refl{};
    VkDescriptorSet ds1 = alloc_and_write_set_locked(pool, dsl1, 1, has_ps ? psit->second.refl : empty_refl, st, diag && has_ps,
                                                     is_sc ? "PS" : "OPS", is_sc ? 0u : num_color, is_sc ? nullptr : color_res, nullptr, is_sc ? 0ull : depth_res,
                                                     is_sc ? nullptr : color_mips, is_sc ? nullptr : color_slices, gen_rt_mask);
    if (!ds0 || !ds1) return false;

    VkCommandBuffer cmd = g->frame_cmd[g->frame_index];
    if (is_sc) {
        if (!begin_sc_rp_locked()) return false;
    } else if (need_rp_switch) {
        for (uint32_t i = 0; i < num_color; ++i) {
            auto tit = g->textures.find(color_res[i]);
            if (tit != g->textures.end()) {
                const VkImageLayout old_l = tit->second.layout;
                const bool use_g = (gen_rt_mask & (1u << i)) != 0u;
                const VkImageLayout dst_l = use_g ? VK_IMAGE_LAYOUT_GENERAL : VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;
                const bool undef = (old_l == VK_IMAGE_LAYOUT_UNDEFINED);
                image_barrier(cmd, tit->second.image, old_l, dst_l,
                              undef ? VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT : VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                              VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT | (use_g ? VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT : 0u),
                              undef ? 0u : (VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT),
                              VK_ACCESS_COLOR_ATTACHMENT_READ_BIT | VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT | (use_g ? VK_ACCESS_SHADER_READ_BIT : 0u));
                tit->second.layout = dst_l;
            }
        }
        if (depth_res) {
            auto dit = g->textures.find(depth_res);
            if (dit != g->textures.end()) {
                const VkImageLayout old_l = dit->second.layout;
                const bool undef = (old_l == VK_IMAGE_LAYOUT_UNDEFINED);
                image_barrier_aspect(cmd, dit->second.image, old_l, VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
                                     undef ? VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT : VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                                     VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT | VK_PIPELINE_STAGE_LATE_FRAGMENT_TESTS_BIT,
                                     undef ? 0u : (VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT),
                                     VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_READ_BIT | VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT,
                                     depth_aspect_vk(dit->second.vk_format));
                dit->second.layout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;
            }
        }
        VkRenderPassBeginInfo rpbi{VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO};
        rpbi.renderPass = target_rp;
        rpbi.framebuffer = target_fb;
        rpbi.renderArea = {{0, 0}, {target_w, target_h}};
        vkCmdBeginRenderPass(cmd, &rpbi, VK_SUBPASS_CONTENTS_INLINE);
        g->active_rp = target_rp;
        g->active_fb = target_fb;
        g->active_w = target_w;
        g->active_h = target_h;
        g->active_is_sc = false;
        g->active_num_rtvs = num_color;
        for (uint32_t i = 0; i < num_color; ++i) {
            g->active_rtv_res[i] = color_res[i];
            g->active_rtv_gen[i] = (gen_rt_mask & (1u << i)) != 0u;
        }
        g->active_dsv_res = depth_res;
    }

    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pipe);
    VkDescriptorSet sets[2] = {ds0, ds1};
    vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pl, 0, 2, sets, 0, nullptr);

    // D3D11 -> Vulkan 1.1 Y-flip via negative viewport height.
    const float raw_vx = st.num_viewports ? st.viewports[0].x : 0.0f;
    const float raw_vy = st.num_viewports ? st.viewports[0].y : 0.0f;
    const float raw_vw = (st.num_viewports && st.viewports[0].w > 0.0f) ? st.viewports[0].w : (float)target_w;
    const float raw_vh = (st.num_viewports && st.viewports[0].h > 0.0f) ? st.viewports[0].h : (float)target_h;
    float vx = raw_vx, vy = raw_vy, vw = raw_vw, vh = raw_vh;
    // Aspect-preserving centered fit on swapchain so guest 16:9 composite (e.g. 1920x1080)
    // is centered cleanly with pillarbox/letterbox instead of flush-left/clipped/stretched.
    if (is_sc && target_w > 0 && target_h > 0 && raw_vx == 0.0f && raw_vy == 0.0f && raw_vh > 0.0f) {
        const float src_aspect = raw_vw / raw_vh;
        const float dst_aspect = (float)target_w / (float)target_h;
        if (std::fabs(src_aspect - dst_aspect) > 0.02f) {
            float fit_w = (float)target_w;
            float fit_h = (float)target_h;
            if (dst_aspect > src_aspect) fit_w = std::floor(fit_h * src_aspect + 0.5f);
            else fit_h = std::floor(fit_w / src_aspect + 0.5f);
            vx = std::floor(((float)target_w - fit_w) * 0.5f + 0.5f);
            vy = std::floor(((float)target_h - fit_h) * 0.5f + 0.5f);
            vw = fit_w;
            vh = fit_h;
        }
    }
    VkViewport v{};
    v.x = vx;
    v.y = vy + vh;
    v.width = vw;
    v.height = -vh;
    v.minDepth = st.num_viewports ? st.viewports[0].min_z : 0.0f;
    v.maxDepth = st.num_viewports ? st.viewports[0].max_z : 1.0f;
    vkCmdSetViewport(cmd, 0, 1, &v);

    VkRect2D sc{{0, 0}, {target_w, target_h}};
    bool scissor_en = false;
    if (st.rs_state) {
        auto rit = g->rs_states.find(st.rs_state);
        if (rit != g->rs_states.end()) {
            uint32_t sen = 0;
            std::memcpy(&sen, rit->second.desc_bytes + 28, 4);
            scissor_en = (sen != 0u);
        }
    }
    if (scissor_en && st.num_scissors > 0u) {
        int32_t sl = st.scissors[0].left, stp = st.scissors[0].top;
        int32_t sr = st.scissors[0].right, sb = st.scissors[0].bottom;
        if (is_sc && raw_vw > 0.0f && raw_vh > 0.0f) {
            const float sx = vw / raw_vw, sy = vh / raw_vh;
            sl = (int32_t)std::floor(vx + (sl - raw_vx) * sx);
            sr = (int32_t)std::ceil(vx + (sr - raw_vx) * sx);
            stp = (int32_t)std::floor(vy + (stp - raw_vy) * sy);
            sb = (int32_t)std::ceil(vy + (sb - raw_vy) * sy);
        }
        sl = std::max(0, std::min(sl, (int32_t)target_w));
        sr = std::max(0, std::min(sr, (int32_t)target_w));
        stp = std::max(0, std::min(stp, (int32_t)target_h));
        sb = (int32_t)std::min(sb, (int32_t)target_h);
        sb = std::max(0, sb);
        if (sr <= sl || sb <= stp) return false;
        sc = {{sl, stp}, {(uint32_t)(sr - sl), (uint32_t)(sb - stp)}};
    }
    vkCmdSetScissor(cmd, 0, 1, &sc);
    vkCmdSetBlendConstants(cmd, st.blend_factor);
    vkCmdSetStencilReference(cmd, VK_STENCIL_FACE_FRONT_AND_BACK, st.stencil_ref);

    for (uint32_t sl = 0; sl < 8u; ++sl) {
        if (!st.vertex_bufs[sl]) continue;
        auto bit = g->buffers.find(st.vertex_bufs[sl]);
        if (bit != g->buffers.end() && bit->second.buffer) {
            VkBuffer vb = bit->second.buffer;
            VkDeviceSize off = std::min<VkDeviceSize>(st.vb_offsets[sl], bit->second.size ? bit->second.size - 1 : 0);
            vkCmdBindVertexBuffers(cmd, sl, 1, &vb, &off);
        }
    }

    if (kind == kCmdDraw) {
        vkCmdDraw(cmd, u0, 1, u1, 0);
    } else if (kind == kCmdDrawInstanced) {
        vkCmdDraw(cmd, u0, u1, u2, u3);
    } else if (kind == kCmdDrawIndirect) {
        auto abit = g->buffers.find(obj0);
        if (abit == g->buffers.end() || !abit->second.buffer || (uint64_t)u0 + 16ull > abit->second.size) return false;
        vkCmdDrawIndirect(cmd, abit->second.buffer, u0, 1, 0);
    } else if (kind == kCmdDrawIndexed || kind == kCmdDrawIndexedInstanced || kind == kCmdDrawIndexedIndirect) {
        auto ibit = g->buffers.find(st.index_buf);
        if (ibit == g->buffers.end() || !ibit->second.buffer || st.index_off >= ibit->second.size) return false;
        VkIndexType itype = (st.index_fmt == 42u) ? VK_INDEX_TYPE_UINT32 : VK_INDEX_TYPE_UINT16;
        vkCmdBindIndexBuffer(cmd, ibit->second.buffer, st.index_off, itype);
        if (kind == kCmdDrawIndexed) vkCmdDrawIndexed(cmd, u0, 1, u1, (int32_t)u2, 0);
        else if (kind == kCmdDrawIndexedInstanced) vkCmdDrawIndexed(cmd, u0, u1, u2, (int32_t)u3, (uint32_t)obj0);
        else {
            auto abit = g->buffers.find(obj0);
            if (abit == g->buffers.end() || !abit->second.buffer || (uint64_t)u0 + 20ull > abit->second.size) return false;
            vkCmdDrawIndexedIndirect(cmd, abit->second.buffer, u0, 1, 0);
        }
    }
    if (is_sc) g->counters.real_draws++;
    else g->counters.offscreen_draws_real++;
    if (diag) {
        if (is_sc) {
            VKLOG("REAL DRAW #%llu: vs=%016llx ps=%016llx u=(%u,%u,%u) raw_vp=(%.0f,%.0f %.0fx%.0f) fit_vp=(%.0f,%.0f %.0fx%.0f) vk_vp=(%.0f,%.0f %.0fx%.0f) sc_rect=(0,0 %ux%u) guest_sc=(%d,%d %d,%d) -> sc=%ux%u [REAL]",
                  (unsigned long long)g->counters.real_draws, (unsigned long long)vsh, (unsigned long long)psh,
                  u0, u1, u2, raw_vx, raw_vy, raw_vw, raw_vh, vx, vy, vw, vh,
                  v.x, v.y, v.width, v.height, sc.extent.width, sc.extent.height,
                  st.num_scissors ? st.scissors[0].left : -1, st.num_scissors ? st.scissors[0].top : -1,
                  st.num_scissors ? st.scissors[0].right : -1, st.num_scissors ? st.scissors[0].bottom : -1,
                  g->extent.width, g->extent.height);
        } else {
            VKLOG("OFFSCREEN DRAW #%llu: vs=%016llx ps=%016llx u=(%u,%u,%u) vp=(%.0f,%.0f %.0fx%.0f) -> %ux%u nrt=%u vk=%d [REAL:offscreen]",
                  (unsigned long long)g->counters.offscreen_draws_real, (unsigned long long)vsh, (unsigned long long)psh,
                  u0, u1, u2, vx, vy, vw, vh, target_w, target_h, num_color, (int)color_fmts[0]);
        }
    }
    return true;
}

static void log_draw_diag(const char* kind, const ContextState& st, uint32_t u0, uint32_t u1, uint32_t u2) {
    static uint32_t s_dlogs = 0;
    if (s_dlogs >= 8u || !g) return;
    s_dlogs++;
    const uint64_t rtv = st.bound_rtvs[0];
    int sc = 0;
    uint32_t rw = 0, rh = 0, rfmt = 0;
    if (rtv) {
        auto rit = g->rtvs.find(rtv);
        if (rit != g->rtvs.end()) {
            sc = rit->second.is_swapchain ? 1 : 0;
            auto tit = g->textures.find(rit->second.resource);
            if (tit != g->textures.end()) { rw = tit->second.width; rh = tit->second.height; rfmt = (uint32_t)tit->second.dxgi_format; }
        }
    }
    const uint64_t vsh = st.vs ? obj(st.vs)->aux : 0;
    const uint64_t psh = st.ps ? obj(st.ps)->aux : 0;
    const uint64_t csh = st.cs ? obj(st.cs)->aux : 0;
    auto sh_info = [&](uint64_t h, int& real, size_t& nb, size_t& ni) {
        real = 0; nb = 0; ni = 0;
        if (!h) return;
        auto it = g->shaders.find(h);
        if (it != g->shaders.end()) { real = it->second.is_real ? 1 : 0; nb = it->second.refl.bindings.size(); ni = it->second.refl.inputs.size(); }
    };
    int vr = 0, pr = 0, cr = 0; size_t vb = 0, vi = 0, pb = 0, pi = 0, cb = 0, ci = 0;
    sh_info(vsh, vr, vb, vi);
    sh_info(psh, pr, pb, pi);
    sh_info(csh, cr, cb, ci);
    size_t nil = 0;
    if (st.input_layout) {
        auto ilit = g->input_layouts.find(st.input_layout);
        if (ilit != g->input_layouts.end()) nil = ilit->second.elements.size();
    }
    VKLOG("%s #%u: u=(%u,%u,%u) rtv=0x%llx(sc=%d %ux%u fmt=%u) dsv=0x%llx nrt=%u topo=%u il=%zu vb0=0x%llx(str=%u) ib=0x%llx vp=%.0fx%.0f vs=%016llx(r=%d b=%zu in=%zu) ps=%016llx(r=%d b=%zu) cs=%016llx(r=%d b=%zu)",
          kind, s_dlogs, u0, u1, u2, (unsigned long long)rtv, sc, rw, rh, rfmt,
          (unsigned long long)st.bound_dsv, st.num_rtvs, st.topology, nil,
          (unsigned long long)st.vertex_bufs[0], st.vb_strides[0], (unsigned long long)st.index_buf,
          st.viewports[0].w, st.viewports[0].h,
          (unsigned long long)vsh, vr, vb, vi, (unsigned long long)psh, pr, pb, (unsigned long long)csh, cr, cb);
}

void exec_cmd_op_locked(ContextState& st, const CmdOp& op) {
    if (!g) return;
    switch (op.kind) {
        case kCmdClearRTV: {
            g->counters.clears++;
            auto it = g->rtvs.find(op.obj0);
            const bool is_sc = (it != g->rtvs.end() && it->second.is_swapchain);
            static std::atomic<bool> logged_clr{false};
            if (!logged_clr.exchange(true)) {
                uint32_t w = 0, h = 0;
                if (it != g->rtvs.end()) {
                    auto tit = g->textures.find(it->second.resource);
                    if (tit != g->textures.end()) { w = tit->second.width; h = tit->second.height; }
                }
                VKLOG("first ClearRenderTargetView(rtv=0x%llx sc=%d %ux%u rgba=%.2f,%.2f,%.2f,%.2f) [REAL]",
                      (unsigned long long)op.obj0, (int)is_sc, w, h,
                      op.f[0], op.f[1], op.f[2], op.f[3]);
            }
            if (is_sc) {
                g->counters.clear_sc++;
                g->next_clear_color.float32[0] = op.f[0];
                g->next_clear_color.float32[1] = op.f[1];
                g->next_clear_color.float32[2] = op.f[2];
                g->next_clear_color.float32[3] = op.f[3];
                g->has_guest_clear = true;
            } else if (it != g->rtvs.end() && g->initialized) {
                auto tit = g->textures.find(it->second.resource);
                if (tit != g->textures.end() && tit->second.image &&
                    !is_depth_vk(tit->second.vk_format) && !dxgi_is_bcn((uint32_t)tit->second.dxgi_format)) {
                    g->counters.clear_offscreen++;
                    VkImage img = tit->second.image;
                    VkClearColorValue cc{{op.f[0], op.f[1], op.f[2], op.f[3]}};
                    const uint32_t cmip = std::min(it->second.mip, std::max(1u, tit->second.alloc_mips) - 1u);
                    const uint32_t csl = std::min(it->second.first_slice, std::max(1u, tit->second.array_layers) - 1u);
                    VkImageSubresourceRange rng{VK_IMAGE_ASPECT_COLOR_BIT, cmip, 1, csl, 1};
                    if (ensure_frame_cmd_locked()) {
                        end_active_rp_locked();
                        VkCommandBuffer cmd = g->frame_cmd[g->frame_index];
                        const VkImageLayout old_l = tit->second.layout;
                        const bool undef = (old_l == VK_IMAGE_LAYOUT_UNDEFINED);
                        image_barrier(cmd, img,
                                      old_l, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                                      undef ? VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT : VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                                      VK_PIPELINE_STAGE_TRANSFER_BIT,
                                      undef ? 0u : (VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT),
                                      VK_ACCESS_TRANSFER_WRITE_BIT);
                        vkCmdClearColorImage(cmd, img, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &cc, 1, &rng);
                        image_barrier(cmd, img,
                                      VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
                                      VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT | VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                                      VK_ACCESS_TRANSFER_WRITE_BIT, VK_ACCESS_SHADER_READ_BIT);
                        tit->second.layout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
                    }
                }
            }
            break;
        }
        case kCmdClearDSV: {
            auto dit = g->dsvs.find(op.obj0);
            if (dit != g->dsvs.end() && g->initialized) {
                auto tit = g->textures.find(dit->second.resource);
                if (tit != g->textures.end() && tit->second.image && is_depth_vk(tit->second.vk_format)) {
                    const VkImageAspectFlags asp = depth_aspect_vk(tit->second.vk_format);
                    const uint32_t fl = op.u0;
                    VkImageAspectFlags clr_asp = 0;
                    if (fl & 1u) clr_asp |= VK_IMAGE_ASPECT_DEPTH_BIT;
                    if ((fl & 2u) && (asp & VK_IMAGE_ASPECT_STENCIL_BIT)) clr_asp |= VK_IMAGE_ASPECT_STENCIL_BIT;
                    if (clr_asp && ensure_frame_cmd_locked()) {
                        end_active_rp_locked();
                        VkCommandBuffer cmd = g->frame_cmd[g->frame_index];
                        const bool undef = (tit->second.layout == VK_IMAGE_LAYOUT_UNDEFINED);
                        image_barrier_aspect(cmd, tit->second.image,
                                             tit->second.layout, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                                             undef ? VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT : VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                                             VK_PIPELINE_STAGE_TRANSFER_BIT,
                                             undef ? 0u : (VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT),
                                             VK_ACCESS_TRANSFER_WRITE_BIT, asp);
                        VkClearDepthStencilValue dsv{op.f[0], op.u1};
                        VkImageSubresourceRange rng{clr_asp, 0, 1, 0, 1};
                        vkCmdClearDepthStencilImage(cmd, tit->second.image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &dsv, 1, &rng);
                        image_barrier_aspect(cmd, tit->second.image,
                                             VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_DEPTH_STENCIL_READ_ONLY_OPTIMAL,
                                             VK_PIPELINE_STAGE_TRANSFER_BIT,
                                             VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT | VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT,
                                             VK_ACCESS_TRANSFER_WRITE_BIT,
                                             VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_READ_BIT | VK_ACCESS_SHADER_READ_BIT, asp);
                        tit->second.layout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_READ_ONLY_OPTIMAL;
                        static uint32_t s_cdsv_logs = 0;
                        if (s_cdsv_logs++ < 4u) {
                            VKLOG("ClearDSV %ux%u vk=%d flags=0x%x d=%.3f s=%u [REAL]",
                                  tit->second.width, tit->second.height, (int)tit->second.vk_format, fl, op.f[0], op.u1);
                        }
                    }
                }
            }
            break;
        }
        case kCmdOMSetRT: {
            st.num_rtvs = std::min<uint32_t>(op.u0, 8u);
            for (uint32_t i = 0; i < 8u; ++i) st.bound_rtvs[i] = 0;
            st.bound_rtvs[0] = op.obj0;
            st.bound_dsv = op.obj1;
            if (op.u1 == 0u) {
                for (uint32_t i = 0; i < 8u; ++i) st.om_uav[i] = 0;
            }
            if (g->counters.om_set_rt++ < 8u) {
                int sc = 0; uint32_t rw = 0, rh = 0, rf = 0;
                if (op.obj0) {
                    auto rit = g->rtvs.find(op.obj0);
                    if (rit != g->rtvs.end()) {
                        sc = rit->second.is_swapchain ? 1 : 0;
                        auto tit = g->textures.find(rit->second.resource);
                        if (tit != g->textures.end()) { rw = tit->second.width; rh = tit->second.height; rf = (uint32_t)tit->second.dxgi_format; }
                    }
                }
                VKLOG("OMSetRT #%llu: n=%u rtv0=0x%llx(sc=%d %ux%u fmt=%u) dsv=0x%llx",
                      (unsigned long long)g->counters.om_set_rt, st.num_rtvs,
                      (unsigned long long)op.obj0, sc, rw, rh, rf, (unsigned long long)op.obj1);
            }
            break;
        }
        case kCmdOMSetRTSlot:
            if (op.u0 < 8u) st.bound_rtvs[op.u0] = op.obj0;
            break;
        case kCmdOMSetBlend:
            st.blend_state = op.obj0;
            if (op.u0) { for (int i = 0; i < 4; ++i) st.blend_factor[i] = op.f[i]; }
            else { for (int i = 0; i < 4; ++i) st.blend_factor[i] = 1.0f; }
            st.sample_mask = op.u1 ? op.u1 : 0xFFFFFFFFu;
            break;
        case kCmdOMSetDepthStencil: st.ds_state = op.obj0; st.stencil_ref = op.u0; break;
        case kCmdRSSetState: st.rs_state = op.obj0; break;
        case kCmdRSSetViewports:
            st.num_viewports = std::min<uint32_t>(op.u0, 8u);
            st.viewports[0] = {op.f[0], op.f[1], op.f[2], op.f[3], op.f[4], op.f[5]};
            break;
        case kCmdRSSetScissors:
            st.num_scissors = std::min<uint32_t>(op.u0, 8u);
            st.scissors[0] = {(int32_t)op.u1, (int32_t)op.u2, (int32_t)op.u3, (int32_t)op.obj0};
            break;
        case kCmdVSSetShader: st.vs = op.obj0; break;
        case kCmdPSSetShader: st.ps = op.obj0; break;
        case kCmdCSSetShader: st.cs = op.obj0; break;
        case kCmdIASetInputLayout: st.input_layout = op.obj0; break;
        case kCmdIASetTopology: st.topology = op.u0; break;
        case kCmdIASetIndexBuffer: st.index_buf = op.obj0; st.index_fmt = op.u0; st.index_off = op.u1; break;
        case kCmdIASetVertexBuffer:
            if (op.u0 < 8) { st.vertex_bufs[op.u0] = op.obj0; st.vb_strides[op.u0] = op.u1; st.vb_offsets[op.u0] = op.u2; }
            break;
        case kCmdVSSetCB: if (op.u0 < 16) st.vs_cb[op.u0] = op.obj0; break;
        case kCmdPSSetCB: if (op.u0 < 16) st.ps_cb[op.u0] = op.obj0; break;
        case kCmdCSSetCB: if (op.u0 < 16) st.cs_cb[op.u0] = op.obj0; break;
        case kCmdVSSetSRV: if (op.u0 < 128) st.vs_srv[op.u0] = op.obj0; break;
        case kCmdPSSetSRV: if (op.u0 < 128) st.ps_srv[op.u0] = op.obj0; break;
        case kCmdCSSetSRV: if (op.u0 < 128) st.cs_srv[op.u0] = op.obj0; break;
        case kCmdVSSetSampler: if (op.u0 < 16) st.vs_samp[op.u0] = op.obj0; break;
        case kCmdPSSetSampler: if (op.u0 < 16) st.ps_samp[op.u0] = op.obj0; break;
        case kCmdCSSetSampler: if (op.u0 < 16) st.cs_samp[op.u0] = op.obj0; break;
        case kCmdCSSetUAV: if (op.u0 < 64) st.cs_uav[op.u0] = op.obj0; break;
        case kCmdOMSetUAV: if (op.u0 < 8) st.om_uav[op.u0] = op.obj0; break;
        case kCmdDraw:
            g->counters.draws++;
            log_draw_diag("Draw", st, op.u0, op.u1, 0);
            try_execute_sc_draw_locked(st, kCmdDraw, op.u0, op.u1, 0, 0, 0);
            break;
        case kCmdDrawIndexed:
            g->counters.draw_indexed++;
            log_draw_diag("DrawIndexed", st, op.u0, op.u1, op.u2);
            try_execute_sc_draw_locked(st, kCmdDrawIndexed, op.u0, op.u1, op.u2, 0, 0);
            break;
        case kCmdDrawInstanced:
            g->counters.draw_inst++;
            log_draw_diag("DrawInst", st, op.u0, op.u1, op.u2);
            try_execute_sc_draw_locked(st, kCmdDrawInstanced, op.u0, op.u1, op.u2, op.u3, 0);
            break;
        case kCmdDrawIndexedInstanced:
            g->counters.draw_idx_inst++;
            log_draw_diag("DrawIdxInst", st, op.u0, op.u1, op.u2);
            try_execute_sc_draw_locked(st, kCmdDrawIndexedInstanced, op.u0, op.u1, op.u2, op.u3, op.obj0);
            break;
        case kCmdDrawIndirect:
            g->counters.draw_inst++;
            try_execute_sc_draw_locked(st, kCmdDrawIndirect, op.u0, 0, 0, 0, op.obj0);
            break;
        case kCmdDrawIndexedIndirect:
            g->counters.draw_idx_inst++;
            try_execute_sc_draw_locked(st, kCmdDrawIndexedIndirect, op.u0, 0, 0, 0, op.obj0);
            break;
        case kCmdDispatch:
            g->counters.dispatches++;
            log_draw_diag("Dispatch", st, op.u0, op.u1, op.u2);
            try_execute_dispatch_locked(st, op.u0, op.u1, op.u2);
            break;
        case kCmdDispatchIndirect:
            g->counters.dispatches++;
            try_execute_dispatch_locked(st, 0u, 0u, 0u, op.obj0, op.u0);
            break;
        case kCmdCopyResource:
        case kCmdCopySubresourceRegion: {
            if (!g->initialized || g->device_lost || !op.obj0 || !op.obj1 || op.obj0 == op.obj1) break;
            const bool is_sub = (op.kind == kCmdCopySubresourceRegion);
            if (is_sub && (op.u0 != 0u || op.u1 != 0u)) {
                break; // base subresource only
            }
            const uint32_t dx = is_sub ? op.u2 : 0u;
            const uint32_t dy = is_sub ? op.u3 : 0u;
            const uint32_t dz = is_sub ? op.extra[0] : 0u;
            const bool has_box = is_sub && (op.extra[1] != 0u);
            const uint32_t bx0 = op.extra[2], by0 = op.extra[3], bz0 = op.extra[4];
            const uint32_t bx1 = op.extra[5], by1 = op.extra[6], bz1 = op.extra[7];
            auto dbit = g->buffers.find(op.obj0);
            auto sbit = g->buffers.find(op.obj1);
            if (dbit != g->buffers.end() && sbit != g->buffers.end() &&
                dbit->second.buffer && sbit->second.buffer && ensure_frame_cmd_locked()) {
                const uint64_t soff = has_box ? bx0 : 0ull;
                const uint64_t doff = dx;
                if (soff < sbit->second.size && doff < dbit->second.size) {
                    const uint64_t want = has_box ? (uint64_t)(bx1 > bx0 ? (bx1 - bx0) : 0u) : sbit->second.size;
                    const uint64_t len = std::min<uint64_t>(want, std::min(sbit->second.size - soff, dbit->second.size - doff));
                    if (len > 0) {
                        end_active_rp_locked();
                        VkCommandBuffer cmd = g->frame_cmd[g->frame_index];
                        VkMemoryBarrier b0{VK_STRUCTURE_TYPE_MEMORY_BARRIER};
                        b0.srcAccessMask = VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT;
                        b0.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT | VK_ACCESS_TRANSFER_WRITE_BIT;
                        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 1, &b0, 0, nullptr, 0, nullptr);
                        VkBufferCopy bc{soff, doff, len};
                        vkCmdCopyBuffer(cmd, sbit->second.buffer, dbit->second.buffer, 1, &bc);
                        VkMemoryBarrier b1{VK_STRUCTURE_TYPE_MEMORY_BARRIER};
                        b1.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
                        b1.dstAccessMask = VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT;
                        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, 0, 1, &b1, 0, nullptr, 0, nullptr);
                    }
                }
                break;
            }
            auto dtit = g->textures.find(op.obj0);
            auto stit = g->textures.find(op.obj1);
            if (dtit != g->textures.end() && stit != g->textures.end() &&
                dtit->second.image && stit->second.image &&
                !dtit->second.swapchain_owned && !stit->second.swapchain_owned &&
                stit->second.layout != VK_IMAGE_LAYOUT_UNDEFINED &&
                is_depth_vk(dtit->second.vk_format) == is_depth_vk(stit->second.vk_format) &&
                dtit->second.vk_format == stit->second.vk_format &&
                ensure_frame_cmd_locked()) {
                const uint32_t sx = has_box ? bx0 : 0u;
                const uint32_t sy = has_box ? by0 : 0u;
                if (sx < stit->second.width && sy < stit->second.height &&
                    dx < dtit->second.width && dy < dtit->second.height && dz == 0u && bz0 == 0u) {
                    uint32_t cw = has_box ? (bx1 > bx0 ? (bx1 - bx0) : 0u) : stit->second.width;
                    uint32_t ch = has_box ? (by1 > by0 ? (by1 - by0) : 0u) : stit->second.height;
                    cw = std::min(cw, std::min(stit->second.width - sx, dtit->second.width - dx));
                    ch = std::min(ch, std::min(stit->second.height - sy, dtit->second.height - dy));
                    if (cw > 0 && ch > 0 && (!has_box || bz1 >= 1u)) {
                        end_active_rp_locked();
                        VkCommandBuffer cmd = g->frame_cmd[g->frame_index];
                        const bool is_d = is_depth_vk(dtit->second.vk_format);
                        const VkImageAspectFlags asp = is_d ? depth_aspect_vk(dtit->second.vk_format) : VK_IMAGE_ASPECT_COLOR_BIT;
                        const VkImageLayout final_l = is_d ? VK_IMAGE_LAYOUT_DEPTH_STENCIL_READ_ONLY_OPTIMAL : VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
                        const VkImageLayout old_d = dtit->second.layout;
                        const VkImageLayout old_s = stit->second.layout;
                        image_barrier_aspect(cmd, stit->second.image, old_s, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                                             VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT,
                                             VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT, VK_ACCESS_TRANSFER_READ_BIT, asp);
                        image_barrier_aspect(cmd, dtit->second.image, old_d, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                                             old_d == VK_IMAGE_LAYOUT_UNDEFINED ? VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT : VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                                             VK_PIPELINE_STAGE_TRANSFER_BIT,
                                             old_d == VK_IMAGE_LAYOUT_UNDEFINED ? 0u : (VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT),
                                             VK_ACCESS_TRANSFER_WRITE_BIT, asp);
                        VkImageCopy ic{};
                        ic.srcSubresource = {asp, 0, 0, 1};
                        ic.srcOffset = {(int32_t)sx, (int32_t)sy, 0};
                        ic.dstSubresource = {asp, 0, 0, 1};
                        ic.dstOffset = {(int32_t)dx, (int32_t)dy, 0};
                        ic.extent = {cw, ch, 1};
                        vkCmdCopyImage(cmd, stit->second.image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                                       dtit->second.image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1, &ic);
                        image_barrier_aspect(cmd, stit->second.image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, final_l,
                                             VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                                             VK_ACCESS_TRANSFER_READ_BIT, VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_MEMORY_READ_BIT, asp);
                        image_barrier_aspect(cmd, dtit->second.image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, final_l,
                                             VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                                             VK_ACCESS_TRANSFER_WRITE_BIT, VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_MEMORY_READ_BIT, asp);
                        stit->second.layout = final_l;
                        dtit->second.layout = final_l;
                    }
                }
            }
            break;
        }
        case kCmdCopyBufRegion: {
            if (!g->initialized || g->device_lost || !op.obj0 || op.u1 == 0u) break;
            auto dbit = g->buffers.find(op.obj0);
            if (dbit == g->buffers.end() || !dbit->second.buffer) {
                if (op.u2 == 1u) g->deferred_snaps.erase(op.obj1);
                break;
            }
            const uint64_t dst_off = op.u0;
            uint64_t len = op.u1;
            if (dst_off >= dbit->second.size) {
                if (op.u2 == 1u) g->deferred_snaps.erase(op.obj1);
                break;
            }
            len = std::min<uint64_t>(len, dbit->second.size - dst_off);
            uint64_t src_off = 0;
            VkBuffer src_buf = g->dyn_buf;
            bool ok_src = false;
            if (op.u2 == 1u) {
                auto sit = g->deferred_snaps.find(op.obj1);
                if (sit != g->deferred_snaps.end()) {
                    const uint64_t csz = std::min<uint64_t>(len, sit->second.size());
                    if (dbit->second.has_cpu_mirror && dbit->second.cpu_mirror.ptr &&
                        dst_off + csz <= dbit->second.cpu_mirror.len) {
                        std::memcpy(dbit->second.cpu_mirror.ptr + dst_off, sit->second.data(), (size_t)csz);
                        dbit->second.m5_shadow_synced = false;
                    } else if (dst_off == 0u && csz == dbit->second.size && dbit->second.size <= (4ull << 20)) {
                        dbit->second.cpu_mirror.ensure_nozero((size_t)csz);
                        if (dbit->second.cpu_mirror.ptr) {
                            std::memcpy(dbit->second.cpu_mirror.ptr, sit->second.data(), (size_t)csz);
                            dbit->second.has_cpu_mirror = true;
                            dbit->second.m5_shadow_synced = false;
                        }
                    }
                    uint32_t su2 = 0u, sov = 0u; uint64_t sobj = 0u;
                    if (dyn_stage_copy_locked(sit->second.data(), (size_t)csz, su2, sobj, sov)) {
                        if (su2 == 2u && sobj < g->dyn_overflow.size()) {
                            src_buf = g->dyn_overflow[sobj].buf;
                            src_off = sov;
                        } else {
                            src_buf = g->dyn_buf;
                            src_off = sobj;
                        }
                        len = csz; ok_src = true;
                    } else if (dbit->second.mapped) {
                        std::memcpy(static_cast<uint8_t*>(dbit->second.mapped) + dst_off, sit->second.data(), (size_t)csz);
                        g->dyn_fallbacks++;
                    }
                    g->deferred_snaps.erase(sit);
                }
            } else if (op.u2 == 2u) {
                if (op.obj1 < g->dyn_overflow.size() && g->dyn_overflow[op.obj1].buf &&
                    (uint64_t)op.extra[0] + len <= g->dyn_overflow[op.obj1].size) {
                    src_buf = g->dyn_overflow[op.obj1].buf;
                    src_off = op.extra[0];
                    ok_src = true;
                }
            } else {
                if (g->dyn_buf && op.obj1 + len <= VkState::kDynBufSize) {
                    src_off = op.obj1; ok_src = true;
                }
            }
            if (ok_src && len > 0u && ensure_frame_cmd_locked()) {
                end_active_rp_locked();
                VkCommandBuffer cmd = g->frame_cmd[g->frame_index];
                VkMemoryBarrier b0{VK_STRUCTURE_TYPE_MEMORY_BARRIER};
                b0.srcAccessMask = VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT;
                b0.dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
                vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT,
                                     0, 1, &b0, 0, nullptr, 0, nullptr);
                VkBufferCopy bc{src_off, dst_off, len};
                vkCmdCopyBuffer(cmd, src_buf, dbit->second.buffer, 1, &bc);
                VkMemoryBarrier b1{VK_STRUCTURE_TYPE_MEMORY_BARRIER};
                b1.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
                b1.dstAccessMask = VK_ACCESS_INDIRECT_COMMAND_READ_BIT | VK_ACCESS_UNIFORM_READ_BIT |
                                   VK_ACCESS_VERTEX_ATTRIBUTE_READ_BIT | VK_ACCESS_INDEX_READ_BIT |
                                   VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT |
                                   VK_ACCESS_HOST_READ_BIT | VK_ACCESS_MEMORY_READ_BIT;
                vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                                     0, 1, &b1, 0, nullptr, 0, nullptr);
            }
            break;
        }
        case kCmdGenerateMips: {
            if (!g->initialized || g->device_lost || !op.obj0) break;
            auto sit = g->srvs.find(op.obj0);
            if (sit == g->srvs.end() || !sit->second.resource) break;
            auto tit = g->textures.find(sit->second.resource);
            if (tit == g->textures.end() || !tit->second.image || tit->second.swapchain_owned) break;
            TextureMeta& tm = tit->second;
            if (tm.alloc_mips <= 1u || tm.is_3d || is_depth_vk(tm.vk_format) ||
                dxgi_is_bcn((uint32_t)tm.dxgi_format) || tm.layout == VK_IMAGE_LAYOUT_UNDEFINED) {
                break;
            }
            if (!(tm.usage & VK_IMAGE_USAGE_TRANSFER_SRC_BIT) || !(tm.usage & VK_IMAGE_USAGE_TRANSFER_DST_BIT)) break;
            VkFormatProperties fp{};
            vkGetPhysicalDeviceFormatProperties(g->physical, tm.vk_format, &fp);
            const VkFormatFeatureFlags need = VK_FORMAT_FEATURE_BLIT_SRC_BIT | VK_FORMAT_FEATURE_BLIT_DST_BIT;
            if ((fp.optimalTilingFeatures & need) != need) break;
            if (!ensure_frame_cmd_locked()) break;
            end_active_rp_locked();
            const VkFilter flt = (fp.optimalTilingFeatures & VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT)
                                     ? VK_FILTER_LINEAR : VK_FILTER_NEAREST;
            VkCommandBuffer cmd = g->frame_cmd[g->frame_index];
            const uint32_t layers = std::max(1u, tm.array_layers);
            VkImageMemoryBarrier b{VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER};
            b.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
            b.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
            b.image = tm.image;
            b.oldLayout = tm.layout;
            b.newLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
            b.srcAccessMask = VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT;
            b.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
            b.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, layers};
            vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT,
                                 0, 0, nullptr, 0, nullptr, 1, &b);
            b.oldLayout = tm.layout;
            b.newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
            b.dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
            b.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 1, tm.alloc_mips - 1u, 0, layers};
            vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT,
                                 0, 0, nullptr, 0, nullptr, 1, &b);
            int32_t mw = (int32_t)tm.width, mh = (int32_t)tm.height;
            for (uint32_t i = 1u; i < tm.alloc_mips; ++i) {
                const int32_t nw = mw > 1 ? mw / 2 : 1;
                const int32_t nh = mh > 1 ? mh / 2 : 1;
                VkImageBlit bl{};
                bl.srcSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, i - 1u, 0, layers};
                bl.srcOffsets[0] = {0, 0, 0};
                bl.srcOffsets[1] = {mw, mh, 1};
                bl.dstSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, i, 0, layers};
                bl.dstOffsets[0] = {0, 0, 0};
                bl.dstOffsets[1] = {nw, nh, 1};
                vkCmdBlitImage(cmd, tm.image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                               tm.image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1, &bl, flt);
                b.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
                b.newLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
                b.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
                b.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
                b.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, i, 1, 0, layers};
                vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT,
                                     0, 0, nullptr, 0, nullptr, 1, &b);
                mw = nw; mh = nh;
            }
            b.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
            b.newLayout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
            b.srcAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
            b.dstAccessMask = VK_ACCESS_SHADER_READ_BIT;
            b.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, tm.alloc_mips, 0, layers};
            vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                                 0, 0, nullptr, 0, nullptr, 1, &b);
            tm.layout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
            static uint32_t s_gm_ok = 0;
            if (s_gm_ok < 8u) {
                s_gm_ok++;
                VKLOG("GenerateMips #%u: %ux%u mips=%u arr=%u dxgi=%d vk=%d flt=%d [REAL]",
                      s_gm_ok, tm.width, tm.height, tm.alloc_mips, layers,
                      tm.dxgi_format, (int)tm.vk_format, (int)flt);
            }
            break;
        }
        case kCmdClearUAVUint:
        case kCmdClearUAVFloat: {
            if (!g->initialized || g->device_lost || !op.obj0) break;
            auto uit = g->uavs.find(op.obj0);
            if (uit == g->uavs.end()) break;
            auto bit = g->buffers.find(uit->second.resource);
            if (bit != g->buffers.end() && bit->second.buffer && bit->second.size >= 4 && ensure_frame_cmd_locked()) {
                uint64_t foff = 0, frng = bit->second.size & ~3ull;
                if (uit->second.view_dim == 1u && (uit->second.first_elem != 0u || uit->second.num_elems != 0u)) {
                    uint64_t coff = 0, crng = 0;
                    if (compute_buf_view_range(bit->second, uit->second.dxgi_format, uit->second.dxgi_format,
                                               uit->second.view_dim, uit->second.first_elem, uit->second.num_elems,
                                               uit->second.buf_flags, false, bit->second.size, coff, crng)) {
                        foff = (coff + 3ull) & ~3ull;
                        const uint64_t fend = (coff + crng) & ~3ull;
                        frng = (fend > foff) ? (fend - foff) : 0ull;
                    } else {
                        frng = 0ull;
                    }
                }
                if (frng >= 4ull) {
                    if (bit->second.has_cpu_mirror && bit->second.cpu_mirror.ptr &&
                        foff + frng <= bit->second.cpu_mirror.len) {
                        uint32_t* mp = reinterpret_cast<uint32_t*>(bit->second.cpu_mirror.ptr + foff);
                        std::fill_n(mp, (size_t)(frng >> 2), op.u0);
                        bit->second.m5_shadow_synced = false;
                    }
                    end_active_rp_locked();
                    VkCommandBuffer cmd = g->frame_cmd[g->frame_index];
                    VkMemoryBarrier b0{VK_STRUCTURE_TYPE_MEMORY_BARRIER};
                    b0.srcAccessMask = VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT;
                    b0.dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
                    vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 1, &b0, 0, nullptr, 0, nullptr);
                    vkCmdFillBuffer(cmd, bit->second.buffer, foff, frng, op.u0);
                    VkMemoryBarrier b1{VK_STRUCTURE_TYPE_MEMORY_BARRIER};
                    b1.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
                    b1.dstAccessMask = VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT;
                    vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, 0, 1, &b1, 0, nullptr, 0, nullptr);
                }
                break;
            }
            auto tit = g->textures.find(uit->second.resource);
            if (tit != g->textures.end() && tit->second.image && !tit->second.swapchain_owned &&
                !is_depth_vk(tit->second.vk_format) && !dxgi_is_bcn((uint32_t)tit->second.dxgi_format) &&
                ensure_frame_cmd_locked()) {
                end_active_rp_locked();
                VkCommandBuffer cmd = g->frame_cmd[g->frame_index];
                const bool undef = (tit->second.layout == VK_IMAGE_LAYOUT_UNDEFINED);
                image_barrier(cmd, tit->second.image, tit->second.layout, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                              undef ? VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT : VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                              VK_PIPELINE_STAGE_TRANSFER_BIT,
                              undef ? 0u : (VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT),
                              VK_ACCESS_TRANSFER_WRITE_BIT);
                VkClearColorValue cc{};
                if (op.kind == kCmdClearUAVUint) { cc.uint32[0] = op.u0; cc.uint32[1] = op.u1; cc.uint32[2] = op.u2; cc.uint32[3] = op.u3; }
                else { cc.float32[0] = op.f[0]; cc.float32[1] = op.f[1]; cc.float32[2] = op.f[2]; cc.float32[3] = op.f[3]; }
                VkImageSubresourceRange rng{VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
                vkCmdClearColorImage(cmd, tit->second.image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &cc, 1, &rng);
                image_barrier(cmd, tit->second.image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
                              VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                              VK_ACCESS_TRANSFER_WRITE_BIT, VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_MEMORY_READ_BIT);
                tit->second.layout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
            }
            break;
        }
        default: break;
    }
}

void submit_cmd_op(uint64_t ctx_handle, const CmdOp& op) {
    if (!g) return;
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    auto& st = g->ctx_states[ctx_handle];
    if (st.is_deferred) {
        if (st.recorded.size() < 65536u) st.recorded.push_back(op);
    } else {
        exec_cmd_op_locked(st, op);
    }
}

HRESULT tramp_draw(ac::CPUContext& c) {
    CmdOp op{}; op.kind = kCmdDraw; op.u0 = (uint32_t)c.rdx; op.u1 = (uint32_t)c.r8;
    submit_cmd_op(c.rcx, op);
    return S_OK;
}
HRESULT tramp_draw_indexed(ac::CPUContext& c) {
    CmdOp op{}; op.kind = kCmdDrawIndexed; op.u0 = (uint32_t)c.rdx; op.u1 = (uint32_t)c.r8; op.u2 = (uint32_t)c.r9;
    submit_cmd_op(c.rcx, op);
    return S_OK;
}
HRESULT tramp_draw_indexed_instanced(ac::CPUContext& c) {
    CmdOp op{}; op.kind = kCmdDrawIndexedInstanced;
    op.u0 = (uint32_t)c.rdx; op.u1 = (uint32_t)c.r8; op.u2 = (uint32_t)c.r9;
    op.u3 = (uint32_t)host_arg(c, 4); op.obj0 = host_arg(c, 5);
    submit_cmd_op(c.rcx, op);
    return S_OK;
}
HRESULT tramp_draw_instanced(ac::CPUContext& c) {
    CmdOp op{}; op.kind = kCmdDrawInstanced;
    op.u0 = (uint32_t)c.rdx; op.u1 = (uint32_t)c.r8; op.u2 = (uint32_t)c.r9;
    op.u3 = (uint32_t)host_arg(c, 4);
    submit_cmd_op(c.rcx, op);
    return S_OK;
}
HRESULT tramp_dispatch(ac::CPUContext& c) {
    CmdOp op{}; op.kind = kCmdDispatch;
    op.u0 = (uint32_t)c.rdx; op.u1 = (uint32_t)c.r8; op.u2 = (uint32_t)c.r9;
    submit_cmd_op(c.rcx, op);
    return S_OK;
}

HRESULT tramp_clear_rtv(ac::CPUContext& c) {
    CmdOp op{}; op.kind = kCmdClearRTV; op.obj0 = c.rdx;
    if (c.r8) {
        const auto* col = reinterpret_cast<const float*>(xlate(c.r8));
        op.f[0] = col[0]; op.f[1] = col[1]; op.f[2] = col[2]; op.f[3] = col[3];
    }
    submit_cmd_op(c.rcx, op);
    return S_OK;
}
HRESULT tramp_clear_dsv(ac::CPUContext& c) {
    CmdOp op{}; op.kind = kCmdClearDSV;
    op.obj0 = c.rdx;
    op.u0 = (uint32_t)c.r8;
    std::memcpy(&op.f[0], &c.xmm[3].u32[0], 4);
    op.u1 = (uint32_t)(host_arg(c, 4) & 0xFFu);
    submit_cmd_op(c.rcx, op);
    return S_OK;
}
HRESULT tramp_om_set_rt(ac::CPUContext& c) {
    // D3D11_KEEP_RENDER_TARGETS_AND_DEPTH_STENCIL == 0xFFFFFFFFu
    if ((uint32_t)c.rdx == 0xFFFFFFFFu) return S_OK;
    CmdOp op{}; op.kind = kCmdOMSetRT;
    const uint32_t n = std::min<uint32_t>((uint32_t)c.rdx, 8u);
    op.u0 = n;
    op.u1 = 0u; // OMSetRenderTargets unbinds OM UAVs
    op.obj1 = c.r9;
    const auto* arr = (n > 0 && c.r8) ? reinterpret_cast<const uint64_t*>(xlate(c.r8)) : nullptr;
    if (arr) op.obj0 = arr[0];
    if (arr && arr[0] == 0 && n > 0) {
        static uint32_t s_null_rt = 0;
        if (s_null_rt++ < 8u) {
            VKLOG("OMSetRT null0 #%u: n=%u arr=(0x%llx,0x%llx,0x%llx,0x%llx,0x%llx,0x%llx,0x%llx,0x%llx) dsv=0x%llx",
                  s_null_rt, n,
                  (unsigned long long)arr[0],
                  (unsigned long long)(n > 1 ? arr[1] : 0),
                  (unsigned long long)(n > 2 ? arr[2] : 0),
                  (unsigned long long)(n > 3 ? arr[3] : 0),
                  (unsigned long long)(n > 4 ? arr[4] : 0),
                  (unsigned long long)(n > 5 ? arr[5] : 0),
                  (unsigned long long)(n > 6 ? arr[6] : 0),
                  (unsigned long long)(n > 7 ? arr[7] : 0),
                  (unsigned long long)c.r9);
        }
    }
    submit_cmd_op(c.rcx, op);
    for (uint32_t i = 1; arr && i < n; ++i) {
        CmdOp s{}; s.kind = kCmdOMSetRTSlot; s.u0 = i; s.obj0 = arr[i];
        submit_cmd_op(c.rcx, s);
    }
    return S_OK;
}
HRESULT tramp_om_set_rt_and_uavs(ac::CPUContext& c) {
    const uint32_t nrt = (uint32_t)c.rdx;
    const uint32_t ustart = (uint32_t)host_arg(c, 4);
    const uint32_t unum = (uint32_t)host_arg(c, 5);
    const uint64_t uptr = host_arg(c, 6);
    if (nrt != 0xFFFFFFFFu) {
        CmdOp op{}; op.kind = kCmdOMSetRT;
        const uint32_t n = std::min<uint32_t>(nrt, 8u);
        op.u0 = n;
        op.u1 = 1u; // preserve OM UAVs; updated explicitly below when unum != KEEP
        op.obj1 = c.r9;
        const auto* arr = (n > 0 && c.r8) ? reinterpret_cast<const uint64_t*>(xlate(c.r8)) : nullptr;
        if (arr) op.obj0 = arr[0];
        submit_cmd_op(c.rcx, op);
        for (uint32_t i = 1; arr && i < n; ++i) {
            CmdOp s{}; s.kind = kCmdOMSetRTSlot; s.u0 = i; s.obj0 = arr[i];
            submit_cmd_op(c.rcx, s);
        }
    }
    if (ustart != 0xFFFFFFFFu && unum != 0xFFFFFFFFu && unum > 0u) {
        const auto* uavs = uptr ? reinterpret_cast<const uint64_t*>(xlate(uptr)) : nullptr;
        for (uint32_t i = 0; i < unum && (ustart + i) < 8u; ++i) {
            CmdOp op{}; op.kind = kCmdOMSetUAV; op.u0 = ustart + i; op.obj0 = uavs ? uavs[i] : 0ull;
            submit_cmd_op(c.rcx, op);
        }
    }
    return S_OK;
}
HRESULT tramp_om_set_blend(ac::CPUContext& c) {
    CmdOp op{}; op.kind = kCmdOMSetBlend; op.obj0 = c.rdx;
    if (c.r8) {
        const auto* bf = reinterpret_cast<const float*>(xlate(c.r8));
        if (bf) { op.u0 = 1u; for (int i = 0; i < 4; ++i) op.f[i] = bf[i]; }
    }
    op.u1 = (uint32_t)c.r9;
    submit_cmd_op(c.rcx, op);
    return S_OK;
}
HRESULT tramp_om_set_ds(ac::CPUContext& c) { CmdOp op{}; op.kind = kCmdOMSetDepthStencil; op.obj0 = c.rdx; op.u0 = (uint32_t)c.r8; submit_cmd_op(c.rcx, op); return S_OK; }
HRESULT tramp_rs_set_state(ac::CPUContext& c) { CmdOp op{}; op.kind = kCmdRSSetState; op.obj0 = c.rdx; submit_cmd_op(c.rcx, op); return S_OK; }
HRESULT tramp_rs_set_viewports(ac::CPUContext& c) {
    CmdOp op{}; op.kind = kCmdRSSetViewports;
    const uint32_t n = (uint32_t)c.rdx;
    op.u0 = n;
    if (n > 0 && c.r8) {
        const auto* vp = reinterpret_cast<const float*>(xlate(c.r8));
        for (int i = 0; i < 6; ++i) op.f[i] = vp[i];
    }
    submit_cmd_op(c.rcx, op);
    return S_OK;
}
HRESULT tramp_rs_set_scissors(ac::CPUContext& c) {
    CmdOp op{}; op.kind = kCmdRSSetScissors;
    const uint32_t n = (uint32_t)c.rdx;
    op.u0 = n;
    if (n > 0 && c.r8) {
        const auto* rc = reinterpret_cast<const int32_t*>(xlate(c.r8));
        op.u1 = (uint32_t)rc[0]; op.u2 = (uint32_t)rc[1]; op.u3 = (uint32_t)rc[2]; op.obj0 = (uint64_t)(uint32_t)rc[3];
    }
    submit_cmd_op(c.rcx, op);
    return S_OK;
}
HRESULT tramp_vs_set_shader(ac::CPUContext& c) { CmdOp op{}; op.kind = kCmdVSSetShader; op.obj0 = c.rdx; submit_cmd_op(c.rcx, op); return S_OK; }
HRESULT tramp_ps_set_shader(ac::CPUContext& c) { CmdOp op{}; op.kind = kCmdPSSetShader; op.obj0 = c.rdx; submit_cmd_op(c.rcx, op); return S_OK; }
HRESULT tramp_cs_set_shader(ac::CPUContext& c) { CmdOp op{}; op.kind = kCmdCSSetShader; op.obj0 = c.rdx; submit_cmd_op(c.rcx, op); return S_OK; }
HRESULT tramp_ia_set_il(ac::CPUContext& c) { CmdOp op{}; op.kind = kCmdIASetInputLayout; op.obj0 = c.rdx; submit_cmd_op(c.rcx, op); return S_OK; }
HRESULT tramp_ia_set_topo(ac::CPUContext& c) { CmdOp op{}; op.kind = kCmdIASetTopology; op.u0 = (uint32_t)c.rdx; submit_cmd_op(c.rcx, op); return S_OK; }
HRESULT tramp_ia_set_ib(ac::CPUContext& c) {
    CmdOp op{}; op.kind = kCmdIASetIndexBuffer; op.obj0 = c.rdx; op.u0 = (uint32_t)c.r8; op.u1 = (uint32_t)c.r9;
    submit_cmd_op(c.rcx, op); return S_OK;
}
HRESULT tramp_ia_set_vb(ac::CPUContext& c) {
    const uint32_t start = (uint32_t)c.rdx, num = (uint32_t)c.r8;
    if (num > 0 && c.r9) {
        const auto* vbs = reinterpret_cast<const uint64_t*>(xlate(c.r9));
        uint64_t a4 = host_arg(c, 4), a5 = host_arg(c, 5);
        const auto* strides = a4 ? reinterpret_cast<const uint32_t*>(xlate(a4)) : nullptr;
        const auto* offsets = a5 ? reinterpret_cast<const uint32_t*>(xlate(a5)) : nullptr;
        for (uint32_t i = 0; i < num && (start + i) < 8u; ++i) {
            CmdOp op{}; op.kind = kCmdIASetVertexBuffer; op.u0 = start + i; op.obj0 = vbs[i];
            if (strides) op.u1 = strides[i];
            if (offsets) op.u2 = offsets[i];
            submit_cmd_op(c.rcx, op);
        }
    }
    return S_OK;
}
HRESULT tramp_set_array(ac::CPUContext& c, CmdOpKind k, uint32_t cap) {
    const uint32_t start = (uint32_t)c.rdx, num = (uint32_t)c.r8;
    if (num > 0 && c.r9) {
        const auto* arr = reinterpret_cast<const uint64_t*>(xlate(c.r9));
        for (uint32_t i = 0; i < num && (start + i) < cap; ++i) {
            CmdOp op{}; op.kind = k; op.u0 = start + i; op.obj0 = arr[i];
            submit_cmd_op(c.rcx, op);
        }
    }
    return S_OK;
}
HRESULT tramp_vs_set_cb(ac::CPUContext& c) { return tramp_set_array(c, kCmdVSSetCB, 16u); }
HRESULT tramp_ps_set_cb(ac::CPUContext& c) { return tramp_set_array(c, kCmdPSSetCB, 16u); }
HRESULT tramp_cs_set_cb(ac::CPUContext& c) { return tramp_set_array(c, kCmdCSSetCB, 16u); }
HRESULT tramp_vs_set_srv(ac::CPUContext& c) { return tramp_set_array(c, kCmdVSSetSRV, 128u); }
HRESULT tramp_ps_set_srv(ac::CPUContext& c) { return tramp_set_array(c, kCmdPSSetSRV, 128u); }
HRESULT tramp_cs_set_srv(ac::CPUContext& c) { return tramp_set_array(c, kCmdCSSetSRV, 128u); }
HRESULT tramp_vs_set_samp(ac::CPUContext& c) { return tramp_set_array(c, kCmdVSSetSampler, 16u); }
HRESULT tramp_ps_set_samp(ac::CPUContext& c) { return tramp_set_array(c, kCmdPSSetSampler, 16u); }
HRESULT tramp_cs_set_samp(ac::CPUContext& c) { return tramp_set_array(c, kCmdCSSetSampler, 16u); }
HRESULT tramp_cs_set_uav(ac::CPUContext& c) {
    const uint32_t start = (uint32_t)c.rdx, num = (uint32_t)c.r8;
    if (num > 0 && c.r9) {
        const auto* arr = reinterpret_cast<const uint64_t*>(xlate(c.r9));
        for (uint32_t i = 0; i < num && (start + i) < 64u; ++i) {
            CmdOp op{}; op.kind = kCmdCSSetUAV; op.u0 = start + i; op.obj0 = arr[i];
            submit_cmd_op(c.rcx, op);
        }
    }
    return S_OK;
}

HRESULT tramp_execute_command_list(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    static std::atomic<bool> logged{false};
    const uint64_t cl_handle = c.rdx;
    uint32_t nops = 0, nclr = 0, ndraw = 0, ndisp = 0;
    if (g && cl_handle) {
        auto it = g->cmd_lists.find(cl_handle);
        if (it != g->cmd_lists.end()) {
            auto& imm = g->ctx_states[c.rcx];
            for (const auto& op : it->second) {
                nops++;
                if (op.kind == kCmdClearRTV) nclr++;
                else if (op.kind >= kCmdDraw && op.kind <= kCmdDrawIndexedInstanced) ndraw++;
                else if (op.kind == kCmdDispatch) ndisp++;
                exec_cmd_op_locked(imm, op);
            }
            g->counters.cmdlists_exec++;
            g->counters.cmdlist_ops += nops;
            it->second.clear();
            if (g->cmd_op_pool.size() < 64u) g->cmd_op_pool.push_back(std::move(it->second));
            g->cmd_lists.erase(it);
        }
    }
    if (!logged.exchange(true)) {
        VKLOG("first ExecuteCommandList(cmd=0x%llx, restore=%u, ops=%u clears=%u draws=%u dispatches=%u) [REAL]",
              (unsigned long long)cl_handle, (uint32_t)c.r8, nops, nclr, ndraw, ndisp);
    }
    c.rax = 0;
    return S_OK;
}
HRESULT tramp_finish_command_list(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    static std::atomic<bool> logged{false};
    auto* pp = reinterpret_cast<uint64_t*>(c.r8 ? xlate(c.r8) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    const uint64_t h = make_obj(reinterpret_cast<uint64_t>(vk_child_vtbl()), kObjCommandList);
    uint32_t nops = 0;
    if (h && g) {
        auto& st = g->ctx_states[c.rcx];
        nops = (uint32_t)st.recorded.size();
        std::vector<CmdOp> dst;
        if (!g->cmd_op_pool.empty()) {
            dst = std::move(g->cmd_op_pool.back());
            g->cmd_op_pool.pop_back();
            dst.clear();
        }
        dst.swap(st.recorded);
        g->cmd_lists[h] = std::move(dst);
        g->counters.cmdlists_finished++;
    }
    *pp = h;
    if (!logged.exchange(true)) {
        VKLOG("first FinishCommandList(restore=%u, ops=%u) [REAL]", (uint32_t)c.rdx, nops);
    }
    c.rax = h ? (uint32_t)S_OK : (uint32_t)E_FAIL;
    return h ? S_OK : E_FAIL;
}

// Swapchain trampolines
HRESULT tramp_present(ac::CPUContext& c) {
    (void)c;
    static uint64_t frame = 0;
    if (frame <= 3 || frame == 10 || frame == 30 || (frame % 60) == 0) {
        VKLOG("Present(frame=%llu) [REAL swapchain]", (unsigned long long)frame);
        std::lock_guard<std::recursive_mutex> lk(g_mtx);
        if (g) {
            if (frame == 0) {
                const auto& ss = g->shader_stats;
                VKLOG("shader-audit: total=%llu dxbc=%llu non_dxbc=%llu (VS=%llu PS=%llu CS=%llu GS=%llu HS=%llu DS=%llu UNK=%llu) bytes=%llu pack_ok=%llu pack_fail=%llu fallback=%llu",
                      (unsigned long long)ss.total, (unsigned long long)ss.dxbc, (unsigned long long)ss.non_dxbc,
                      (unsigned long long)ss.vs, (unsigned long long)ss.ps, (unsigned long long)ss.cs,
                      (unsigned long long)ss.gs, (unsigned long long)ss.hs, (unsigned long long)ss.ds,
                      (unsigned long long)ss.unk, (unsigned long long)ss.total_bytes,
                      (unsigned long long)ss.pack_ok, (unsigned long long)ss.pack_fail,
                      (unsigned long long)ss.pack_fallback);
            } else if (g->pipelines_since_flush > 0) {
                flush_pipeline_cache_locked("present-60");
            }
            const auto& rc = g->counters;
            VKLOG("render-stats @frame=%llu: clears=%llu(sc=%llu,off=%llu) draws=%llu(real=%llu,null=%llu,off=%llu,offReal=%llu) idx=%llu inst=%llu idxInst=%llu pfail=%llu disp=%llu(real=%llu) unmapUp=%llu cmdFin=%llu cmdExec=%llu ops=%llu bcnHw=%llu bcnSkip=%llu dyn=%lluK/%lluK md=%llu upd=%llu df=%llu snap=%llu/%llu(p=%zu,m5=%lluM) rel=%llu(t=%llu,b=%llu,v=%llu,cl=%llu,%lluM)",
                  (unsigned long long)frame,
                  (unsigned long long)rc.clears, (unsigned long long)rc.clear_sc, (unsigned long long)rc.clear_offscreen,
                  (unsigned long long)rc.draws, (unsigned long long)rc.real_draws,
                  (unsigned long long)rc.draws_null_rtv, (unsigned long long)rc.draws_offscreen,
                  (unsigned long long)rc.offscreen_draws_real,
                  (unsigned long long)rc.draw_indexed,
                  (unsigned long long)rc.draw_inst, (unsigned long long)rc.draw_idx_inst, (unsigned long long)rc.pipe_fails,
                  (unsigned long long)rc.dispatches, (unsigned long long)rc.real_dispatches,
                  (unsigned long long)rc.unmap_uploads, (unsigned long long)rc.cmdlists_finished,
                  (unsigned long long)rc.cmdlists_exec, (unsigned long long)rc.cmdlist_ops,
                  (unsigned long long)rc.bcn_hw_uploads, (unsigned long long)rc.bcn_fallback_skips,
                  (unsigned long long)(g->dyn_cursor >> 10), (unsigned long long)(g->dyn_peak >> 10),
                  (unsigned long long)g->map_discard_snaps, (unsigned long long)g->upd_buf_snaps,
                  (unsigned long long)g->dyn_fallbacks,
                  (unsigned long long)g->snap_pool_hits, (unsigned long long)g->snap_pool_allocs,
                  g->snap_pool.size(), (unsigned long long)(g->m5_copy_bytes >> 20),
                  (unsigned long long)g->rel_objs, (unsigned long long)g->rel_tex,
                  (unsigned long long)g->rel_buf, (unsigned long long)g->rel_views,
                  (unsigned long long)g->rel_cl, (unsigned long long)(g->rel_bytes >> 20));
        }
        if (g_shader_fallback_total != g_shader_fallback_last_present_logged) {
            g_shader_fallback_last_present_logged = g_shader_fallback_total;
            VKWARN("shader fallback summary @Present(frame=%llu): %llu unique shaders using builtin fallback",
                   (unsigned long long)frame, (unsigned long long)g_shader_fallback_total);
        }
    }
    ++frame;
    vk_backend_present();
    g_present_count.fetch_add(1u, std::memory_order_relaxed);
    g_last_present_qpc.store(now_qpc(), std::memory_order_relaxed);
    return S_OK;
}
HRESULT tramp_getbuffer(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    auto* pp = reinterpret_cast<uint64_t*>(c.r9 ? xlate(c.r9) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    const uint32_t index = (uint32_t)c.rdx;
    *pp = 0;
    if (!g || !g->initialized || index >= g->images.size()) {
        c.rax = E_FAIL;
        return E_FAIL;
    }
    if (!g->swapchain_tex_obj[index]) {
        uint64_t o = make_obj(reinterpret_cast<uint64_t>(vk_child_vtbl()), kObjTexture, index);
        if (!o) { c.rax = E_FAIL; return E_FAIL; }
        TextureMeta tm{};
        tm.width = g->guest_w;
        tm.height = g->guest_h;
        tm.vk_format = g->sc_format;
        tm.image = g->images[index];
        tm.swapchain_owned = true;
        const uint32_t mips = 1, arr = 1, fmt_bgra = 87, samp = 1, bind_rt = 0x20;
        std::memcpy(tm.desc_bytes + 0,  &tm.width, 4);
        std::memcpy(tm.desc_bytes + 4,  &tm.height, 4);
        std::memcpy(tm.desc_bytes + 8,  &mips, 4);
        std::memcpy(tm.desc_bytes + 12, &arr, 4);
        std::memcpy(tm.desc_bytes + 16, &fmt_bgra, 4);
        std::memcpy(tm.desc_bytes + 20, &samp, 4);
        std::memcpy(tm.desc_bytes + 32, &bind_rt, 4);
        tm.has_desc = true;
        g->textures[o] = tm;
        g->swapchain_tex_obj[index] = o;
    }
    *pp = g->swapchain_tex_obj[index];
    c.rax = S_OK;
    return S_OK;
}
HRESULT tramp_getdesc(ac::CPUContext& c) {
    // sizeof(DXGI_SWAP_CHAIN_DESC) == 0x48 on Win64 (0x60 overflowed caller's 0x88 obj at rsi+0x30!).
    static std::atomic<uint32_t> s_logs{0};
    auto* desc = reinterpret_cast<uint8_t*>(c.rdx ? xlate(c.rdx) : 0);
    if (desc) {
        std::memset(desc, 0, 0x48);
        const uint32_t w = (g && g->guest_w) ? g->guest_w : 1920u;
        const uint32_t h = (g && g->guest_h) ? g->guest_h : 1080u;
        const uint32_t rr_num = 60u;
        const uint32_t rr_den = 1u;
        const uint32_t fmt = 87u; // DXGI_FORMAT_B8G8R8A8_UNORM (matches GetBuffer)
        const uint32_t samp = 1u;
        const uint32_t usage = 0x20u; // DXGI_USAGE_RENDER_TARGET_OUTPUT
        const uint32_t bufs = 2u;
        const int32_t windowed = 1;
        std::memcpy(desc + 0x00, &w, 4);
        std::memcpy(desc + 0x04, &h, 4);
        std::memcpy(desc + 0x08, &rr_num, 4);
        std::memcpy(desc + 0x0C, &rr_den, 4);
        std::memcpy(desc + 0x10, &fmt, 4);
        std::memcpy(desc + 0x1C, &samp, 4);
        std::memcpy(desc + 0x24, &usage, 4);
        std::memcpy(desc + 0x28, &bufs, 4);
        std::memcpy(desc + 0x38, &windowed, 4);
        if (s_logs.fetch_add(1u, std::memory_order_relaxed) < 2u) {
            VKLOG("SwapChain::GetDesc -> %ux%u @ %u/%u Hz fmt=%u windowed=%d", w, h, rr_num, rr_den, fmt, windowed);
        }
    }
    c.rax = S_OK;
    return S_OK;
}
HRESULT tramp_resize_buffers(ac::CPUContext& c) { c.rax = S_OK; return S_OK; }
HRESULT tramp_get_last_present(ac::CPUContext& c) {
    const uint32_t pc = (uint32_t)g_present_count.load(std::memory_order_relaxed);
    auto* count = reinterpret_cast<uint32_t*>(c.rdx ? xlate(c.rdx) : 0);
    if (count) *count = pc;
    c.rax = S_OK;
    return S_OK;
}
HRESULT tramp_get_frame_stats(ac::CPUContext& c) {
    const uint32_t pc = (uint32_t)g_present_count.load(std::memory_order_relaxed);
    uint64_t qpc = g_last_present_qpc.load(std::memory_order_relaxed);
    if (qpc == 0ull) qpc = now_qpc();
    auto* stats = reinterpret_cast<uint8_t*>(c.rdx ? xlate(c.rdx) : 0);
    if (stats) {
        // x64 DXGI_FRAME_STATISTICS is 32 bytes (0x20):
        //   +0x00 PresentCount, +0x04 PresentRefreshCount, +0x08 SyncRefreshCount,
        //   +0x0C pad, +0x10 SyncQPCTime (10 MHz), +0x18 SyncGPUTime (10 MHz).
        std::memset(stats, 0, 0x20);
        std::memcpy(stats + 0x00, &pc, 4);
        std::memcpy(stats + 0x04, &pc, 4);
        std::memcpy(stats + 0x08, &pc, 4);
        std::memcpy(stats + 0x10, &qpc, 8);
        std::memcpy(stats + 0x18, &qpc, 8);
    }
    c.rax = S_OK;
    return S_OK;
}
HRESULT tramp_get_fullscreen_state(ac::CPUContext& c) {
    auto* fs = reinterpret_cast<int32_t*>(c.rdx ? xlate(c.rdx) : 0);
    if (fs) *fs = 0;
    auto* target = reinterpret_cast<uint64_t*>(c.r8 ? xlate(c.r8) : 0);
    if (target) *target = 0;
    c.rax = S_OK;
    return S_OK;
}
HRESULT tramp_set_fullscreen_state(ac::CPUContext& c) { c.rax = S_OK; return S_OK; }

extern uint64_t adapter_vtbl[kAdapterSlots];

// Adapter/Factory trampolines
HRESULT tramp_enum_adapters(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    const uint32_t idx = (uint32_t)c.rdx;
    auto* pp = reinterpret_cast<uint64_t*>(c.r8 ? xlate(c.r8) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    if (idx != 0) {
        *pp = 0;
        c.rax = kDxgiErrorNotFound;
        return (HRESULT)kDxgiErrorNotFound;
    }
    if (!g_adapter_obj) {
        g_adapter_obj = make_obj(reinterpret_cast<uint64_t>(adapter_vtbl), kObjAdapter);
    }
    *pp = g_adapter_obj;
    c.rax = g_adapter_obj ? (uint32_t)S_OK : (uint32_t)E_FAIL;
    return g_adapter_obj ? S_OK : E_FAIL;
}
static uint64_t ensure_output_obj_locked() {
    if (!g_output_obj) {
        g_output_obj = make_obj(reinterpret_cast<uint64_t>(output_vtbl), kObjOutputLocal);
    }
    return g_output_obj;
}
HRESULT tramp_sc_get_containing_output(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    static uint32_t s_logs = 0;
    auto* pp = reinterpret_cast<uint64_t*>(c.rdx ? xlate(c.rdx) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    *pp = ensure_output_obj_locked();
    if (s_logs < 2u) {
        ++s_logs;
        VKLOG("SwapChain::GetContainingOutput -> 0x%llx", (unsigned long long)*pp);
    }
    c.rax = *pp ? (uint32_t)S_OK : (uint32_t)E_FAIL;
    return *pp ? S_OK : E_FAIL;
}
HRESULT tramp_output_get_parent(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    auto* pp = reinterpret_cast<uint64_t*>(c.r8 ? xlate(c.r8) : 0);
    if (!pp) { c.rax = (uint32_t)E_POINTER; return E_POINTER; }
    if (!g_adapter_obj) g_adapter_obj = make_obj(reinterpret_cast<uint64_t>(adapter_vtbl), kObjAdapter);
    *pp = g_adapter_obj;
    c.rax = g_adapter_obj ? (uint32_t)S_OK : (uint32_t)E_NOINTERFACE;
    return g_adapter_obj ? S_OK : E_NOINTERFACE;
}
HRESULT tramp_output_get_desc(ac::CPUContext& c) {
    static std::atomic<uint32_t> s_logs{0};
    auto* desc = reinterpret_cast<uint8_t*>(c.rdx ? xlate(c.rdx) : 0);
    if (!desc) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    // Win64 DXGI_OUTPUT_DESC == 0x60 (96 B): DeviceName[32]@0x00, DesktopCoordinates@0x40,
    // AttachedToDesktop@0x50, Rotation@0x54, Monitor@0x58.
    std::memset(desc, 0, 0x60);
    static const char16_t kDevName[] = u"\\\\.\\DISPLAY1";
    std::memcpy(desc + 0x00, kDevName, sizeof(kDevName));
    const int32_t right = (int32_t)((g && g->guest_w) ? g->guest_w : 1920u);
    const int32_t bottom = (int32_t)((g && g->guest_h) ? g->guest_h : 1080u);
    const int32_t attached = 1;
    const uint32_t rotation = 1u; // DXGI_MODE_ROTATION_IDENTITY
    const uint64_t hmon = 0x9101ull;
    std::memcpy(desc + 0x48, &right, 4);
    std::memcpy(desc + 0x4C, &bottom, 4);
    std::memcpy(desc + 0x50, &attached, 4);
    std::memcpy(desc + 0x54, &rotation, 4);
    std::memcpy(desc + 0x58, &hmon, 8);
    if (s_logs.fetch_add(1u, std::memory_order_relaxed) < 2u) {
        VKLOG("Output::GetDesc -> \\\\.\\DISPLAY1 %dx%d attached=1 rot=IDENTITY", right, bottom);
    }
    c.rax = S_OK;
    return S_OK;
}
HRESULT tramp_output_get_display_mode_list(ac::CPUContext& c) {
    static std::atomic<uint32_t> s_logs{0};
    const uint32_t enum_fmt = (uint32_t)c.rdx;
    const uint32_t flags = (uint32_t)c.r8;
    auto* pnum = reinterpret_cast<uint32_t*>(c.r9 ? xlate(c.r9) : 0);
    const uint64_t pdesc_va = host_arg(c, 4);
    auto* pdesc = reinterpret_cast<uint8_t*>(pdesc_va ? xlate(pdesc_va) : 0);
    if (!pnum) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    const bool fmt_ok = (enum_fmt == 28u || enum_fmt == 29u || enum_fmt == 87u ||
                         enum_fmt == 91u || enum_fmt == 24u);
    static const uint32_t kModes[][2] = { {1280u, 720u}, {1920u, 1080u} };
    const uint32_t total = fmt_ok ? 2u : 0u;
    if (s_logs.fetch_add(1u, std::memory_order_relaxed) < 4u) {
        VKLOG("Output::GetDisplayModeList fmt=%u flags=0x%x pDesc=%d inNum=%u -> total=%u",
              enum_fmt, flags, pdesc ? 1 : 0, *pnum, total);
    }
    if (!pdesc) {
        *pnum = total;
        c.rax = S_OK;
        return S_OK;
    }
    const uint32_t cap = *pnum;
    const uint32_t write_n = (cap < total) ? cap : total;
    for (uint32_t i = 0; i < write_n; ++i) {
        uint8_t* m = pdesc + (size_t)i * 28u;
        std::memset(m, 0, 28u);
        const uint32_t w = kModes[i][0], h = kModes[i][1];
        const uint32_t rr_num = 60u, rr_den = 1u;
        std::memcpy(m + 0x00, &w, 4);
        std::memcpy(m + 0x04, &h, 4);
        std::memcpy(m + 0x08, &rr_num, 4);
        std::memcpy(m + 0x0C, &rr_den, 4);
        std::memcpy(m + 0x10, &enum_fmt, 4);
    }
    *pnum = write_n;
    const HRESULT hr = (cap < total) ? (HRESULT)kDxgiErrorMoreData : S_OK;
    c.rax = (uint32_t)hr;
    return hr;
}
HRESULT tramp_output_find_closest_mode(ac::CPUContext& c) {
    static std::atomic<uint32_t> s_logs{0};
    const auto* req = reinterpret_cast<const uint8_t*>(c.rdx ? xlate(c.rdx) : 0);
    auto* out = reinterpret_cast<uint8_t*>(c.r8 ? xlate(c.r8) : 0);
    if (!req || !out) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    std::memcpy(out, req, 28u);
    uint32_t w = 0, h = 0, rr_n = 0, rr_d = 0, fmt = 0;
    std::memcpy(&w, out + 0x00, 4);
    std::memcpy(&h, out + 0x04, 4);
    std::memcpy(&rr_n, out + 0x08, 4);
    std::memcpy(&rr_d, out + 0x0C, 4);
    std::memcpy(&fmt, out + 0x10, 4);
    if (w == 0u) w = (g && g->guest_w) ? g->guest_w : 1920u;
    if (h == 0u) h = (g && g->guest_h) ? g->guest_h : 1080u;
    if (rr_n == 0u || rr_d == 0u) { rr_n = 60u; rr_d = 1u; }
    if (fmt == 0u) fmt = 87u;
    std::memcpy(out + 0x00, &w, 4);
    std::memcpy(out + 0x04, &h, 4);
    std::memcpy(out + 0x08, &rr_n, 4);
    std::memcpy(out + 0x0C, &rr_d, 4);
    std::memcpy(out + 0x10, &fmt, 4);
    if (s_logs.fetch_add(1u, std::memory_order_relaxed) < 2u) {
        VKLOG("Output::FindClosestMatchingMode -> %ux%u @ %u/%u Hz fmt=%u", w, h, rr_n, rr_d, fmt);
    }
    c.rax = S_OK;
    return S_OK;
}
HRESULT tramp_output_wait_vblank(ac::CPUContext& c) {
    static std::atomic<uint32_t> s_logs{0};
    if (s_logs.fetch_add(1u, std::memory_order_relaxed) < 2u) {
        VKLOG("Output::WaitForVBlank -> S_OK");
    }
    c.rax = S_OK;
    return S_OK;
}
HRESULT tramp_output_unimpl(ac::CPUContext& c) {
    static std::atomic<uint32_t> s_logs{0};
    if (s_logs.fetch_add(1u, std::memory_order_relaxed) < 4u) {
        VKLOG("Output::unimpl method called -> E_NOTIMPL");
    }
    c.rax = (uint32_t)E_NOTIMPL;
    return E_NOTIMPL;
}
HRESULT tramp_adapter_enum_outputs(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    static uint32_t s_logs = 0;
    const uint32_t idx = (uint32_t)c.rdx;
    auto* pp = reinterpret_cast<uint64_t*>(c.r8 ? xlate(c.r8) : 0);
    if (!pp) { c.rax = (uint32_t)E_INVALIDARG; return E_INVALIDARG; }
    if (idx != 0u) {
        *pp = 0;
        c.rax = kDxgiErrorNotFound;
        return (HRESULT)kDxgiErrorNotFound;
    }
    *pp = ensure_output_obj_locked();
    if (s_logs < 2u) {
        ++s_logs;
        VKLOG("Adapter::EnumOutputs(0) -> 0x%llx (\\\\.\\DISPLAY1 60/1 Hz)", (unsigned long long)*pp);
    }
    c.rax = *pp ? (uint32_t)S_OK : (uint32_t)E_FAIL;
    return *pp ? S_OK : E_FAIL;
}
HRESULT fill_adapter_desc(uint64_t dst_addr, bool desc1) {
    auto* dst = reinterpret_cast<uint8_t*>(dst_addr ? xlate(dst_addr) : 0);
    if (!dst) return E_INVALIDARG;
    std::memset(dst, 0, desc1 ? 0x138 : 0x130);
    static const char16_t kName[] = u"Qualcomm Adreno (TM) 730";
    std::memcpy(dst, kName, sizeof(kName));
    const uint32_t vendor_id = 0x5143u; // Qualcomm
    const uint32_t device_id = 0x0730u; // Adreno 730
    const uint64_t vram = 4ull << 30;
    const uint64_t shared = 4ull << 30;
    const uint32_t luid_lo = 1u;
    std::memcpy(dst + 0x100, &vendor_id, 4);
    std::memcpy(dst + 0x104, &device_id, 4);
    std::memcpy(dst + 0x110, &vram, 8);
    std::memcpy(dst + 0x120, &shared, 8);
    std::memcpy(dst + 0x128, &luid_lo, 4);
    return S_OK;
}
HRESULT tramp_adapter_get_desc(ac::CPUContext& c) {
    HRESULT hr = fill_adapter_desc(c.rdx, false);
    c.rax = (uint32_t)hr;
    return hr;
}
HRESULT tramp_adapter_get_desc1(ac::CPUContext& c) {
    HRESULT hr = fill_adapter_desc(c.rdx, true);
    c.rax = (uint32_t)hr;
    return hr;
}
HRESULT tramp_adapter_check_iface(ac::CPUContext& c) {
    auto* ver = reinterpret_cast<uint64_t*>(c.r8 ? xlate(c.r8) : 0);
    if (ver) *ver = 0x0001000000010000ull;
    c.rax = S_OK;
    return S_OK;
}
HRESULT tramp_adapter_get_parent(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    auto* pp = reinterpret_cast<uint64_t*>(c.r8 ? xlate(c.r8) : 0);
    if (!pp) { c.rax = (uint32_t)E_POINTER; return E_POINTER; }
    *pp = g_factory_obj;
    c.rax = g_factory_obj ? (uint32_t)S_OK : (uint32_t)E_NOINTERFACE;
    return g_factory_obj ? S_OK : E_NOINTERFACE;
}

// Factory trampolines
HRESULT tramp_create_swapchain(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    auto* pp = reinterpret_cast<uint64_t*>(c.r9 ? xlate(c.r9) : 0);
    if (!pp) { c.rax = E_INVALIDARG; return E_INVALIDARG; }
    const bool made = dxgi_factory_create_swapchain(c.r8 ? xlate(c.r8) : 0, reinterpret_cast<uint64_t*>(pp));
    c.rax = made ? S_OK : E_FAIL;
    return made ? S_OK : E_FAIL;
}
HRESULT tramp_is_current(ac::CPUContext& c) {
    // BOOL IDXGIFactory1::IsCurrent()
    c.rax = 1;
    return 1;
}
HRESULT tramp_get_parent(ac::CPUContext& c) {
    // GetParent(this, REFIID riid, void **ppParent)
    auto* pp = reinterpret_cast<uint64_t*>(c.r8 ? xlate(c.r8) : 0);
    if (pp) *pp = 0;
    c.rax = (uint32_t)E_NOINTERFACE;
    return E_NOINTERFACE;
}

HRESULT tramp_res_get_type(ac::CPUContext& c) {
    // ID3D11Resource::GetType(this, D3D11_RESOURCE_DIMENSION *pResourceDimension)
    auto* out = reinterpret_cast<uint32_t*>(c.rdx ? xlate(c.rdx) : 0);
    if (out) {
        const uint64_t kind = obj_kind(c.rcx);
        if (kind == kObjBuffer) *out = 1;         // D3D11_RESOURCE_DIMENSION_BUFFER
        else if (kind == kObjTexture1D) *out = 2; // D3D11_RESOURCE_DIMENSION_TEXTURE1D
        else if (kind == kObjTexture) *out = 3;   // D3D11_RESOURCE_DIMENSION_TEXTURE2D
        else if (kind == kObjTexture3D) *out = 4; // D3D11_RESOURCE_DIMENSION_TEXTURE3D
        else *out = 0;                            // D3D11_RESOURCE_DIMENSION_UNKNOWN
    }
    c.rax = 0;
    return S_OK;
}
HRESULT tramp_res_get_desc(ac::CPUContext& c) {
    // ID3D11Texture2D::GetDesc (0x2C B) / ID3D11Buffer::GetDesc (0x18 B)
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    auto* dst = reinterpret_cast<uint8_t*>(c.rdx ? xlate(c.rdx) : 0);
    if (!dst) { c.rax = 0; return S_OK; }
    const uint64_t kind = obj_kind(c.rcx);
    if (kind == kObjTexture || kind == kObjTexture1D || kind == kObjTexture3D) {
        const size_t n = (kind == kObjTexture) ? 44 : (kind == kObjTexture3D ? 36 : 32);
        std::memset(dst, 0, n);
        if (g) {
            auto it = g->textures.find(c.rcx);
            if (it != g->textures.end() && it->second.has_desc) {
                std::memcpy(dst, it->second.desc_bytes, n);
            }
        }
    } else if (kind == kObjBuffer) {
        std::memset(dst, 0, 24);
        if (g) {
            auto it = g->buffers.find(c.rcx);
            if (it != g->buffers.end() && it->second.has_desc) {
                std::memcpy(dst, it->second.desc_bytes, 24);
            }
        }
    }
    c.rax = 0;
    return S_OK;
}

// ---------------------------------------------------------------------
// Vtable construction
HRESULT tramp_dxgi_get_adapter(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    auto* pp = reinterpret_cast<uint64_t*>(c.rdx ? xlate(c.rdx) : 0);
    if (!pp) { c.rax = (uint32_t)E_POINTER; return E_POINTER; }
    if (!g_adapter_obj) g_adapter_obj = make_obj(reinterpret_cast<uint64_t>(adapter_vtbl), kObjAdapter);
    *pp = g_adapter_obj;
    c.rax = g_adapter_obj ? (uint32_t)S_OK : (uint32_t)E_FAIL;
    return g_adapter_obj ? S_OK : E_FAIL;
}
HRESULT tramp_dxgi_get_parent(ac::CPUContext& c) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    auto* pp = reinterpret_cast<uint64_t*>(c.r8 ? xlate(c.r8) : 0);
    if (!pp) { c.rax = (uint32_t)E_POINTER; return E_POINTER; }
    if (!g_adapter_obj) g_adapter_obj = make_obj(reinterpret_cast<uint64_t>(adapter_vtbl), kObjAdapter);
    *pp = g_adapter_obj;
    c.rax = g_adapter_obj ? (uint32_t)S_OK : (uint32_t)E_FAIL;
    return g_adapter_obj ? S_OK : E_FAIL;
}
HRESULT tramp_dxgi_set_priority(ac::CPUContext& c) {
    g_gpu_thread_priority = (int32_t)c.rdx;
    c.rax = S_OK;
    return S_OK;
}
HRESULT tramp_dxgi_get_priority(ac::CPUContext& c) {
    auto* out = reinterpret_cast<int32_t*>(c.rdx ? xlate(c.rdx) : 0);
    if (out) *out = g_gpu_thread_priority;
    c.rax = S_OK;
    return S_OK;
}
HRESULT tramp_dxgi_set_max_latency(ac::CPUContext& c) {
    static std::atomic<bool> logged{false};
    g_max_frame_latency = (uint32_t)c.rdx;
    if (!logged.exchange(true)) {
        VKLOG("IDXGIDevice1::SetMaximumFrameLatency(%u) [REAL]", g_max_frame_latency);
    }
    c.rax = S_OK;
    return S_OK;
}
HRESULT tramp_dxgi_get_max_latency(ac::CPUContext& c) {
    auto* out = reinterpret_cast<uint32_t*>(c.rdx ? xlate(c.rdx) : 0);
    if (out) *out = g_max_frame_latency;
    c.rax = S_OK;
    return S_OK;
}

uint64_t dev_vtbl[kDeviceSlots]{};
uint64_t ctx_vtbl[kContextSlots]{};
uint64_t sc_vtbl[kSwapChainSlots]{};
uint64_t fac_vtbl[kFactorySlots]{};
uint64_t adapter_vtbl[kAdapterSlots]{};
uint64_t output_vtbl[kOutputSlots]{};
uint64_t dxgi_dev_vtbl[kDxgiDeviceSlots]{};
uint64_t child_vtbl[kChildSlots]{};
std::once_flag vtbl_once;

static HRESULT tramp_unimpl_39(ac::CPUContext& c) {
    CmdOp op{}; op.kind = kCmdDrawIndexedIndirect; op.obj0 = c.rdx; op.u0 = (uint32_t)c.r8;
    submit_cmd_op(c.rcx, op);
    return S_OK;
}
static HRESULT tramp_unimpl_40(ac::CPUContext& c) {
    CmdOp op{}; op.kind = kCmdDrawIndirect; op.obj0 = c.rdx; op.u0 = (uint32_t)c.r8;
    submit_cmd_op(c.rcx, op);
    return S_OK;
}
static HRESULT tramp_unimpl_42(ac::CPUContext& c) {
    CmdOp op{}; op.kind = kCmdDispatchIndirect; op.obj0 = c.rdx; op.u0 = (uint32_t)c.r8;
    submit_cmd_op(c.rcx, op);
    return S_OK;
}
static HRESULT tramp_unimpl_46(ac::CPUContext& c) {
    CmdOp op{}; op.kind = kCmdCopySubresourceRegion;
    op.obj0 = c.rdx; // pDst
    op.u0 = (uint32_t)c.r8; // DstSubresource
    op.u2 = (uint32_t)c.r9; // DstX
    op.u3 = (uint32_t)host_arg(c, 4); // DstY
    op.extra[0] = (uint32_t)host_arg(c, 5); // DstZ
    op.obj1 = host_arg(c, 6); // pSrc
    op.u1 = (uint32_t)host_arg(c, 7); // SrcSubresource
    const uint64_t pbox = host_arg(c, 8);
    if (pbox) {
        const auto* b = reinterpret_cast<const uint32_t*>(xlate(pbox));
        if (b) {
            op.extra[1] = 1u;
            for (int i = 0; i < 6; ++i) op.extra[2 + i] = b[i];
        }
    }
    submit_cmd_op(c.rcx, op);
    return S_OK;
}
static HRESULT tramp_unimpl_47(ac::CPUContext& c) {
    CmdOp op{}; op.kind = kCmdCopyResource;
    op.obj0 = c.rdx; op.obj1 = c.r8;
    submit_cmd_op(c.rcx, op);
    return S_OK;
}
static HRESULT tramp_unimpl_51(ac::CPUContext& c) {
    CmdOp op{}; op.kind = kCmdClearUAVUint;
    op.obj0 = c.rdx;
    if (c.r8) {
        const auto* v = reinterpret_cast<const uint32_t*>(xlate(c.r8));
        if (v) { op.u0 = v[0]; op.u1 = v[1]; op.u2 = v[2]; op.u3 = v[3]; }
    }
    submit_cmd_op(c.rcx, op);
    return S_OK;
}
static HRESULT tramp_unimpl_52(ac::CPUContext& c) {
    CmdOp op{}; op.kind = kCmdClearUAVFloat;
    op.obj0 = c.rdx;
    if (c.r8) {
        const auto* v = reinterpret_cast<const float*>(xlate(c.r8));
        if (v) {
            for (int i = 0; i < 4; ++i) op.f[i] = v[i];
            std::memcpy(&op.u0, &v[0], 4);
        }
    }
    submit_cmd_op(c.rcx, op);
    return S_OK;
}
static HRESULT tramp_unimpl_54(ac::CPUContext& c) {
    if (!c.rdx) return S_OK;
    CmdOp op{};
    op.kind = kCmdGenerateMips;
    op.obj0 = c.rdx;
    submit_cmd_op(c.rcx, op);
    return S_OK;
}
static HRESULT tramp_unimpl_57(ac::CPUContext&) {
    return S_OK;
}

void build_vtables() {
    std::call_once(vtbl_once, [] {
        for (auto& s : dev_vtbl) s = host_stub(tramp_ok);
        dev_vtbl[kDevQueryInterface] = host_stub(tramp_qi);
        dev_vtbl[kDevAddRef] = host_stub(tramp_addref);
        dev_vtbl[kDevRelease] = host_stub(tramp_release);
        dev_vtbl[kDevCreateBuffer] = host_stub(tramp_create_buffer);
        dev_vtbl[kDevCreateTexture1D] = host_stub(tramp_create_texture1d);
        dev_vtbl[kDevCreateTexture2D] = host_stub(tramp_create_texture2d);
        dev_vtbl[kDevCreateTexture3D] = host_stub(tramp_create_texture3d);
        dev_vtbl[kDevCreateSRV] = host_stub(tramp_create_srv);
        dev_vtbl[kDevCreateUAV] = host_stub(tramp_create_uav);
        dev_vtbl[kDevCreateRTV] = host_stub(tramp_create_rtv);
        dev_vtbl[kDevCreateDSV] = host_stub(tramp_create_dsv);
        dev_vtbl[kDevCreateInputLayout] = host_stub(tramp_create_input_layout);
        dev_vtbl[kDevCreateVertexShader] = host_stub(tramp_create_vs);
        dev_vtbl[kDevCreateGeometryShader] = host_stub(tramp_create_gs);
        dev_vtbl[kDevCreateGeometryShaderSO] = host_stub(tramp_create_gs_so);
        dev_vtbl[kDevCreatePixelShader] = host_stub(tramp_create_ps);
        dev_vtbl[kDevCreateHullShader] = host_stub(tramp_create_hs);
        dev_vtbl[kDevCreateDomainShader] = host_stub(tramp_create_ds);
        dev_vtbl[kDevCreateComputeShader] = host_stub(tramp_create_cs);
        dev_vtbl[kDevCreateClassLinkage] = host_stub(tramp_create_class_linkage);
        dev_vtbl[kDevCreateBlendState] = host_stub(tramp_create_blend);
        dev_vtbl[kDevCreateDepthStencilState] = host_stub(tramp_create_depthstencil);
        dev_vtbl[kDevCreateRasterizerState] = host_stub(tramp_create_rasterizer);
        dev_vtbl[kDevCreateSamplerState] = host_stub(tramp_create_sampler);
        dev_vtbl[kDevCreateQuery] = host_stub(tramp_create_query);
        dev_vtbl[kDevCreatePredicate] = host_stub(tramp_create_predicate);
        dev_vtbl[kDevCreateCounter] = host_stub(tramp_create_counter);
        dev_vtbl[kDevCreateDeferredContext] = host_stub(tramp_create_deferred_context);
        dev_vtbl[kDevCheckFormatSupport] = host_stub(tramp_check_format_support);
        dev_vtbl[kDevCheckMultisampleLevels] = host_stub(tramp_check_msaa);
        dev_vtbl[kDevCheckFeatureSupport] = host_stub(tramp_check_feature);
        dev_vtbl[kDevCheckCounterInfo] = host_stub(tramp_ok);
        dev_vtbl[kDevCheckCounter] = host_stub(tramp_ok);
        dev_vtbl[kDevGetPrivateData] = host_stub(tramp_get_private_data);
        dev_vtbl[kDevGetFeatureLevel] = host_stub(tramp_get_feature_level);
        dev_vtbl[kDevGetCreationFlags] = host_stub(tramp_zero);
        dev_vtbl[kDevGetDeviceRemovedReason] = host_stub(tramp_ok);
        dev_vtbl[kDevGetImmediateContext] = host_stub(tramp_get_immediate_context);
        dev_vtbl[kDevSetExceptionMode] = host_stub(tramp_ok);
        dev_vtbl[kDevGetExceptionMode] = host_stub(tramp_zero);

        for (auto& s : ctx_vtbl) s = host_stub(tramp_ok);
        ctx_vtbl[kCtxQueryInterface] = host_stub(tramp_qi);
        ctx_vtbl[kCtxAddRef] = host_stub(tramp_addref);
        ctx_vtbl[kCtxRelease] = host_stub(tramp_release);
        ctx_vtbl[kCtxGetDevice] = host_stub(tramp_get_device);
        ctx_vtbl[kCtxGetPrivateData] = host_stub(tramp_get_private_data);
        ctx_vtbl[kCtxMap] = host_stub(tramp_map);
        ctx_vtbl[kCtxUnmap] = host_stub(tramp_unmap);
        ctx_vtbl[kCtxUpdateSubresource] = host_stub(tramp_update_subresource);
        ctx_vtbl[kCtxVSSetConstantBuffers] = host_stub(tramp_vs_set_cb);
        ctx_vtbl[kCtxVSSetShaderResources] = host_stub(tramp_vs_set_srv);
        ctx_vtbl[kCtxVSSetSamplers] = host_stub(tramp_vs_set_samp);
        ctx_vtbl[kCtxPSSetShaderResources] = host_stub(tramp_ps_set_srv);
        ctx_vtbl[kCtxPSSetSamplers] = host_stub(tramp_ps_set_samp);
        ctx_vtbl[kCtxPSSetShader] = host_stub(tramp_ps_set_shader);
        ctx_vtbl[kCtxVSSetShader] = host_stub(tramp_vs_set_shader);
        ctx_vtbl[kCtxPSSetConstantBuffers] = host_stub(tramp_ps_set_cb);
        ctx_vtbl[kCtxCSSetShaderResourcesLocal] = host_stub(tramp_cs_set_srv);
        ctx_vtbl[kCtxCSSetUAVsLocal] = host_stub(tramp_cs_set_uav);
        ctx_vtbl[kCtxCSSetShaderLocal] = host_stub(tramp_cs_set_shader);
        ctx_vtbl[kCtxCSSetSamplersLocal] = host_stub(tramp_cs_set_samp);
        ctx_vtbl[kCtxCSSetConstantBuffersLocal] = host_stub(tramp_cs_set_cb);
        ctx_vtbl[kCtxIASetInputLayout] = host_stub(tramp_ia_set_il);
        ctx_vtbl[kCtxIASetVertexBuffers] = host_stub(tramp_ia_set_vb);
        ctx_vtbl[kCtxIASetIndexBuffer] = host_stub(tramp_ia_set_ib);
        ctx_vtbl[kCtxIASetPrimitiveTopology] = host_stub(tramp_ia_set_topo);
        ctx_vtbl[kCtxDraw] = host_stub(tramp_draw);
        ctx_vtbl[kCtxDrawIndexed] = host_stub(tramp_draw_indexed);
        ctx_vtbl[kCtxDrawIndexedInstanced] = host_stub(tramp_draw_indexed_instanced);
        ctx_vtbl[kCtxDrawInstanced] = host_stub(tramp_draw_instanced);
        ctx_vtbl[kCtxDispatch] = host_stub(tramp_dispatch);
        ctx_vtbl[kCtxClearRenderTargetView] = host_stub(tramp_clear_rtv);
        ctx_vtbl[kCtxClearDepthStencilView] = host_stub(tramp_clear_dsv);
        ctx_vtbl[kCtxBegin] = host_stub(tramp_begin_query);
        ctx_vtbl[kCtxEnd] = host_stub(tramp_end_query);
        ctx_vtbl[kCtxGetData] = host_stub(tramp_get_data);
        ctx_vtbl[kCtxOMSetRenderTargets] = host_stub(tramp_om_set_rt);
        ctx_vtbl[kCtxOMSetRenderTargetsAndUAVs] = host_stub(tramp_om_set_rt_and_uavs);
        ctx_vtbl[kCtxOMSetBlendState] = host_stub(tramp_om_set_blend);
        ctx_vtbl[kCtxOMSetDepthStencilState] = host_stub(tramp_om_set_ds);
        ctx_vtbl[kCtxRSSetState] = host_stub(tramp_rs_set_state);
        ctx_vtbl[kCtxRSSetViewports] = host_stub(tramp_rs_set_viewports);
        ctx_vtbl[kCtxRSSetScissorRects] = host_stub(tramp_rs_set_scissors);
        ctx_vtbl[kCtxExecuteCommandList] = host_stub(tramp_execute_command_list);
        ctx_vtbl[kCtxFinishCommandList] = host_stub(tramp_finish_command_list);
        ctx_vtbl[39] = host_stub(tramp_unimpl_39); // DrawIndexedInstancedIndirect
        ctx_vtbl[40] = host_stub(tramp_unimpl_40); // DrawInstancedIndirect
        ctx_vtbl[42] = host_stub(tramp_unimpl_42); // DispatchIndirect
        ctx_vtbl[46] = host_stub(tramp_unimpl_46); // CopySubresourceRegion
        ctx_vtbl[47] = host_stub(tramp_unimpl_47); // CopyResource
        ctx_vtbl[51] = host_stub(tramp_unimpl_51); // ClearUnorderedAccessViewUint
        ctx_vtbl[52] = host_stub(tramp_unimpl_52); // ClearUnorderedAccessViewFloat
        ctx_vtbl[54] = host_stub(tramp_unimpl_54); // GenerateMips
        ctx_vtbl[57] = host_stub(tramp_unimpl_57); // ResolveSubresource

        for (auto& s : sc_vtbl) s = host_stub(tramp_ok);
        sc_vtbl[kScQueryInterface] = host_stub(tramp_qi);
        sc_vtbl[kScAddRef] = host_stub(tramp_addref);
        sc_vtbl[kScRelease] = host_stub(tramp_release);
        sc_vtbl[kScGetDevice] = host_stub(tramp_get_device);
        sc_vtbl[kScPresent] = host_stub(tramp_present);
        sc_vtbl[kScPresent1] = host_stub(tramp_present);
        sc_vtbl[kScGetBuffer] = host_stub(tramp_getbuffer);
        sc_vtbl[kScGetDesc] = host_stub(tramp_getdesc);
        sc_vtbl[kScResizeBuffers] = host_stub(tramp_resize_buffers);
        sc_vtbl[kScGetContainingOutput] = host_stub(tramp_sc_get_containing_output);
        sc_vtbl[kScGetFrameStatistics] = host_stub(tramp_get_frame_stats);
        sc_vtbl[kScGetLastPresentCount] = host_stub(tramp_get_last_present);
        sc_vtbl[kScGetFullscreenState] = host_stub(tramp_get_fullscreen_state);
        sc_vtbl[kScSetFullscreenState] = host_stub(tramp_set_fullscreen_state);

        for (auto& s : fac_vtbl) s = host_stub(tramp_ok);
        fac_vtbl[kFacQueryInterface] = host_stub(tramp_qi);
        fac_vtbl[kFacAddRef] = host_stub(tramp_addref);
        fac_vtbl[kFacRelease] = host_stub(tramp_release);
        fac_vtbl[kFacEnumAdapters] = host_stub(tramp_enum_adapters);
        fac_vtbl[kFacCreateSwapChain] = host_stub(tramp_create_swapchain);
        fac_vtbl[kFacEnumAdapters1] = host_stub(tramp_enum_adapters);
        fac_vtbl[kFacIsCurrent] = host_stub(tramp_is_current);
        fac_vtbl[kFacGetWindowAssociation] = host_stub(tramp_ok);

        for (auto& s : adapter_vtbl) s = host_stub(tramp_ok);
        adapter_vtbl[kAdpQueryInterface] = host_stub(tramp_qi);
        adapter_vtbl[kAdpAddRef] = host_stub(tramp_addref);
        adapter_vtbl[kAdpRelease] = host_stub(tramp_release);
        adapter_vtbl[kAdpGetParent] = host_stub(tramp_adapter_get_parent);
        adapter_vtbl[kAdpEnumOutputs] = host_stub(tramp_adapter_enum_outputs);
        adapter_vtbl[kAdpGetDesc] = host_stub(tramp_adapter_get_desc);
        adapter_vtbl[kAdpCheckInterfaceSupport] = host_stub(tramp_adapter_check_iface);
        adapter_vtbl[kAdpGetDesc1] = host_stub(tramp_adapter_get_desc1);

        for (auto& s : output_vtbl) s = host_stub(tramp_ok);
        output_vtbl[0] = host_stub(tramp_qi);
        output_vtbl[1] = host_stub(tramp_addref);
        output_vtbl[2] = host_stub(tramp_release);
        output_vtbl[6] = host_stub(tramp_output_get_parent);
        output_vtbl[7] = host_stub(tramp_output_get_desc);
        output_vtbl[8] = host_stub(tramp_output_get_display_mode_list);
        output_vtbl[9] = host_stub(tramp_output_find_closest_mode);
        output_vtbl[10] = host_stub(tramp_output_wait_vblank);
        output_vtbl[13] = host_stub(tramp_output_unimpl); // GetGammaControlCapabilities
        output_vtbl[14] = host_stub(tramp_output_unimpl); // SetGammaControl
        output_vtbl[15] = host_stub(tramp_output_unimpl); // GetGammaControl
        output_vtbl[16] = host_stub(tramp_output_unimpl); // SetDisplaySurface
        output_vtbl[17] = host_stub(tramp_output_unimpl); // GetDisplaySurfaceData
        output_vtbl[18] = host_stub(tramp_get_frame_stats);

        for (auto& s : child_vtbl) s = host_stub(tramp_ok);
        child_vtbl[0] = host_stub(tramp_qi);
        child_vtbl[1] = host_stub(tramp_addref);
        child_vtbl[2] = host_stub(tramp_release);
        child_vtbl[3] = host_stub(tramp_get_device);
        child_vtbl[4] = host_stub(tramp_get_private_data);
        child_vtbl[7] = host_stub(tramp_res_get_type);
        child_vtbl[10] = host_stub(tramp_res_get_desc);

        for (auto& s : dxgi_dev_vtbl) s = host_stub(tramp_ok);
        dxgi_dev_vtbl[0] = host_stub(tramp_qi);
        dxgi_dev_vtbl[1] = host_stub(tramp_addref);
        dxgi_dev_vtbl[2] = host_stub(tramp_release);
        dxgi_dev_vtbl[6] = host_stub(tramp_dxgi_get_parent);
        dxgi_dev_vtbl[7] = host_stub(tramp_dxgi_get_adapter);
        dxgi_dev_vtbl[10] = host_stub(tramp_dxgi_set_priority);
        dxgi_dev_vtbl[11] = host_stub(tramp_dxgi_get_priority);
        dxgi_dev_vtbl[12] = host_stub(tramp_dxgi_set_max_latency);
        dxgi_dev_vtbl[13] = host_stub(tramp_dxgi_get_max_latency);
    });
}

} // namespace

// ---------------------------------------------------------------------
// Public bridge API
uint64_t* vk_device_vtbl() { build_vtables(); return dev_vtbl; }
uint64_t* vk_context_vtbl() { build_vtables(); return ctx_vtbl; }
uint64_t* vk_swapchain_vtbl() { build_vtables(); return sc_vtbl; }
uint64_t* vk_factory_vtbl() { build_vtables(); return fac_vtbl; }
uint64_t* vk_adapter_vtbl() { build_vtables(); return adapter_vtbl; }
uint64_t* vk_child_vtbl() { build_vtables(); return child_vtbl; }

void vk_backend_init(ANativeWindow* window, int profile) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    if (g && g->initialized) return;
    if (g) { delete g; g = nullptr; }
    if (!window) { VKWARN("vk_backend_init without ANativeWindow"); return; }
    if (!vk_profile_config(profile)) { VKERR("invalid profile %d", profile); return; }

    g = new VkState();
    ANativeWindow_acquire(window);
    g->window = window;
    g->profile = profile;
    g->cfg = vk_profile_config(profile);
    VKLOG("init profile %d: %ux%u @ %u FPS, RAM ceiling %llu MiB",
          profile, g->cfg->render_width, g->cfg->render_height, g->cfg->target_fps,
          (unsigned long long)(g->cfg->ram_ceiling_bytes >> 20));

    load_manifest_tier();
    ensure_spak_index_locked();
    if (!create_device_and_swapchain()) {
        VKERR("Vulkan device/swapchain creation failed; GPU path disabled");
        destroy_state();
        return;
    }
    // No prebaked SM8475 cache is trusted across pipelineCacheUUID values: the
    // filename above is device-local, so a mismatch simply compiles on first boot.
    VKLOG("Vulkan backend ready (%s)", g->cfg->gpu_vendor);
}

void vk_backend_shutdown() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    if (g_shader_fallback_total > 0) {
        VKWARN("shader fallback summary @shutdown: %llu unique shaders using builtin fallback",
               (unsigned long long)g_shader_fallback_total);
    }
    destroy_state();
}

bool vk_backend_is_initialized() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    return g && g->initialized;
}

bool vk_backend_set_window(ANativeWindow* window) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    if (!g) return false;
    if (window != g->window) {
        if (window) ANativeWindow_acquire(window);
        if (g->window) ANativeWindow_release(g->window);
        g->window = window;
    }
    if (window) {
        const int32_t nw = ANativeWindow_getWidth(window);
        const int32_t nh = ANativeWindow_getHeight(window);
        if (g->surface_window != window || (uint32_t)nw != g->extent.width || (uint32_t)nh != g->extent.height) {
            g->sc_dirty = true;
        }
        VKLOG("vk_backend_set_window: ANativeWindow=%dx%d (cur_sc=%ux%u dirty=%d)",
              nw, nh, g->extent.width, g->extent.height, (int)g->sc_dirty);
    } else {
        g->sc_dirty = true;
        VKLOG("vk_backend_set_window: null (surface destroyed)");
    }
    return true;
}

bool vk_backend_ready_for_render() { return vk_backend_is_initialized(); }

bool d3d11_create_device_objects(uint64_t* out_device, uint64_t* out_context) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    build_vtables();
    if (!g_device_obj) g_device_obj = make_obj(reinterpret_cast<uint64_t>(dev_vtbl), kObjDevice);
    if (!g_context_obj) g_context_obj = make_obj(reinterpret_cast<uint64_t>(ctx_vtbl), kObjContext);
    if (out_device) *out_device = g_device_obj;
    if (out_context) *out_context = g_context_obj;
    return g_device_obj && g_context_obj;
}

bool dxgi_create_factory_object(uint64_t* out_factory) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    build_vtables();
    if (!g_factory_obj) g_factory_obj = make_obj(reinterpret_cast<uint64_t>(fac_vtbl), kObjFactory);
    if (out_factory) *out_factory = g_factory_obj;
    return g_factory_obj != 0;
}

bool dxgi_factory_create_swapchain(uint64_t pdesc, uint64_t* out_swapchain) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    build_vtables();
    if (pdesc && g) {
        const auto* d = reinterpret_cast<const uint8_t*>(pdesc);
        const uint32_t w = *reinterpret_cast<const uint32_t*>(d + 0);
        const uint32_t h = *reinterpret_cast<const uint32_t*>(d + 4);
        if (w && h) {
            g->guest_w = w;
            g->guest_h = h;
            VKLOG("guest swapchain desc: %ux%u", w, h);
        }
    }
    if (!g_swapchain_obj) g_swapchain_obj = make_obj(reinterpret_cast<uint64_t>(sc_vtbl), kObjSwapChain);
    if (out_swapchain) *out_swapchain = g_swapchain_obj;
    return g_swapchain_obj != 0;
}

void vk_backend_present() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    if (!g || !g->initialized) return;
    if (!g->frame_open) begin_frame_locked();
    end_frame_locked();
}

VkShaderModule vk_get_shader_module(uint64_t dxbc_hash, uint32_t stage) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    if (!g || !g->device) return VK_NULL_HANDLE;

    auto it = g->shaders.find(dxbc_hash);
    if (it != g->shaders.end()) return VK_NULL_HANDLE;

    // Lazy VkShaderModule retention: reflect SPIR-V metadata from shaders.pack now and defer
    // vkCreateShaderModule until an actual pipeline cache miss (destroyed immediately after).
    std::vector<uint32_t> spirv;
    uint16_t pack_stage = (uint16_t)stage;
    bool is_real = load_spirv_from_pack(dxbc_hash, stage, spirv, &pack_stage);
    ShaderMeta sm{};
    sm.stage = is_real ? (uint32_t)pack_stage : stage;
    sm.pack_attempted = true;
    if (is_real) {
        reflect_spirv(spirv.data(), spirv.size(), sm.stage, sm.refl);
        sm.is_real = true;
        g->shader_stats.pack_ok++;
        g->shaders[dxbc_hash] = std::move(sm);
        return VK_NULL_HANDLE;
    }
    g->shader_stats.pack_fallback++;
    const uint64_t n = ++g_shader_fallback_total;
    if (n <= 5) {
        VKWARN("shader %016llx (stage=%u) not in shaders.pack; using builtin fallback (sample %llu/5)",
               (unsigned long long)dxbc_hash, stage, (unsigned long long)n);
    } else if ((n % 1000) == 0) {
        VKWARN("shader fallback summary: %llu unique shaders using builtin fallback",
               (unsigned long long)n);
    }
    sm.is_real = false;
    g->shaders[dxbc_hash] = std::move(sm);
    return VK_NULL_HANDLE;
}

} // namespace acshim

