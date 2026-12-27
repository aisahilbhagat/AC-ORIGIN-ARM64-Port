// Phase 4 — Static ARM64 D3D11 → Vulkan 1.3 Backend Header
// Console-locked tier execution, Adreno pipeline cache, DXBC→SPIR-V lookup,
// stripped-mip ASTC textures. Guest COM vtables are raw 64-bit slot arrays
// whose entries are synthetic host-trampoline addresses (ac_host_tramp_alloc).
#pragma once
#define VK_USE_PLATFORM_ANDROID_KHR
#include <vulkan/vulkan.h>
#include <android/native_window.h>
#include <cstdint>
#include <cstddef>
#include <cstring>

namespace acshim {

// ---------------------------------------------------------------------
// Console-locked tier configuration (mirrors hardware_gate.cpp)
enum VkProfile : int {
    kProfileA = 0,  // Snapdragon SM8475+ 12 GB, 7.2 GB ceiling, 40/60 FPS toggle
    kProfileB = 1,  // MediaTek MT6897 8 GB, 4.6 GB ceiling, 30 FPS @ 720p
    kProfileC = 2   // MediaTek MT6878 6 GB, 3.2 GB ceiling, 30 FPS @ 720p
};

struct VkProfileConfig {
    uint32_t render_width;
    uint32_t render_height;
    uint32_t target_fps;
    float dynamic_scale_min;   // 0.75 – 1.0
    uint64_t ram_ceiling_bytes;
    uint32_t shadow_cascades;
    bool ao_enabled;
    bool mali_dont_care;       // transient attachment LOAD/STORE = DONT_CARE
    const char* gpu_vendor;
};

static inline const VkProfileConfig* vk_profile_config(int p) {
    static const VkProfileConfig a = {1600, 900, 40, 0.75f, 7200ull << 20, 4, true,  false, "Adreno"};
    static const VkProfileConfig b = {1280, 720, 30, 0.90f, 4600ull << 20, 4, false, true,  "Mali"};
    static const VkProfileConfig c = {1280, 720, 30, 0.75f, 3200ull << 20, 2, false, true,  "Mali"};
    switch (p) {
        case kProfileA: return &a;
        case kProfileB: return &b;
        case kProfileC: return &c;
        default: return nullptr;
    }
}

// ---------------------------------------------------------------------
// COM ABI types (MS x64: HRESULT/ULONG are 32-bit)
typedef int32_t  HRESULT;
typedef uint32_t ULONG;
typedef uint32_t REFGUID[1];  // unused placeholder; GUID passed as pointer

constexpr int32_t S_OK                    = 0;
constexpr int32_t S_FALSE                 = 1;
constexpr int32_t E_NOTIMPL               = (int32_t)0x80004001u;
constexpr int32_t E_NOINTERFACE           = (int32_t)0x80004002u;
constexpr int32_t E_POINTER               = (int32_t)0x80004003u;
constexpr int32_t E_FAIL                  = (int32_t)0x80004005u;
constexpr int32_t E_INVALIDARG            = (int32_t)0x80070057u;
constexpr int32_t CLASS_E_CLASSNOTAVAILABLE = (int32_t)0x80040111u;

// 16-byte COM GUID (guest layout)
struct AcGuid {
    uint32_t d1;
    uint16_t d2;
    uint16_t d3;
    uint8_t  d4[8];
};
static_assert(sizeof(AcGuid) == 16, "COM GUID must be 16 bytes");

// ---------------------------------------------------------------------
// Guest vtable slot counts (MSVC x64 layout)
constexpr uint32_t kDeviceSlots      = 43;   // IUnknown + ID3D11Device (0..42)
constexpr uint32_t kContextSlots     = 134;  // IUnknown + ID3D11DeviceChild + context tail
constexpr uint32_t kSwapChainSlots   = 36;   // IDXGISwapChain(+1) chain
constexpr uint32_t kFactorySlots     = 14;   // IDXGIFactory1
constexpr uint32_t kDxgiDeviceSlots  = 14;   // IDXGIDevice1
constexpr uint32_t kAdapterSlots     = 11;   // IDXGIAdapter1
constexpr uint32_t kChildSlots       = 11;   // ID3D11DeviceChild + ID3D11Resource + GetDesc (0..10)

// ID3D11Device indices (0-based, after IUnknown 0..2)
enum DeviceSlot : uint32_t {
    kDevQueryInterface = 0, kDevAddRef = 1, kDevRelease = 2,
    kDevCreateBuffer = 3, kDevCreateTexture1D = 4, kDevCreateTexture2D = 5,
    kDevCreateTexture3D = 6, kDevCreateSRV = 7, kDevCreateUAV = 8,
    kDevCreateRTV = 9, kDevCreateDSV = 10, kDevCreateInputLayout = 11,
    kDevCreateVertexShader = 12, kDevCreateGeometryShader = 13,
    kDevCreateGeometryShaderSO = 14, kDevCreatePixelShader = 15,
    kDevCreateHullShader = 16, kDevCreateDomainShader = 17,
    kDevCreateComputeShader = 18, kDevCreateClassLinkage = 19,
    kDevCreateBlendState = 20, kDevCreateDepthStencilState = 21,
    kDevCreateRasterizerState = 22, kDevCreateSamplerState = 23,
    kDevCreateQuery = 24, kDevCreatePredicate = 25, kDevCreateCounter = 26,
    kDevCreateDeferredContext = 27, kDevOpenSharedResource = 28,
    kDevCheckFormatSupport = 29, kDevCheckMultisampleLevels = 30,
    kDevCheckCounterInfo = 31, kDevCheckCounter = 32, kDevCheckFeatureSupport = 33,
    kDevGetPrivateData = 34, kDevSetPrivateData = 35, kDevSetPrivateDataInterface = 36,
    kDevGetFeatureLevel = 37, kDevGetCreationFlags = 38,
    kDevGetDeviceRemovedReason = 39, kDevGetImmediateContext = 40,
    kDevSetExceptionMode = 41, kDevGetExceptionMode = 42
};

// ID3D11DeviceContext indices (0-based; 0..6 = IUnknown + DeviceChild)
enum ContextSlot : uint32_t {
    kCtxQueryInterface = 0, kCtxAddRef = 1, kCtxRelease = 2,
    kCtxGetDevice = 3, kCtxGetPrivateData = 4, kCtxSetPrivateData = 5,
    kCtxSetPrivateDataInterface = 6,
    kCtxVSSetConstantBuffers = 7, kCtxPSSetShaderResources = 8,
    kCtxPSSetShader = 9, kCtxPSSetSamplers = 10, kCtxVSSetShader = 11,
    kCtxDrawIndexed = 12, kCtxDraw = 13, kCtxMap = 14, kCtxUnmap = 15,
    kCtxPSSetConstantBuffers = 16, kCtxIASetInputLayout = 17,
    kCtxIASetVertexBuffers = 18, kCtxIASetIndexBuffer = 19,
    kCtxDrawIndexedInstanced = 20, kCtxDrawInstanced = 21,
    kCtxGSSetConstantBuffers = 22, kCtxGSSetShader = 23,
    kCtxIASetPrimitiveTopology = 24, kCtxVSSetShaderResources = 25,
    kCtxVSSetSamplers = 26, kCtxBegin = 27, kCtxEnd = 28, kCtxGetData = 29,
    kCtxSetPredication = 30, kCtxGSSetShaderResources = 31,
    kCtxGSSetSamplers = 32, kCtxOMSetRenderTargets = 33,
    kCtxOMSetRenderTargetsAndUAVs = 34, kCtxOMSetBlendState = 35,
    kCtxOMSetDepthStencilState = 36, kCtxSOSetTargets = 37,
    kCtxDrawAuto = 38, kCtxDrawIndexedInstancedIndirect = 39,
    kCtxDrawInstancedIndirect = 40, kCtxDispatch = 41, kCtxDispatchIndirect = 42,
    kCtxRSSetState = 43, kCtxRSSetViewports = 44, kCtxRSSetScissorRects = 45,
    kCtxCopySubresourceRegion = 46, kCtxCopyResource = 47,
    kCtxUpdateSubresource = 48, kCtxCopyStructureCount = 49,
    kCtxClearRenderTargetView = 50, kCtxClearUAVUint = 51,
    kCtxClearUAVFloat = 52, kCtxClearDepthStencilView = 53,
    kCtxGenerateMips = 54, kCtxResolveSubresource = 55,
    kCtxExecuteCommandList = 58, kCtxFinishCommandList = 114
};

// IDXGISwapChain indices (0..2 IUnknown, 3..5 IDXGIObject, 6 GetParent, 7 GetDevice, 8 Present...)
enum SwapChainSlot : uint32_t {
    kScQueryInterface = 0, kScAddRef = 1, kScRelease = 2,
    kScSetPrivateData = 3, kScSetPrivateDataInterface = 4, kScGetPrivateData = 5,
    kScGetParent = 6, kScGetDevice = 7, kScPresent = 8, kScGetBuffer = 9,
    kScSetFullscreenState = 10, kScGetFullscreenState = 11, kScGetDesc = 12,
    kScResizeBuffers = 13, kScResizeTarget = 14, kScGetContainingOutput = 15,
    kScGetFrameStatistics = 16, kScGetLastPresentCount = 17,
    kScGetDesc1 = 18, kScGetFullscreenDesc = 19, kScGetHwnd = 20,
    kScGetCoreWindow = 21, kScPresent1 = 22
};

// IDXGIFactory1 indices
enum FactorySlot : uint32_t {
    kFacQueryInterface = 0, kFacAddRef = 1, kFacRelease = 2,
    kFacEnumAdapters = 7, kFacMakeWindowAssociation = 8,
    kFacGetWindowAssociation = 9, kFacCreateSwapChain = 10,
    kFacCreateSoftwareAdapter = 11, kFacEnumAdapters1 = 12, kFacIsCurrent = 13
};

// IDXGIAdapter1 indices
enum AdapterSlot : uint32_t {
    kAdpQueryInterface = 0, kAdpAddRef = 1, kAdpRelease = 2,
    kAdpGetParent = 6, kAdpEnumOutputs = 7, kAdpGetDesc = 8,
    kAdpCheckInterfaceSupport = 9, kAdpGetDesc1 = 10
};

// Guest object header (host heap is directly addressable by lifted guest code).
struct GuestObject {
    uint64_t vtbl;   // guest-visible vtable address
    uint64_t kind;   // object kind enum
    uint64_t self;   // self pointer
    uint64_t aux;    // kind-specific
};
enum GuestKind : uint64_t {
    kObjDevice = 1, kObjContext, kObjFactory, kObjAdapter, kObjSwapChain, kObjDXGIDevice,
    kObjBuffer = 10, kObjTexture, kObjTexture1D, kObjTexture3D, kObjSRV, kObjRTV, kObjDSV,
    kObjVertexShader, kObjPixelShader, kObjComputeShader,
    kObjInputLayout, kObjSampler, kObjBlend, kObjRasterizer, kObjDepthStencil,
    kObjCommandList
};

// Interface IIDs used by QueryInterface
static const AcGuid IID_IUnknown_ =
    {0x00000000, 0x0000, 0x0000, {0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const AcGuid IID_ID3D11Device_ =
    {0xDB6F6DDB, 0xAC77, 0x4E88, {0x82,0x53,0x81,0x9D,0xF9,0xBB,0xF1,0x40}};
static const AcGuid IID_ID3D11DeviceContext_ =
    {0xCC86FABE, 0xA455, 0x47C1, {0x85,0xBD,0x62,0x58,0x38,0x5E,0x6B,0x9C}};
static const AcGuid IID_IDXGISwapChain_ =
    {0x310D36A0, 0xD2E7, 0x4C0A, {0xAA,0x04,0x6A,0x9D,0x23,0xB8,0x88,0x6A}};
static const AcGuid IID_IDXGIFactory_ =
    {0x7B7166EC, 0x21C7, 0x44AE, {0xB2,0x1A,0xC9,0xAE,0x32,0x1A,0xE3,0x69}};
static const AcGuid IID_IDXGIFactory1_ =
    {0x770AAE78, 0xF26F, 0x4DBA, {0xA8,0x29,0x25,0x3C,0x83,0x1A,0x8F,0xD3}};
static const AcGuid IID_IDXGIDevice_ =
    {0x54EC77FA, 0x1377, 0x44E6, {0x8C,0x32,0x88,0xFD,0x5F,0x44,0xC8,0x4C}};
static const AcGuid IID_IDXGIDevice1_ =
    {0x77DB970F, 0x6276, 0x48BA, {0xBA,0x28,0x07,0x01,0x43,0xB4,0x39,0x2C}};
static const AcGuid IID_IDXGIAdapter_ =
    {0x2411E7E1, 0x12AC, 0x4CCF, {0xBD,0x14,0x97,0x98,0xE8,0x53,0x4D,0xC0}};
static const AcGuid IID_IDXGIAdapter1_ =
    {0x29038F61, 0x3839, 0x4626, {0x91,0xFD,0x08,0x68,0x79,0x01,0x1A,0x05}};
static const AcGuid IID_ID3D11Buffer_ =
    {0x4852EBF9, 0x60B2, 0x428E, {0x9D,0x2A,0x9F,0xAE,0x8D,0x1C,0x2C,0x0C}};
static const AcGuid IID_ID3D11Texture2D_ =
    {0x6F15AAF2, 0xD208, 0x4E89, {0x9A,0xB4,0x48,0x95,0x35,0xD3,0x4F,0x9C}};
static const AcGuid IID_ID3D11ShaderResourceView_ =
    {0xB0E06FE0, 0x8192, 0x4E1A, {0xB1,0xCA,0x36,0xD7,0x41,0x47,0x10,0xB2}};
static const AcGuid IID_ID3D11RenderTargetView_ =
    {0xDFDBA067, 0x0B8D, 0x4865, {0x87,0x5B,0xD4,0x7C,0x6A,0x51,0x5D,0x4B}};
static const AcGuid IID_ID3D11DepthStencilView_ =
    {0x9FDAC92A, 0x1876, 0x48C3, {0xAF,0xAD,0x25,0x82,0x94,0xF9,0x6F,0x64}};
static const AcGuid IID_ID3D11VertexShader_ =
    {0x3B301D64, 0xD678, 0x4289, {0x88,0xF4,0x48,0x8B,0x03,0x2B,0x4A,0x1E}};
static const AcGuid IID_ID3D11PixelShader_ =
    {0xEA82E40D, 0x51DC, 0x4F33, {0x93,0xD4,0xDB,0x7C,0x91,0x25,0xAE,0x79}};
static const AcGuid IID_ID3D11ComputeShader_ =
    {0x4F5B196E, 0xC2BD, 0x495E, {0xBD,0x01,0x1F,0xDE,0x2D,0x24,0x0F,0x39}};
static const AcGuid IID_ID3D11InputLayout_ =
    {0xE4819DDC, 0x4CF0, 0x4025, {0xBD,0x26,0x5D,0xE8,0xE6,0x69,0x0B,0x46}};
static const AcGuid IID_ID3D11SamplerState_ =
    {0xDA6FE154, 0xBB90, 0x4B90, {0xA4,0x9A,0xE8,0x0F,0x2B,0x22,0x8C,0x2A}};
static const AcGuid IID_ID3D11CommandList_ =
    {0xA24BC4D1, 0x769E, 0x43F7, {0x80,0x13,0x98,0xFF,0x56,0x6C,0x18,0x9F}};

// ---------------------------------------------------------------------
// Bridge API (implemented in vk_backend.cpp, called by host shims/JNI)
void vk_backend_init(ANativeWindow* window, int profile);
void vk_backend_shutdown();
bool vk_backend_is_initialized();
bool vk_backend_set_window(ANativeWindow* window); // lazy init once profile known
bool vk_backend_ready_for_render();

bool d3d11_create_device_objects(uint64_t* out_device, uint64_t* out_context);
bool dxgi_create_factory_object(uint64_t* out_factory);
bool dxgi_factory_create_swapchain(uint64_t pdesc, uint64_t* out_swapchain);
void vk_backend_present();
VkShaderModule vk_get_shader_module(uint64_t dxbc_hash, uint32_t stage);

// Guest vtable instances (built once)
uint64_t* vk_device_vtbl();
uint64_t* vk_context_vtbl();
uint64_t* vk_swapchain_vtbl();
uint64_t* vk_factory_vtbl();
uint64_t* vk_adapter_vtbl();
uint64_t* vk_child_vtbl();

} // namespace acshim
