// Phase 3/4 — XAudio2 COM Interception with AAudio Backend
// Guest COM vtables use MS x64 ABI; trampolines registered with ac_dispatch.

#include "host_internal.hpp"
#include "ac_input_bridge.h"
#include <aaudio/AAudio.h>
#include <android/log.h>
#include <atomic>
#include <mutex>
#include <vector>
#include <thread>
#include <condition_variable>
#include <cstring>
#include <cmath>
#include <cstdint>

// Windows COM type definitions
typedef long HRESULT;
typedef unsigned long ULONG;
#define STDMETHODCALLTYPE
#define S_OK 0
#define E_INVALIDARG 0x80070057
#define E_NOINTERFACE 0x80004002
#define CLASS_E_CLASSNOTAVAILABLE 0x80040111
#define E_POINTER 0x80004003

// Minimal GUID structure
typedef struct _GUID {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t  Data4[8];
} GUID;

typedef const GUID* REFIID;
typedef const GUID* REFCLSID;

// GUID comparison helper
static inline bool IsEqualGUID(REFIID riid1, REFIID riid2) {
    return memcmp(riid1, riid2, sizeof(GUID)) == 0;
}

// XAudio2 CLSIDs
static const GUID CLSID_XAudio2 = {0x2B7E8F00, 0x4A5C, 0x4D6E, {0x8F, 0x9A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F, 0x60}};
static const GUID CLSID_XAudio2_7 = {0x2B7E8F01, 0x4A5C, 0x4D6E, {0x8F, 0x9A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F, 0x60}};
static const GUID CLSID_XAudio2_8 = {0x2B7E8F02, 0x4A5C, 0x4D6E, {0x8F, 0x9A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F, 0x60}};
static const GUID IID_IUnknown = {0x00000000, 0x0000, 0x0000, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
static const GUID IID_IXAudio2 = {0x8BCE5C70, 0x9D9B, 0x4D7C, {0xA8, 0x2F, 0x8A, 0x1B, 0x3C, 0x4D, 0x5E, 0x6F}};
static const GUID IID_IXAudio2MasteringVoice = {0xA93E4F00, 0x5B6C, 0x4D7E, {0x8F, 0x9A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F, 0x70}};
static const GUID IID_IXAudio2SourceVoice = {0xA93E4F01, 0x5B6C, 0x4D7E, {0x8F, 0x9A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F, 0x71}};

// XAUDIO2_VOICE_DETAILS (guest layout)
struct XAUDIO2_VOICE_DETAILS {
    uint32_t CreationFlags;
    uint32_t ActiveFlags;
    uint32_t InputChannels;
    uint32_t InputSampleRate;
};

// XAUDIO2_BUFFER (guest layout)
struct XAUDIO2_BUFFER {
    uint32_t Flags;
    uint32_t AudioBytes;
    const uint8_t* pAudioData;
    void* pContext;
    uint32_t LoopCount;
    uint32_t LoopBegin;
    uint32_t LoopLength;
    void* pNextBuffer;
};

// XAUDIO2_VOICE_STATE (guest layout)
struct XAUDIO2_VOICE_STATE {
    void* pCurrentBufferContext;
    uint32_t BuffersQueued;
    uint64_t SamplesPlayed;
};

// WAVEFORMATEX (guest layout)
struct WAVEFORMATEX {
    uint16_t wFormatTag;
    uint16_t nChannels;
    uint32_t nSamplesPerSec;
    uint32_t nAvgBytesPerSec;
    uint16_t nBlockAlign;
    uint16_t wBitsPerSample;
    uint16_t cbSize;
};

// XAUDIO2_SEND_DESCRIPTOR (guest layout)
struct XAUDIO2_SEND_DESCRIPTOR {
    uint32_t Flags;
    void* pOutputVoice;
};

// XAUDIO2_VOICE_SENDS (guest layout)
struct XAUDIO2_VOICE_SENDS {
    uint32_t SendCount;
    const XAUDIO2_SEND_DESCRIPTOR* pSends;
};

// ---------------------------------------------------------------------
// Guest COM VTable Structures (MS x64 ABI function pointers)
struct IXAudio2;
struct IXAudio2MasteringVoice;
struct IXAudio2SourceVoice;

typedef HRESULT (STDMETHODCALLTYPE *XAudio2_QueryInterface_t)(void* This, const GUID* riid, void** ppvObject);
typedef ULONG (STDMETHODCALLTYPE *XAudio2_AddRef_t)(void* This);
typedef ULONG (STDMETHODCALLTYPE *XAudio2_Release_t)(void* This);
typedef HRESULT (STDMETHODCALLTYPE *XAudio2_CreateMasteringVoice_t)(void* This, void** ppMasteringVoice, uint32_t InputChannels, uint32_t InputSampleRate, uint32_t Flags, uint32_t DeviceIndex, const void* pSendList);
typedef HRESULT (STDMETHODCALLTYPE *XAudio2_CreateSourceVoice_t)(void* This, void** ppSourceVoice, const void* pSourceFormat, uint32_t Flags, float MaxFrequencyRatio, void* pCallback, void* pContext, const void* pSendList);
typedef HRESULT (STDMETHODCALLTYPE *XAudio2_StartEngine_t)(void* This);
typedef HRESULT (STDMETHODCALLTYPE *XAudio2_StopEngine_t)(void* This);
typedef HRESULT (STDMETHODCALLTYPE *XAudio2_CommitChanges_t)(void* This, uint32_t OperationSet);
typedef HRESULT (STDMETHODCALLTYPE *XAudio2_GetPerformanceData_t)(void* This, void* pPerfData);
typedef HRESULT (STDMETHODCALLTYPE *XAudio2_SetDebugConfiguration_t)(void* This, void* pDebugConfiguration, void* pReserved);

typedef HRESULT (STDMETHODCALLTYPE *MV_QueryInterface_t)(void* This, const GUID* riid, void** ppvObject);
typedef ULONG (STDMETHODCALLTYPE *MV_AddRef_t)(void* This);
typedef ULONG (STDMETHODCALLTYPE *MV_Release_t)(void* This);
typedef HRESULT (STDMETHODCALLTYPE *MV_GetVoiceDetails_t)(void* This, void* pVoiceDetails);
typedef HRESULT (STDMETHODCALLTYPE *MV_SetVolume_t)(void* This, float Volume, uint32_t OperationSet);
typedef HRESULT (STDMETHODCALLTYPE *MV_GetVolume_t)(void* This, float* pVolume);
typedef HRESULT (STDMETHODCALLTYPE *MV_SetChannelVolumes_t)(void* This, uint32_t Channels, const float* pVolumes, uint32_t OperationSet);
typedef HRESULT (STDMETHODCALLTYPE *MV_GetChannelVolumes_t)(void* This, uint32_t Channels, float* pVolumes);
typedef HRESULT (STDMETHODCALLTYPE *MV_SetOutputMatrix_t)(void* This, void* pDestinationVoice, uint32_t SourceChannels, uint32_t DestinationChannels, const float* pLevelMatrix, uint32_t OperationSet);
typedef HRESULT (STDMETHODCALLTYPE *MV_GetOutputMatrix_t)(void* This, void* pDestinationVoice, uint32_t SourceChannels, uint32_t DestinationChannels, float* pLevelMatrix);
typedef HRESULT (STDMETHODCALLTYPE *MV_DestroyVoice_t)(void* This);

typedef HRESULT (STDMETHODCALLTYPE *SV_QueryInterface_t)(void* This, const GUID* riid, void** ppvObject);
typedef ULONG (STDMETHODCALLTYPE *SV_AddRef_t)(void* This);
typedef ULONG (STDMETHODCALLTYPE *SV_Release_t)(void* This);
typedef HRESULT (STDMETHODCALLTYPE *SV_GetVoiceDetails_t)(void* This, void* pVoiceDetails);
typedef HRESULT (STDMETHODCALLTYPE *SV_SetOutputMatrix_t)(void* This, void* pDestinationVoice, uint32_t SourceChannels, uint32_t DestinationChannels, const float* pLevelMatrix, uint32_t OperationSet);
typedef HRESULT (STDMETHODCALLTYPE *SV_GetOutputMatrix_t)(void* This, void* pDestinationVoice, uint32_t SourceChannels, uint32_t DestinationChannels, float* pLevelMatrix);
typedef HRESULT (STDMETHODCALLTYPE *SV_SubmitSourceBuffer_t)(void* This, const void* pBuffer, const void* pBufferWMA);
typedef HRESULT (STDMETHODCALLTYPE *SV_FlushSourceBuffers_t)(void* This);
typedef HRESULT (STDMETHODCALLTYPE *SV_Start_t)(void* This, uint32_t Flags, uint32_t OperationSet);
typedef HRESULT (STDMETHODCALLTYPE *SV_Stop_t)(void* This, uint32_t Flags, uint32_t OperationSet);
typedef HRESULT (STDMETHODCALLTYPE *SV_GetState_t)(void* This, void* pVoiceState, uint32_t Flags);
typedef HRESULT (STDMETHODCALLTYPE *SV_SetFrequencyRatio_t)(void* This, float Ratio, uint32_t OperationSet);
typedef HRESULT (STDMETHODCALLTYPE *SV_GetFrequencyRatio_t)(void* This, float* pRatio);
typedef HRESULT (STDMETHODCALLTYPE *SV_SetVolume_t)(void* This, float Volume, uint32_t OperationSet);
typedef HRESULT (STDMETHODCALLTYPE *SV_GetVolume_t)(void* This, float* pVolume);
typedef HRESULT (STDMETHODCALLTYPE *SV_SetChannelVolumes_t)(void* This, uint32_t Channels, const float* pVolumes, uint32_t OperationSet);
typedef HRESULT (STDMETHODCALLTYPE *SV_GetChannelVolumes_t)(void* This, uint32_t Channels, float* pVolumes);
typedef HRESULT (STDMETHODCALLTYPE *SV_DestroyVoice_t)(void* This);

struct IXAudio2Vtbl {
    XAudio2_QueryInterface_t QueryInterface;
    XAudio2_AddRef_t AddRef;
    XAudio2_Release_t Release;
    XAudio2_CreateMasteringVoice_t CreateMasteringVoice;
    XAudio2_CreateSourceVoice_t CreateSourceVoice;
    XAudio2_StartEngine_t StartEngine;
    XAudio2_StopEngine_t StopEngine;
    XAudio2_CommitChanges_t CommitChanges;
    XAudio2_GetPerformanceData_t GetPerformanceData;
    XAudio2_SetDebugConfiguration_t SetDebugConfiguration;
};

struct IXAudio2MasteringVoiceVtbl {
    MV_QueryInterface_t QueryInterface;
    MV_AddRef_t AddRef;
    MV_Release_t Release;
    MV_GetVoiceDetails_t GetVoiceDetails;
    MV_SetVolume_t SetVolume;
    MV_GetVolume_t GetVolume;
    MV_SetChannelVolumes_t SetChannelVolumes;
    MV_GetChannelVolumes_t GetChannelVolumes;
    MV_SetOutputMatrix_t SetOutputMatrix;
    MV_GetOutputMatrix_t GetOutputMatrix;
    MV_DestroyVoice_t DestroyVoice;
};

struct IXAudio2SourceVoiceVtbl {
    SV_QueryInterface_t QueryInterface;
    SV_AddRef_t AddRef;
    SV_Release_t Release;
    SV_GetVoiceDetails_t GetVoiceDetails;
    SV_SetOutputMatrix_t SetOutputMatrix;
    SV_GetOutputMatrix_t GetOutputMatrix;
    SV_SubmitSourceBuffer_t SubmitSourceBuffer;
    SV_FlushSourceBuffers_t FlushSourceBuffers;
    SV_Start_t Start;
    SV_Stop_t Stop;
    SV_GetState_t GetState;
    SV_SetFrequencyRatio_t SetFrequencyRatio;
    SV_GetFrequencyRatio_t GetFrequencyRatio;
    SV_SetVolume_t SetVolume;
    SV_GetVolume_t GetVolume;
    SV_SetChannelVolumes_t SetChannelVolumes;
    SV_GetChannelVolumes_t GetChannelVolumes;
    SV_DestroyVoice_t DestroyVoice;
};

// Forward declare guest COM object structures
struct IXAudio2 { const IXAudio2Vtbl* lpVtbl; };
struct IXAudio2MasteringVoice { const IXAudio2MasteringVoiceVtbl* lpVtbl; };
struct IXAudio2SourceVoice { const IXAudio2SourceVoiceVtbl* lpVtbl; };

// ---------------------------------------------------------------------
// Host-side AAudio Engine
namespace acshim {

class AAudioEngine {
public:
    AAudioEngine() : m_stream(nullptr), m_running(false), m_sample_rate(48000), m_channels(2) {}
    ~AAudioEngine() { shutdown(); }

    bool init(int sample_rate = 48000, int channels = 2) {
        m_sample_rate = sample_rate;
        m_channels = channels;

        AAudioStreamBuilder* builder;
        aaudio_result_t r = AAudio_createStreamBuilder(&builder);
        if (r != AAUDIO_OK) return false;

        AAudioStreamBuilder_setDeviceId(builder, AAUDIO_UNSPECIFIED);
        AAudioStreamBuilder_setDirection(builder, AAUDIO_DIRECTION_OUTPUT);
        AAudioStreamBuilder_setSharingMode(builder, AAUDIO_SHARING_MODE_SHARED);
        AAudioStreamBuilder_setFormat(builder, AAUDIO_FORMAT_PCM_FLOAT);
        AAudioStreamBuilder_setChannelCount(builder, channels);
        AAudioStreamBuilder_setSampleRate(builder, sample_rate);
        AAudioStreamBuilder_setBufferCapacityInFrames(builder, 4096);
        AAudioStreamBuilder_setPerformanceMode(builder, AAUDIO_PERFORMANCE_MODE_LOW_LATENCY);
        AAudioStreamBuilder_setDataCallback(builder, data_callback_static, this);

        r = AAudioStreamBuilder_openStream(builder, &m_stream);
        AAudioStreamBuilder_delete(builder);

        if (r != AAUDIO_OK || !m_stream) return false;

        m_running = true;
        r = AAudioStream_requestStart(m_stream);
        return r == AAUDIO_OK;
    }

    void shutdown() {
        m_running = false;
        if (m_stream) {
            AAudioStream_requestStop(m_stream);
            AAudioStream_close(m_stream);
            m_stream = nullptr;
        }
    }

    void submit_buffer(const float* data, uint32_t frames) {
        if (!m_stream || !m_running) return;
        std::lock_guard<std::mutex> lk(m_mutex);
        m_pending_buffers.push_back(std::vector<float>(data, data + frames * m_channels));
        m_cv.notify_one();
    }

    void set_master_volume(float volume) { m_master_volume = volume; }
    float get_master_volume() const { return m_master_volume; }

private:
    static aaudio_data_callback_result_t data_callback_static(AAudioStream* stream, void* userData, void* audioData, int32_t numFrames) {
        return static_cast<AAudioEngine*>(userData)->data_callback(stream, audioData, numFrames);
    }

    aaudio_data_callback_result_t data_callback(AAudioStream* stream, void* audioData, int32_t numFrames) {
        float* out = static_cast<float*>(audioData);
        uint32_t total_samples = numFrames * m_channels;

        std::unique_lock<std::mutex> lk(m_mutex);
        float* mix_buf = m_mix_buffer.data();
        std::fill(mix_buf, mix_buf + total_samples, 0.0f);

        for (auto& buf : m_pending_buffers) {
            uint32_t samples = std::min<uint32_t>(buf.size(), total_samples);
            for (uint32_t i = 0; i < samples; ++i) {
                mix_buf[i] += buf[i] * m_master_volume;
            }
            if (samples < buf.size()) {
                buf.erase(buf.begin(), buf.begin() + samples);
            }
        }

        m_pending_buffers.erase(
            std::remove_if(m_pending_buffers.begin(), m_pending_buffers.end(),
                          [](const std::vector<float>& b) { return b.empty(); }),
            m_pending_buffers.end());

        for (uint32_t i = 0; i < total_samples; ++i) {
            float v = mix_buf[i];
            out[i] = v > 1.0f ? 1.0f : v < -1.0f ? -1.0f : v;
        }

        return AAUDIO_CALLBACK_RESULT_CONTINUE;
    }

    AAudioStream* m_stream;
    std::atomic<bool> m_running;
    int32_t m_sample_rate;
    int32_t m_channels;
    float m_master_volume = 1.0f;
    std::mutex m_mutex;
    std::vector<std::vector<float>> m_pending_buffers;
    std::vector<float> m_mix_buffer{8192};
    std::condition_variable m_cv;
};

static AAudioEngine g_audio_engine;
static std::once_flag g_audio_init_flag;

// Host-side voice state
struct MasteringVoiceState { float volume = 1.0f; };
struct SourceVoiceState {
    float volume = 1.0f;
    WAVEFORMATEX format{};
    std::vector<XAUDIO2_BUFFER> queued_buffers;
    std::mutex buffer_mutex;
    uint64_t samples_played = 0;
};

// Trampoline indices for ac_dispatch
enum XAudio2TrampolineIndex : uint32_t {
    TRAMP_IXAUDIO2_QUERYINTERFACE = 0x1000,
    TRAMP_IXAUDIO2_ADDREF,
    TRAMP_IXAUDIO2_RELEASE,
    TRAMP_IXAUDIO2_CREATEMASTERINGVOICE,
    TRAMP_IXAUDIO2_CREATESOURCEVOICE,
    TRAMP_IXAUDIO2_STARTENGINE,
    TRAMP_IXAUDIO2_STOPENGINE,
    TRAMP_IXAUDIO2_COMMITCHANGES,
    TRAMP_IXAUDIO2_GETPERFORMANCEDATA,
    TRAMP_IXAUDIO2_SETDEBUGCONFIGURATION,
    
    TRAMP_MV_QUERYINTERFACE = 0x1100,
    TRAMP_MV_ADDREF,
    TRAMP_MV_RELEASE,
    TRAMP_MV_GETVOICEDETAILS,
    TRAMP_MV_SETVOLUME,
    TRAMP_MV_GETVOLUME,
    TRAMP_MV_SETCHANNELVOLUMES,
    TRAMP_MV_GETCHANNELVOLUMES,
    TRAMP_MV_SETOUTPUTMATRIX,
    TRAMP_MV_GETOUTPUTMATRIX,
    TRAMP_MV_DESTROYVOICE,
    
    TRAMP_SV_QUERYINTERFACE = 0x1200,
    TRAMP_SV_ADDREF,
    TRAMP_SV_RELEASE,
    TRAMP_SV_GETVOICEDETAILS,
    TRAMP_SV_SETOUTPUTMATRIX,
    TRAMP_SV_GETOUTPUTMATRIX,
    TRAMP_SV_SUBMITSOURCEBUFFER,
    TRAMP_SV_FLUSHSOURCEBUFFERS,
    TRAMP_SV_START,
    TRAMP_SV_STOP,
    TRAMP_SV_GETSTATE,
    TRAMP_SV_SETFREQUENCYRATIO,
    TRAMP_SV_GETFREQUENCYRATIO,
    TRAMP_SV_SETVOLUME,
    TRAMP_SV_GETVOLUME,
    TRAMP_SV_SETCHANNELVOLUMES,
    TRAMP_SV_GETCHANNELVOLUMES,
    TRAMP_SV_DESTROYVOICE,
};

} // namespace acshim

// ---------------------------------------------------------------------
// Guest trampoline implementations (extract MS x64 args, call host, write result to ctx.rax)

extern "C" {

// IXAudio2 trampolines
HRESULT TRAMP_IXAUDIO2_QueryInterface(ac::CPUContext& ctx) {
    void* This = (void*)ctx.rcx;
    const GUID* riid = (const GUID*)ctx.rdx;
    void** ppvObject = (void**)ctx.r8;
    
    if (!ppvObject) { ctx.rax = E_POINTER; return E_POINTER; }
    *ppvObject = nullptr;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IXAudio2)) {
        *ppvObject = This;
        ctx.rax = S_OK;
        return S_OK;
    }
    ctx.rax = E_NOINTERFACE;
    return E_NOINTERFACE;
}

ULONG TRAMP_IXAUDIO2_AddRef(ac::CPUContext& ctx) { ctx.rax = 2; return 2; }
ULONG TRAMP_IXAUDIO2_Release(ac::CPUContext& ctx) { ctx.rax = 1; return 1; }

HRESULT TRAMP_IXAUDIO2_CreateMasteringVoice(ac::CPUContext& ctx) {
    void** ppMasteringVoice = (void**)ctx.rdx;
    uint32_t InputChannels = (uint32_t)ctx.r8;
    uint32_t InputSampleRate = (uint32_t)ctx.r9;
    uint32_t Flags = (uint32_t)ctx.rsp;
    
    if (!ppMasteringVoice) { ctx.rax = E_INVALIDARG; return E_INVALIDARG; }
    if (!InputChannels) InputChannels = 2;
    if (!InputSampleRate) InputSampleRate = 48000;
    
    acshim::g_audio_engine.init(InputSampleRate, InputChannels);
    *ppMasteringVoice = (void*)0x1;
    ctx.rax = S_OK;
    return S_OK;
}

HRESULT TRAMP_IXAUDIO2_CreateSourceVoice(ac::CPUContext& ctx) {
    void** ppSourceVoice = (void**)ctx.rdx;
    const WAVEFORMATEX* pSourceFormat = (const WAVEFORMATEX*)ctx.r8;
    uint32_t Flags = (uint32_t)ctx.r9;
    
    if (!ppSourceVoice || !pSourceFormat) { ctx.rax = E_INVALIDARG; return E_INVALIDARG; }
    
    acshim::g_audio_engine.init(pSourceFormat->nSamplesPerSec, pSourceFormat->nChannels);
    *ppSourceVoice = (void*)0x2;
    ctx.rax = S_OK;
    return S_OK;
}

HRESULT TRAMP_IXAUDIO2_StartEngine(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }
HRESULT TRAMP_IXAUDIO2_StopEngine(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }
HRESULT TRAMP_IXAUDIO2_CommitChanges(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }
HRESULT TRAMP_IXAUDIO2_GetPerformanceData(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }
HRESULT TRAMP_IXAUDIO2_SetDebugConfiguration(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }

// Mastering Voice trampolines
HRESULT TRAMP_MV_QueryInterface(ac::CPUContext& ctx) {
    void* This = (void*)ctx.rcx;
    const GUID* riid = (const GUID*)ctx.rdx;
    void** ppvObject = (void**)ctx.r8;
    
    if (!ppvObject) { ctx.rax = E_POINTER; return E_POINTER; }
    *ppvObject = nullptr;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        *ppvObject = This;
        ctx.rax = S_OK;
        return S_OK;
    }
    ctx.rax = E_NOINTERFACE;
    return E_NOINTERFACE;
}

ULONG TRAMP_MV_AddRef(ac::CPUContext& ctx) { ctx.rax = 2; return 2; }
ULONG TRAMP_MV_Release(ac::CPUContext& ctx) { ctx.rax = 1; return 1; }

HRESULT TRAMP_MV_GetVoiceDetails(ac::CPUContext& ctx) {
    XAUDIO2_VOICE_DETAILS* pVoiceDetails = (XAUDIO2_VOICE_DETAILS*)ctx.rdx;
    if (!pVoiceDetails) { ctx.rax = E_INVALIDARG; return E_INVALIDARG; }
    pVoiceDetails->CreationFlags = 0;
    pVoiceDetails->ActiveFlags = 1;
    pVoiceDetails->InputChannels = 2;
    pVoiceDetails->InputSampleRate = 48000;
    ctx.rax = S_OK;
    return S_OK;
}

HRESULT TRAMP_MV_SetVolume(ac::CPUContext& ctx) {
    float Volume = *(float*)&ctx.rdx;
    acshim::g_audio_engine.set_master_volume(Volume);
    ctx.rax = S_OK;
    return S_OK;
}

HRESULT TRAMP_MV_GetVolume(ac::CPUContext& ctx) {
    float* pVolume = (float*)ctx.rdx;
    if (pVolume) *pVolume = acshim::g_audio_engine.get_master_volume();
    ctx.rax = S_OK;
    return S_OK;
}

HRESULT TRAMP_MV_SetChannelVolumes(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }
HRESULT TRAMP_MV_GetChannelVolumes(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }
HRESULT TRAMP_MV_SetOutputMatrix(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }
HRESULT TRAMP_MV_GetOutputMatrix(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }
HRESULT TRAMP_MV_DestroyVoice(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }

// Source Voice trampolines
HRESULT TRAMP_SV_QueryInterface(ac::CPUContext& ctx) {
    void* This = (void*)ctx.rcx;
    const GUID* riid = (const GUID*)ctx.rdx;
    void** ppvObject = (void**)ctx.r8;
    
    if (!ppvObject) { ctx.rax = E_POINTER; return E_POINTER; }
    *ppvObject = nullptr;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        *ppvObject = This;
        ctx.rax = S_OK;
        return S_OK;
    }
    ctx.rax = E_NOINTERFACE;
    return E_NOINTERFACE;
}

ULONG TRAMP_SV_AddRef(ac::CPUContext& ctx) { ctx.rax = 2; return 2; }
ULONG TRAMP_SV_Release(ac::CPUContext& ctx) { ctx.rax = 1; return 1; }

HRESULT TRAMP_SV_GetVoiceDetails(ac::CPUContext& ctx) {
    XAUDIO2_VOICE_DETAILS* pVoiceDetails = (XAUDIO2_VOICE_DETAILS*)ctx.rdx;
    if (!pVoiceDetails) { ctx.rax = E_INVALIDARG; return E_INVALIDARG; }
    pVoiceDetails->CreationFlags = 0;
    pVoiceDetails->ActiveFlags = 1;
    pVoiceDetails->InputChannels = 2;
    pVoiceDetails->InputSampleRate = 48000;
    ctx.rax = S_OK;
    return S_OK;
}

HRESULT TRAMP_SV_SetOutputMatrix(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }
HRESULT TRAMP_SV_GetOutputMatrix(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }

HRESULT TRAMP_SV_SubmitSourceBuffer(ac::CPUContext& ctx) {
    const XAUDIO2_BUFFER* pBuffer = (const XAUDIO2_BUFFER*)ctx.rdx;
    if (!pBuffer) { ctx.rax = E_INVALIDARG; return E_INVALIDARG; }
    
    if (pBuffer->AudioBytes > 0 && pBuffer->pAudioData) {
        const int16_t* src = (const int16_t*)pBuffer->pAudioData;
        uint32_t frames = pBuffer->AudioBytes / 4;
        std::vector<float> float_buf(frames * 2);
        for (uint32_t i = 0; i < frames * 2; ++i) {
            float_buf[i] = src[i] / 32768.0f;
        }
        acshim::g_audio_engine.submit_buffer(float_buf.data(), frames);
    }
    ctx.rax = S_OK;
    return S_OK;
}

HRESULT TRAMP_SV_FlushSourceBuffers(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }
HRESULT TRAMP_SV_Start(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }
HRESULT TRAMP_SV_Stop(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }

HRESULT TRAMP_SV_GetState(ac::CPUContext& ctx) {
    XAUDIO2_VOICE_STATE* pVoiceState = (XAUDIO2_VOICE_STATE*)ctx.rdx;
    if (!pVoiceState) { ctx.rax = E_INVALIDARG; return E_INVALIDARG; }
    pVoiceState->pCurrentBufferContext = nullptr;
    pVoiceState->BuffersQueued = 0;
    pVoiceState->SamplesPlayed = 0;
    ctx.rax = S_OK;
    return S_OK;
}

HRESULT TRAMP_SV_SetFrequencyRatio(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }
HRESULT TRAMP_SV_GetFrequencyRatio(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }
HRESULT TRAMP_SV_SetVolume(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }
HRESULT TRAMP_SV_GetVolume(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }
HRESULT TRAMP_SV_SetChannelVolumes(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }
HRESULT TRAMP_SV_GetChannelVolumes(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }
HRESULT TRAMP_SV_DestroyVoice(ac::CPUContext& ctx) { ctx.rax = S_OK; return S_OK; }

} // extern "C"

namespace acshim {

// ---------------------------------------------------------------------
// C ABI exports for CoCreateInstance interception
static bool is_xaudio2_clsid_impl(const GUID* clsid) {
    if (!clsid) return false;
    return IsEqualGUID(clsid, &CLSID_XAudio2) ||
           IsEqualGUID(clsid, &CLSID_XAudio2_7) ||
           IsEqualGUID(clsid, &CLSID_XAudio2_8);
}

static HRESULT xaudio2_cocreate_impl(const GUID* clsid, const GUID* iid, void** ppv) {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    
    if (!is_xaudio2_clsid_impl(clsid)) {
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    
    // Allocate guest IXAudio2 object with vtable
    struct IXAudio2GuestObj {
        const IXAudio2Vtbl* lpVtbl;
    }* obj = new IXAudio2GuestObj();
    
    // Static vtable with trampoline indices (registered via ac_dispatch)
    static const IXAudio2Vtbl vtbl = {
        (XAudio2_QueryInterface_t)0x1000,
        (XAudio2_AddRef_t)0x1001,
        (XAudio2_Release_t)0x1002,
        (XAudio2_CreateMasteringVoice_t)0x1003,
        (XAudio2_CreateSourceVoice_t)0x1004,
        (XAudio2_StartEngine_t)0x1005,
        (XAudio2_StopEngine_t)0x1006,
        (XAudio2_CommitChanges_t)0x1007,
        (XAudio2_GetPerformanceData_t)0x1008,
        (XAudio2_SetDebugConfiguration_t)0x1009
    };
    
    obj->lpVtbl = &vtbl;
    HRESULT hr = ((XAudio2_QueryInterface_t)0x1000)((void*)obj, iid, ppv);
    return hr;
}

extern "C" {

bool is_xaudio2_clsid(const void* clsid) {
    return is_xaudio2_clsid_impl(static_cast<const GUID*>(clsid));
}

HRESULT xaudio2_cocreate(const void* clsid, const void* iid, void** ppv) {
    return xaudio2_cocreate_impl(static_cast<const GUID*>(clsid), static_cast<const GUID*>(iid), ppv);
}

} // extern "C"

} // namespace acshim