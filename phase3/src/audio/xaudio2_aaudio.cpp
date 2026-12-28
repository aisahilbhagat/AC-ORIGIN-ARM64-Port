// Phase 3/4 — XAudio2 COM Interception with AAudio Backend
// Guest COM vtables use MS x64 ABI; trampolines registered with ac_dispatch.

#include "host_internal.hpp"
#include "ac_host_dispatch.h"
#include "ac_input_bridge.h"
#include <aaudio/AAudio.h>
#include <android/log.h>
#include <algorithm>
#include <atomic>
#include <cstdio>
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
    std::vector<float> m_mix_buffer = std::vector<float>(8192, 0.0f);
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

// ---------------------------------------------------------------------
// postlift121: Minimal WASAPI -> AAudio COM Shim (Wwise sink @ 0x2CA01B0 / 0x2CE0630)
// Guest COM vtables store ac_host_tramp_alloc() stubs; dispatch_direct() pops retaddr.
namespace wasapi {

#define WLOG(...) __android_log_print(ANDROID_LOG_INFO, "ACOrigins", __VA_ARGS__)
#define WWARN(...) __android_log_print(ANDROID_LOG_WARN, "ACOrigins", __VA_ARGS__)

static const GUID kCLSID_MMDeviceEnumerator =
    {0xBCDE0395u, 0xE52Fu, 0x467Cu, {0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E}};
static const GUID kIID_IMMDeviceEnumerator =
    {0xA95664D2u, 0x9614u, 0x4F35u, {0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6}};
static const GUID kIID_IMMDeviceCollection =
    {0x0BD7A1BEu, 0x7A1Au, 0x44DBu, {0x83, 0x97, 0xCC, 0x53, 0x92, 0x38, 0x7B, 0x5E}};
static const GUID kIID_IMMDevice =
    {0xD666063Fu, 0x1587u, 0x4E43u, {0x81, 0xF1, 0xB9, 0x48, 0xE8, 0x07, 0x36, 0x3F}};
static const GUID kIID_IAudioClient =
    {0x1CB9AD4Cu, 0xDBFAu, 0x4C32u, {0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2}};
static const GUID kIID_IAudioRenderClient =
    {0xF294ACFCu, 0x3146u, 0x4483u, {0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2}};
static const GUID kSubFormat_IEEEFloat =
    {0x00000003u, 0x0000u, 0x0010u, {0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71}};

static void fmt_guid(const GUID* g, char out[40]) {
    if (!g) { std::strcpy(out, "null"); return; }
    std::snprintf(out, 40, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                  g->Data1, g->Data2, g->Data3,
                  g->Data4[0], g->Data4[1], g->Data4[2], g->Data4[3],
                  g->Data4[4], g->Data4[5], g->Data4[6], g->Data4[7]);
}

constexpr uint32_t kClientBufferFrames = 4096u;
constexpr uint32_t kRingFrames = 8192u; // power of 2 >= kClientBufferFrames
constexpr uint32_t kRingMask = kRingFrames - 1u;
constexpr uint32_t kDefaultSampleRate = 48000u;
constexpr uint32_t kDefaultChannels = 2u;

struct GuestObj {
    const uint64_t* vtbl;
    uint32_t kind;
};

struct WasapiBackend {
    std::mutex init_mtx;
    AAudioStream* stream = nullptr;
    aaudio_format_t hw_fmt = AAUDIO_FORMAT_PCM_FLOAT;
    int32_t sample_rate = (int32_t)kDefaultSampleRate;
    int32_t channels = (int32_t)kDefaultChannels;
    uint16_t guest_bits = 32;
    bool guest_float = true;
    int32_t buf_cap = 0;
    int32_t burst = 0;
    bool initialized = false;
    std::atomic<bool> started{false};
    std::atomic<uint64_t> event_handle{0};

    // Single-producer (Wwise ReleaseBuffer) / single-consumer (AAudio callback) ring.
    std::vector<float> ring;
    std::vector<uint8_t> staging;
    uint32_t pending_frames = 0;
    std::atomic<uint64_t> write_pos{0};
    std::atomic<uint64_t> read_pos{0};

    // Telemetry
    std::atomic<uint64_t> frames_written{0};
    std::atomic<uint64_t> frames_played{0};
    std::atomic<uint64_t> callbacks{0};
    std::atomic<uint64_t> underruns{0};
    std::atomic<uint64_t> nonzero_samples{0};
    std::atomic<float> peak{0.0f};
    std::mutex stat_mtx;
    double sum_sq = 0.0;
    uint64_t stat_samples = 0;

    // postlift197: Lock-free SPSC stereo F32 ring for Bink/MP4 AAC clip audio mixing.
    static constexpr uint32_t kClipRingFrames = 65536u; // power of 2 (~1.36s @ 48 kHz)
    static constexpr uint32_t kClipRingMask = kClipRingFrames - 1u;
    std::vector<float> clip_ring = std::vector<float>((size_t)kClipRingFrames * 2u, 0.0f);
    std::atomic<uint64_t> clip_write_pos{0};
    std::atomic<uint64_t> clip_read_pos{0};
    std::atomic<uint64_t> clip_frames_pushed{0};
    std::atomic<uint64_t> clip_nonzero{0};
    std::atomic<float> clip_peak{0.0f};
    std::atomic<double> clip_sum_sq{0.0};
    std::atomic<uint64_t> clip_stat_samples{0};
    double clip_resample_pos = 0.0;

    void clip_clear() {
        clip_read_pos.store(clip_write_pos.load(std::memory_order_acquire), std::memory_order_release);
        clip_resample_pos = 0.0;
    }

    uint64_t clip_queued() const {
        const uint64_t w = clip_write_pos.load(std::memory_order_acquire);
        const uint64_t r = clip_read_pos.load(std::memory_order_acquire);
        return (w >= r) ? (w - r) : 0ull;
    }

    size_t clip_push_f32(const float* src, size_t in_frames, uint32_t src_sr, uint32_t src_ch, float vol) {
        if (!src || in_frames == 0 || src_sr == 0 || src_ch == 0) return 0;
        const uint32_t dst_sr = (sample_rate >= 8000) ? (uint32_t)sample_rate : kDefaultSampleRate;
        const double step = (double)src_sr / (double)dst_sr;
        uint64_t w = clip_write_pos.load(std::memory_order_relaxed);
        const uint64_t r = clip_read_pos.load(std::memory_order_acquire);
        size_t free_space = (w >= r && kClipRingFrames > (w - r)) ? (size_t)(kClipRingFrames - (w - r)) : 0u;
        size_t pushed = 0u;
        double pos = clip_resample_pos;
        float pk = clip_peak.load(std::memory_order_relaxed);
        double sq = 0.0;
        uint64_t nz = 0;

        while (pushed < free_space) {
            const size_t idx0 = (size_t)pos;
            if (idx0 >= in_frames) break;
            const size_t idx1 = (idx0 + 1u < in_frames) ? (idx0 + 1u) : idx0;
            const float frac = (float)(pos - (double)idx0);
            float l0, r0, l1, r1;
            if (src_ch == 1u) {
                l0 = r0 = src[idx0];
                l1 = r1 = src[idx1];
            } else {
                l0 = src[idx0 * src_ch + 0u];
                r0 = src[idx0 * src_ch + 1u];
                l1 = src[idx1 * src_ch + 0u];
                r1 = src[idx1 * src_ch + 1u];
            }
            float l = (l0 + (l1 - l0) * frac) * vol;
            float rv = (r0 + (r1 - r0) * frac) * vol;
            if (l > 1.0f) l = 1.0f; else if (l < -1.0f) l = -1.0f;
            if (rv > 1.0f) rv = 1.0f; else if (rv < -1.0f) rv = -1.0f;
            const uint32_t slot = (uint32_t)((w + pushed) & kClipRingMask) * 2u;
            clip_ring[slot + 0u] = l;
            clip_ring[slot + 1u] = rv;
            const float al = std::fabs(l), ar = std::fabs(rv);
            if (al > pk) pk = al;
            if (ar > pk) pk = ar;
            if (al > 1e-5f) ++nz;
            if (ar > 1e-5f) ++nz;
            sq += (double)l * (double)l + (double)rv * (double)rv;
            ++pushed;
            pos += step;
        }
        clip_resample_pos = (pos >= (double)in_frames) ? (pos - (double)in_frames) : pos;
        if (pushed > 0) {
            clip_write_pos.store(w + pushed, std::memory_order_release);
            clip_frames_pushed.fetch_add(pushed, std::memory_order_relaxed);
            if (nz) clip_nonzero.fetch_add(nz, std::memory_order_relaxed);
            float cur_pk = clip_peak.load(std::memory_order_relaxed);
            while (pk > cur_pk && !clip_peak.compare_exchange_weak(cur_pk, pk, std::memory_order_relaxed)) {}
            double cur_sq = clip_sum_sq.load(std::memory_order_relaxed);
            while (!clip_sum_sq.compare_exchange_weak(cur_sq, cur_sq + sq, std::memory_order_relaxed)) {}
            clip_stat_samples.fetch_add((uint64_t)pushed * 2ull, std::memory_order_relaxed);
        }
        return pushed;
    }

    void signal_event() {
        uint64_t h = event_handle.load(std::memory_order_acquire);
        if (!h) return;
        HObj* ev = acshim::handle_get(h);
        if (!ev) return;
        {
            std::lock_guard<std::mutex> lk(ev->m);
            ev->signaled = true;
        }
        ev->cv.notify_all();
    }

    static aaudio_data_callback_result_t cb_static(
        AAudioStream* s, void* ud, void* data, int32_t nframes) {
        return static_cast<WasapiBackend*>(ud)->on_audio(s, data, nframes);
    }

    aaudio_data_callback_result_t on_audio(AAudioStream*, void* data, int32_t nframes) {
        if (nframes <= 0 || !data) return AAUDIO_CALLBACK_RESULT_CONTINUE;
        const uint32_t ch = (uint32_t)channels;
        uint64_t r = read_pos.load(std::memory_order_relaxed);
        const uint64_t w = write_pos.load(std::memory_order_acquire);
        const uint64_t avail = (w >= r) ? (w - r) : 0ull;
        const uint32_t take = (uint32_t)std::min<uint64_t>(avail, (uint64_t)nframes);
        const uint32_t pad = (uint32_t)nframes - take;
        if (pad > 0) underruns.fetch_add(1, std::memory_order_relaxed);

        uint64_t cr = clip_read_pos.load(std::memory_order_relaxed);
        const uint64_t cw = clip_write_pos.load(std::memory_order_acquire);
        const uint64_t c_avail = (cw >= cr) ? (cw - cr) : 0ull;
        const uint32_t c_take = (uint32_t)std::min<uint64_t>(c_avail, (uint64_t)nframes);

        if (hw_fmt == AAUDIO_FORMAT_PCM_I16) {
            int16_t* dst = static_cast<int16_t*>(data);
            for (uint32_t f = 0; f < (uint32_t)nframes; ++f) {
                const uint32_t slot = (uint32_t)((r + f) & kRingMask) * ch;
                const uint32_t cslot = (uint32_t)((cr + f) & kClipRingMask) * 2u;
                for (uint32_t c = 0; c < ch; ++c) {
                    float v = (f < take) ? ring[slot + c] : 0.0f;
                    if (f < c_take) v += clip_ring[cslot + (c < 2u ? c : 0u)];
                    if (v > 1.0f) v = 1.0f;
                    else if (v < -1.0f) v = -1.0f;
                    dst[f * ch + c] = (int16_t)(v * 32767.0f);
                }
            }
        } else {
            float* dst = static_cast<float*>(data);
            for (uint32_t f = 0; f < take; ++f) {
                const uint32_t slot = (uint32_t)((r + f) & kRingMask) * ch;
                std::memcpy(dst + f * ch, &ring[slot], ch * sizeof(float));
            }
            if (pad > 0) std::memset(dst + take * ch, 0, (size_t)pad * ch * sizeof(float));
            if (c_take > 0) {
                for (uint32_t f = 0; f < c_take; ++f) {
                    const uint32_t cslot = (uint32_t)((cr + f) & kClipRingMask) * 2u;
                    for (uint32_t c = 0; c < ch; ++c) {
                        float v = dst[f * ch + c] + clip_ring[cslot + (c < 2u ? c : 0u)];
                        if (v > 1.0f) v = 1.0f;
                        else if (v < -1.0f) v = -1.0f;
                        dst[f * ch + c] = v;
                    }
                }
            }
        }
        if (c_take > 0) {
            clip_read_pos.store(cr + c_take, std::memory_order_release);
        }

        const uint64_t new_r = r + take;
        read_pos.store(new_r, std::memory_order_release);
        frames_played.fetch_add(take, std::memory_order_relaxed);
        const uint64_t cb = callbacks.fetch_add(1, std::memory_order_relaxed) + 1;

        const uint64_t remaining = (w >= new_r) ? (w - new_r) : 0ull;
        if (remaining <= kClientBufferFrames / 2u) signal_event();

        if (cb == 1 || cb == 50 || (cb % 200) == 0) {
            float pk = std::max(peak.load(std::memory_order_relaxed),
                                clip_peak.load(std::memory_order_relaxed));
            double rms = 0.0;
            double total_sq = clip_sum_sq.load(std::memory_order_relaxed);
            uint64_t total_n = clip_stat_samples.load(std::memory_order_relaxed);
            {
                std::unique_lock<std::mutex> lk(stat_mtx, std::try_to_lock);
                if (lk.owns_lock()) {
                    total_sq += sum_sq;
                    total_n += stat_samples;
                }
            }
            if (total_n > 0) rms = std::sqrt(total_sq / (double)total_n);
            const uint64_t total_nz = nonzero_samples.load(std::memory_order_relaxed) +
                                      clip_nonzero.load(std::memory_order_relaxed);
            WLOG("[REAL] AAudio health: sr=%d ch=%d fmt=%d cb=%llu wr=%llu pl=%llu ur=%llu pad=%llu peak=%.4f rms=%.5f nz=%llu clipPush=%llu",
                 sample_rate, channels, (int)hw_fmt,
                 (unsigned long long)cb,
                 (unsigned long long)frames_written.load(std::memory_order_relaxed),
                 (unsigned long long)frames_played.load(std::memory_order_relaxed),
                 (unsigned long long)underruns.load(std::memory_order_relaxed),
                 (unsigned long long)remaining,
                 pk, rms,
                 (unsigned long long)total_nz,
                 (unsigned long long)clip_frames_pushed.load(std::memory_order_relaxed));
        }
        return AAUDIO_CALLBACK_RESULT_CONTINUE;
    }

    HRESULT open(uint32_t req_sr, uint32_t req_ch, uint16_t bits, bool is_float) {
        std::lock_guard<std::mutex> lk(init_mtx);
        if (initialized && stream) return S_OK;
        if (req_sr < 8000u || req_sr > 192000u) req_sr = kDefaultSampleRate;
        if (req_ch < 1u || req_ch > 8u) req_ch = kDefaultChannels;
        guest_bits = bits;
        guest_float = is_float;

        AAudioStreamBuilder* b = nullptr;
        aaudio_result_t r = AAudio_createStreamBuilder(&b);
        if (r != AAUDIO_OK || !b) {
            WWARN("WASAPI AAudio_createStreamBuilder failed: %d", (int)r);
            return (HRESULT)0x80004005u;
        }
        AAudioStreamBuilder_setDeviceId(b, AAUDIO_UNSPECIFIED);
        AAudioStreamBuilder_setDirection(b, AAUDIO_DIRECTION_OUTPUT);
        AAudioStreamBuilder_setSharingMode(b, AAUDIO_SHARING_MODE_SHARED);
        AAudioStreamBuilder_setFormat(b, AAUDIO_FORMAT_PCM_FLOAT);
        AAudioStreamBuilder_setSampleRate(b, (int32_t)req_sr);
        AAudioStreamBuilder_setChannelCount(b, (int32_t)req_ch);
        AAudioStreamBuilder_setBufferCapacityInFrames(b, (int32_t)kClientBufferFrames);
        AAudioStreamBuilder_setPerformanceMode(b, AAUDIO_PERFORMANCE_MODE_LOW_LATENCY);
        AAudioStreamBuilder_setDataCallback(b, cb_static, this);

        r = AAudioStreamBuilder_openStream(b, &stream);
        AAudioStreamBuilder_delete(b);
        if (r != AAUDIO_OK || !stream) {
            WWARN("WASAPI AAudioStreamBuilder_openStream failed: %d (req %uHz %uch)", (int)r, req_sr, req_ch);
            stream = nullptr;
            return (HRESULT)0x80004005u;
        }
        hw_fmt = AAudioStream_getFormat(stream);
        sample_rate = AAudioStream_getSampleRate(stream);
        channels = AAudioStream_getChannelCount(stream);
        buf_cap = AAudioStream_getBufferCapacityInFrames(stream);
        burst = AAudioStream_getFramesPerBurst(stream);
        if (channels < 1) channels = (int32_t)kDefaultChannels;
        ring.assign((size_t)kRingFrames * (size_t)channels, 0.0f);
        staging.assign((size_t)kClientBufferFrames * (size_t)channels * 4u, 0u);
        write_pos.store(0);
        read_pos.store(0);
        initialized = true;
        WLOG("[REAL] WASAPI->AAudio opened: req=%uHz/%uch/%ub%s actual=%dHz/%dch fmt=%d(%s) sharing=SHARED cap=%d burst=%d",
             req_sr, req_ch, (unsigned)bits, is_float ? "f" : "i",
             sample_rate, channels, (int)hw_fmt,
             hw_fmt == AAUDIO_FORMAT_PCM_I16 ? "I16" : "F32", buf_cap, burst);
        return S_OK;
    }

    HRESULT start() {
        std::lock_guard<std::mutex> lk(init_mtx);
        if (!stream) return (HRESULT)0x80004005u;
        aaudio_result_t r = AAudioStream_requestStart(stream);
        if (r != AAUDIO_OK) {
            WWARN("WASAPI AAudioStream_requestStart failed: %d", (int)r);
            return (HRESULT)0x80004005u;
        }
        started.store(true);
        signal_event();
        WLOG("[REAL] WASAPI->AAudio started");
        return S_OK;
    }

    HRESULT stop() {
        std::lock_guard<std::mutex> lk(init_mtx);
        started.store(false);
        if (stream) AAudioStream_requestPause(stream);
        return S_OK;
    }

    HRESULT reset() {
        std::lock_guard<std::mutex> lk(init_mtx);
        read_pos.store(write_pos.load(std::memory_order_relaxed));
        return S_OK;
    }
};

static WasapiBackend g_wasapi;
static GuestObj g_enum_obj{};
static GuestObj g_coll_obj{};
static GuestObj g_dev_obj{};
static GuestObj g_client_obj{};
static GuestObj g_render_obj{};
static uint64_t g_enum_vtbl[8]{};
static uint64_t g_coll_vtbl[5]{};
static uint64_t g_dev_vtbl[7]{};
static uint64_t g_client_vtbl[15]{};
static uint64_t g_render_vtbl[5]{};
static std::once_flag g_vtbl_once;

static void w_addref(ac::CPUContext& c) { c.rax = 2; }
static void w_release(ac::CPUContext& c) { c.rax = 1; }
static void w_ok_stub(ac::CPUContext& c) { c.rax = S_OK; }

static void w_log_qi_miss(const char* who, const GUID* iid) {
    char buf[40]{};
    fmt_guid(iid, buf);
    WWARN("[STUB] WASAPI %s::QueryInterface unsupported iid={%s}", who, buf);
}

static void w_enum_qi(ac::CPUContext& c) {
    const GUID* iid = reinterpret_cast<const GUID*>(c.rdx ? xlate(c.rdx) : 0);
    if (!c.r8) { c.rax = (uint32_t)E_POINTER; return; }
    if (iid && (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IMMDeviceEnumerator))) {
        s64(c.r8, (uint64_t)&g_enum_obj);
        c.rax = S_OK;
        return;
    }
    s64(c.r8, 0);
    w_log_qi_miss("IMMDeviceEnumerator", iid);
    c.rax = (uint32_t)E_NOINTERFACE;
}

static void w_enum_endpoints(ac::CPUContext& c) {
    // EnumAudioEndpoints(this, dataFlow, dwStateMask, ppDevices)
    const uint32_t flow = (uint32_t)c.rdx;
    if (!c.r9) { c.rax = (uint32_t)E_POINTER; return; }
    if (flow == 1u) { // eCapture -> empty not needed, return single dummy? Better E_FAIL? Actually return collection with 0 if capture, 1 if render/all.
        s64(c.r9, (uint64_t)&g_coll_obj);
        c.rax = S_OK;
        return;
    }
    s64(c.r9, (uint64_t)&g_coll_obj);
    c.rax = S_OK;
}

static void w_enum_default_endpoint(ac::CPUContext& c) {
    // GetDefaultAudioEndpoint(this, dataFlow, role, ppEndpoint)
    const uint32_t flow = (uint32_t)c.rdx;
    if (!c.r9) { c.rax = (uint32_t)E_POINTER; return; }
    if (flow == 1u) { s64(c.r9, 0); c.rax = 0x80070490u; return; } // E_NOTFOUND for capture
    s64(c.r9, (uint64_t)&g_dev_obj);
    c.rax = S_OK;
}

static void w_enum_get_device(ac::CPUContext& c) {
    if (!c.r8) { c.rax = (uint32_t)E_POINTER; return; }
    s64(c.r8, (uint64_t)&g_dev_obj);
    c.rax = S_OK;
}

static void w_coll_qi(ac::CPUContext& c) {
    const GUID* iid = reinterpret_cast<const GUID*>(c.rdx ? xlate(c.rdx) : 0);
    if (!c.r8) { c.rax = (uint32_t)E_POINTER; return; }
    if (iid && (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IMMDeviceCollection))) {
        s64(c.r8, (uint64_t)&g_coll_obj);
        c.rax = S_OK;
        return;
    }
    s64(c.r8, 0);
    w_log_qi_miss("IMMDeviceCollection", iid);
    c.rax = (uint32_t)E_NOINTERFACE;
}

static void w_coll_get_count(ac::CPUContext& c) {
    if (!c.rdx) { c.rax = (uint32_t)E_POINTER; return; }
    s32(c.rdx, 1u);
    c.rax = S_OK;
}

static void w_coll_item(ac::CPUContext& c) {
    if (!c.r8) { c.rax = (uint32_t)E_POINTER; return; }
    if ((uint32_t)c.rdx != 0u) { s64(c.r8, 0); c.rax = (uint32_t)E_INVALIDARG; return; }
    s64(c.r8, (uint64_t)&g_dev_obj);
    c.rax = S_OK;
}

static void w_dev_qi(ac::CPUContext& c) {
    const GUID* iid = reinterpret_cast<const GUID*>(c.rdx ? xlate(c.rdx) : 0);
    if (!c.r8) { c.rax = (uint32_t)E_POINTER; return; }
    if (iid && (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IMMDevice))) {
        s64(c.r8, (uint64_t)&g_dev_obj);
        c.rax = S_OK;
        return;
    }
    s64(c.r8, 0);
    w_log_qi_miss("IMMDevice", iid);
    c.rax = (uint32_t)E_NOINTERFACE;
}

static void w_dev_activate(ac::CPUContext& c) {
    // Activate(this, iid, dwClsCtx, pActivationParams, ppInterface)
    const GUID* iid = reinterpret_cast<const GUID*>(c.rdx ? xlate(c.rdx) : 0);
    const uint64_t ppv = host_arg(c, 4);
    if (!ppv) { c.rax = (uint32_t)E_POINTER; return; }
    if (iid && IsEqualGUID(iid, &kIID_IAudioClient)) {
        s64(ppv, (uint64_t)&g_client_obj);
        c.rax = S_OK;
        return;
    }
    s64(ppv, 0);
    w_log_qi_miss("IMMDevice::Activate", iid);
    c.rax = (uint32_t)E_NOINTERFACE;
}

static void w_dev_open_prop_store(ac::CPUContext& c) {
    if (c.r8) s64(c.r8, 0);
    WWARN("[STUB] WASAPI IMMDevice::OpenPropertyStore returning E_FAIL");
    c.rax = 0x80004005u;
}

static void w_dev_get_id(ac::CPUContext& c) {
    if (!c.rdx) { c.rax = (uint32_t)E_POINTER; return; }
    static const char16_t kId[] = u"{0.0.0.00000000}.{ac-aaudio-0}";
    void* p = std::malloc(sizeof(kId));
    if (!p) { s64(c.rdx, 0); c.rax = 0x8007000Eu; return; }
    std::memcpy(p, kId, sizeof(kId));
    s64(c.rdx, (uint64_t)p);
    c.rax = S_OK;
}

static void w_dev_get_state(ac::CPUContext& c) {
    if (!c.rdx) { c.rax = (uint32_t)E_POINTER; return; }
    s32(c.rdx, 1u); // DEVICE_STATE_ACTIVE
    c.rax = S_OK;
}

static void w_client_qi(ac::CPUContext& c) {
    const GUID* iid = reinterpret_cast<const GUID*>(c.rdx ? xlate(c.rdx) : 0);
    if (!c.r8) { c.rax = (uint32_t)E_POINTER; return; }
    if (iid && (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IAudioClient))) {
        s64(c.r8, (uint64_t)&g_client_obj);
        c.rax = S_OK;
        return;
    }
    s64(c.r8, 0);
    w_log_qi_miss("IAudioClient", iid);
    c.rax = (uint32_t)E_NOINTERFACE;
}

static void w_client_init(ac::CPUContext& c) {
    // Initialize(this, ShareMode, StreamFlags, hnsBufferDuration, hnsPeriodicity, pFormat, AudioSessionGuid)
    const uint32_t flags = (uint32_t)c.r8;
    const uint64_t pfmt_va = host_arg(c, 5);
    uint32_t sr = kDefaultSampleRate, ch = kDefaultChannels;
    uint16_t bits = 32;
    bool is_float = true;
    if (pfmt_va) {
        const auto* wf = reinterpret_cast<const WAVEFORMATEX*>(xlate(pfmt_va));
        if (wf->nSamplesPerSec) sr = wf->nSamplesPerSec;
        if (wf->nChannels) ch = wf->nChannels;
        if (wf->wBitsPerSample) bits = wf->wBitsPerSample;
        if (wf->wFormatTag == 1u) {
            is_float = false;
        } else if (wf->wFormatTag == 3u) {
            is_float = true;
        } else if (wf->wFormatTag == 0xFFFEu && wf->cbSize >= 22u) {
            const auto* sub = reinterpret_cast<const GUID*>(reinterpret_cast<const uint8_t*>(wf) + 24);
            is_float = IsEqualGUID(sub, &kSubFormat_IEEEFloat);
        }
    }
    WLOG("[REAL] WASAPI IAudioClient::Initialize(mode=%u flags=0x%x dur=%llu sr=%u ch=%u bits=%u float=%d)",
         (uint32_t)c.rdx, flags, (unsigned long long)c.r9, sr, ch, (unsigned)bits, (int)is_float);
    c.rax = (uint32_t)g_wasapi.open(sr, ch, bits, is_float);
}

static void w_client_get_buf_size(ac::CPUContext& c) {
    if (!c.rdx) { c.rax = (uint32_t)E_POINTER; return; }
    s32(c.rdx, kClientBufferFrames);
    c.rax = S_OK;
}

static void w_client_get_latency(ac::CPUContext& c) {
    if (!c.rdx) { c.rax = (uint32_t)E_POINTER; return; }
    s64(c.rdx, 100000ull); // 10 ms in 100ns units
    c.rax = S_OK;
}

static void w_client_get_padding(ac::CPUContext& c) {
    if (!c.rdx) { c.rax = (uint32_t)E_POINTER; return; }
    const uint64_t w = g_wasapi.write_pos.load(std::memory_order_relaxed);
    const uint64_t r = g_wasapi.read_pos.load(std::memory_order_acquire);
    uint64_t pad = (w >= r) ? (w - r) : 0ull;
    if (pad > kClientBufferFrames) pad = kClientBufferFrames;
    s32(c.rdx, (uint32_t)pad);
    c.rax = S_OK;
}

static void w_client_is_fmt_supported(ac::CPUContext& c) {
    if (c.r9) s64(c.r9, 0);
    c.rax = S_OK;
}

static void w_client_get_mix_fmt(ac::CPUContext& c) {
    if (!c.rdx) { c.rax = (uint32_t)E_POINTER; return; }
    // 40-byte WAVEFORMATEXTENSIBLE (48kHz, 2ch, float32) allocated with malloc for CoTaskMemFree.
    uint8_t* p = static_cast<uint8_t*>(std::calloc(1, 40));
    if (!p) { s64(c.rdx, 0); c.rax = 0x8007000Eu; return; }
    const uint16_t tag = 0xFFFEu, ch = kDefaultChannels, bits = 32, cb = 22, valid = 32;
    const uint32_t sr = kDefaultSampleRate, avg = sr * ch * 4u, mask = 3u;
    const uint16_t align = ch * 4u;
    std::memcpy(p + 0x00, &tag, 2);
    std::memcpy(p + 0x02, &ch, 2);
    std::memcpy(p + 0x04, &sr, 4);
    std::memcpy(p + 0x08, &avg, 4);
    std::memcpy(p + 0x0C, &align, 2);
    std::memcpy(p + 0x0E, &bits, 2);
    std::memcpy(p + 0x10, &cb, 2);
    std::memcpy(p + 0x12, &valid, 2);
    std::memcpy(p + 0x14, &mask, 4);
    std::memcpy(p + 0x18, &kSubFormat_IEEEFloat, 16);
    s64(c.rdx, (uint64_t)p);
    c.rax = S_OK;
}

static void w_client_get_period(ac::CPUContext& c) {
    if (c.rdx) s64(c.rdx, 100000ull); // 10 ms default
    if (c.r8)  s64(c.r8,  30000ull);  // 3 ms minimum
    c.rax = S_OK;
}

static void w_client_start(ac::CPUContext& c) { c.rax = (uint32_t)g_wasapi.start(); }
static void w_client_stop(ac::CPUContext& c)  { c.rax = (uint32_t)g_wasapi.stop(); }
static void w_client_reset(ac::CPUContext& c) { c.rax = (uint32_t)g_wasapi.reset(); }
static void w_client_set_event(ac::CPUContext& c) {
    g_wasapi.event_handle.store(c.rdx, std::memory_order_release);
    WLOG("[REAL] WASAPI IAudioClient::SetEventHandle(h=0x%llx)", (unsigned long long)c.rdx);
    c.rax = S_OK;
}

static void w_client_get_service(ac::CPUContext& c) {
    const GUID* iid = reinterpret_cast<const GUID*>(c.rdx ? xlate(c.rdx) : 0);
    if (!c.r8) { c.rax = (uint32_t)E_POINTER; return; }
    if (iid && IsEqualGUID(iid, &kIID_IAudioRenderClient)) {
        s64(c.r8, (uint64_t)&g_render_obj);
        c.rax = S_OK;
        return;
    }
    s64(c.r8, 0);
    w_log_qi_miss("IAudioClient::GetService", iid);
    c.rax = (uint32_t)E_NOINTERFACE;
}

static void w_render_qi(ac::CPUContext& c) {
    const GUID* iid = reinterpret_cast<const GUID*>(c.rdx ? xlate(c.rdx) : 0);
    if (!c.r8) { c.rax = (uint32_t)E_POINTER; return; }
    if (iid && (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IAudioRenderClient))) {
        s64(c.r8, (uint64_t)&g_render_obj);
        c.rax = S_OK;
        return;
    }
    s64(c.r8, 0);
    w_log_qi_miss("IAudioRenderClient", iid);
    c.rax = (uint32_t)E_NOINTERFACE;
}

static void w_render_get_buffer(ac::CPUContext& c) {
    const uint32_t nframes = (uint32_t)c.rdx;
    if (!c.r8) { c.rax = (uint32_t)E_POINTER; return; }
    const uint32_t ch = (uint32_t)g_wasapi.channels;
    const uint32_t sample_bytes = (g_wasapi.guest_bits == 16) ? 2u : 4u;
    const size_t need = (size_t)nframes * ch * sample_bytes;
    if (nframes > kClientBufferFrames || !g_wasapi.initialized) {
        s64(c.r8, 0);
        c.rax = 0x88890006u; // AUDCLNT_E_BUFFER_TOO_LARGE
        return;
    }
    if (g_wasapi.staging.size() < need) g_wasapi.staging.resize(need, 0u);
    g_wasapi.pending_frames = nframes;
    s64(c.r8, (uint64_t)g_wasapi.staging.data());
    c.rax = S_OK;
}

static void w_render_release_buffer(ac::CPUContext& c) {
    const uint32_t nframes = (uint32_t)c.rdx;
    const uint32_t dw_flags = (uint32_t)c.r8;
    const bool silent = (dw_flags & 2u) != 0; // AUDCLNT_BUFFERFLAGS_SILENT
    if (nframes > 0 && g_wasapi.initialized) {
        const uint32_t ch = (uint32_t)g_wasapi.channels;
        uint64_t w = g_wasapi.write_pos.load(std::memory_order_relaxed);
        const uint64_t r = g_wasapi.read_pos.load(std::memory_order_acquire);
        const uint64_t space = (w >= r && kRingFrames > (w - r)) ? (kRingFrames - (w - r)) : 0ull;
        const uint32_t put = (uint32_t)std::min<uint64_t>(space, nframes);
        float pk = g_wasapi.peak.load(std::memory_order_relaxed);
        double local_sq = 0.0;
        uint64_t local_nz = 0;

        for (uint32_t f = 0; f < put; ++f) {
            const uint32_t slot = (uint32_t)((w + f) & kRingMask) * ch;
            for (uint32_t k = 0; k < ch; ++k) {
                float v = 0.0f;
                if (!silent) {
                    if (g_wasapi.guest_float && g_wasapi.guest_bits == 32) {
                        std::memcpy(&v, g_wasapi.staging.data() + ((size_t)f * ch + k) * 4u, 4);
                    } else if (!g_wasapi.guest_float && g_wasapi.guest_bits == 16) {
                        int16_t s = 0;
                        std::memcpy(&s, g_wasapi.staging.data() + ((size_t)f * ch + k) * 2u, 2);
                        v = (float)s / 32768.0f;
                    }
                }
                g_wasapi.ring[slot + k] = v;
                const float av = std::fabs(v);
                if (av > pk) pk = av;
                if (av > 1e-6f) ++local_nz;
                local_sq += (double)v * (double)v;
            }
        }
        g_wasapi.write_pos.store(w + put, std::memory_order_release);
        g_wasapi.frames_written.fetch_add(put, std::memory_order_relaxed);
        if (local_nz) g_wasapi.nonzero_samples.fetch_add(local_nz, std::memory_order_relaxed);
        if (pk > g_wasapi.peak.load(std::memory_order_relaxed)) g_wasapi.peak.store(pk, std::memory_order_relaxed);
        if (put > 0) {
            std::lock_guard<std::mutex> lk(g_wasapi.stat_mtx);
            g_wasapi.sum_sq += local_sq;
            g_wasapi.stat_samples += (uint64_t)put * ch;
        }
    }
    g_wasapi.pending_frames = 0;
    c.rax = S_OK;
}

static void init_vtables() {
    std::call_once(g_vtbl_once, [] {
        g_enum_vtbl[0] = host_stub(w_enum_qi);
        g_enum_vtbl[1] = host_stub(w_addref);
        g_enum_vtbl[2] = host_stub(w_release);
        g_enum_vtbl[3] = host_stub(w_enum_endpoints);
        g_enum_vtbl[4] = host_stub(w_enum_default_endpoint);
        g_enum_vtbl[5] = host_stub(w_enum_get_device);
        g_enum_vtbl[6] = host_stub(w_ok_stub); // [STUB] RegisterEndpointNotificationCallback
        g_enum_vtbl[7] = host_stub(w_ok_stub); // [STUB] UnregisterEndpointNotificationCallback

        g_coll_vtbl[0] = host_stub(w_coll_qi);
        g_coll_vtbl[1] = host_stub(w_addref);
        g_coll_vtbl[2] = host_stub(w_release);
        g_coll_vtbl[3] = host_stub(w_coll_get_count);
        g_coll_vtbl[4] = host_stub(w_coll_item);

        g_dev_vtbl[0] = host_stub(w_dev_qi);
        g_dev_vtbl[1] = host_stub(w_addref);
        g_dev_vtbl[2] = host_stub(w_release);
        g_dev_vtbl[3] = host_stub(w_dev_activate);
        g_dev_vtbl[4] = host_stub(w_dev_open_prop_store);
        g_dev_vtbl[5] = host_stub(w_dev_get_id);
        g_dev_vtbl[6] = host_stub(w_dev_get_state);

        g_client_vtbl[0] = host_stub(w_client_qi);
        g_client_vtbl[1] = host_stub(w_addref);
        g_client_vtbl[2] = host_stub(w_release);
        g_client_vtbl[3] = host_stub(w_client_init);
        g_client_vtbl[4] = host_stub(w_client_get_buf_size);
        g_client_vtbl[5] = host_stub(w_client_get_latency);
        g_client_vtbl[6] = host_stub(w_client_get_padding);
        g_client_vtbl[7] = host_stub(w_client_is_fmt_supported);
        g_client_vtbl[8] = host_stub(w_client_get_mix_fmt);
        g_client_vtbl[9] = host_stub(w_client_get_period);
        g_client_vtbl[10] = host_stub(w_client_start);
        g_client_vtbl[11] = host_stub(w_client_stop);
        g_client_vtbl[12] = host_stub(w_client_reset);
        g_client_vtbl[13] = host_stub(w_client_set_event);
        g_client_vtbl[14] = host_stub(w_client_get_service);

        g_render_vtbl[0] = host_stub(w_render_qi);
        g_render_vtbl[1] = host_stub(w_addref);
        g_render_vtbl[2] = host_stub(w_release);
        g_render_vtbl[3] = host_stub(w_render_get_buffer);
        g_render_vtbl[4] = host_stub(w_render_release_buffer);

        g_enum_obj = {g_enum_vtbl, 1};
        g_coll_obj = {g_coll_vtbl, 2};
        g_dev_obj = {g_dev_vtbl, 3};
        g_client_obj = {g_client_vtbl, 4};
        g_render_obj = {g_render_vtbl, 5};
    });
}

} // namespace wasapi

extern "C" {

void ac_aaudio_clip_clear() {
    wasapi::g_wasapi.clip_clear();
}

uint32_t ac_aaudio_sample_rate() {
    return (wasapi::g_wasapi.sample_rate >= 8000) ? (uint32_t)wasapi::g_wasapi.sample_rate : 48000u;
}

uint64_t ac_aaudio_clip_queued_frames() {
    return wasapi::g_wasapi.clip_queued();
}

size_t ac_aaudio_clip_push_f32(const float* interleaved_lr, size_t frames,
                               uint32_t src_sr, uint32_t src_ch, float vol) {
    return wasapi::g_wasapi.clip_push_f32(interleaved_lr, frames, src_sr, src_ch, vol);
}

bool is_wasapi_clsid(const void* clsid) {
    if (!clsid) return false;
    return IsEqualGUID(static_cast<const GUID*>(clsid), &wasapi::kCLSID_MMDeviceEnumerator);
}

HRESULT wasapi_cocreate(const void* clsid, const void* iid, uint64_t* ppv) {
    if (!ppv) return E_POINTER;
    *ppv = 0;
    if (!is_wasapi_clsid(clsid)) return CLASS_E_CLASSNOTAVAILABLE;
    wasapi::init_vtables();
    const GUID* riid = static_cast<const GUID*>(iid);
    if (riid && (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &wasapi::kIID_IMMDeviceEnumerator))) {
        *ppv = reinterpret_cast<uint64_t>(&wasapi::g_enum_obj);
        __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                            "[REAL] CoCreateInstance(CLSID_MMDeviceEnumerator) -> WASAPI/AAudio shim");
        return S_OK;
    }
    wasapi::w_log_qi_miss("CoCreateInstance(MMDeviceEnumerator)", riid);
    return E_NOINTERFACE;
}

} // extern "C"

} // extern "C"

} // namespace acshim