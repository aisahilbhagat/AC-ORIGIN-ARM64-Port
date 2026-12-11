// Phase 3 — XAudio2 COM Interception with AAudio Backend (Minimal Implementation)
// Intercepts XAudio2 CLSIDs in CoCreateInstance, returns stub COM objects.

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

// Minimal COM object base
struct ComBase {
    std::atomic<uint32_t> ref_count{1};
    virtual ~ComBase() = default;
    virtual HRESULT QueryInterface(const GUID* riid, void** ppv) = 0;
    virtual ULONG AddRef() { return ++ref_count; }
    virtual ULONG Release() { uint32_t r = --ref_count; if (r == 0) delete this; return r; }
};

// Minimal IXAudio2 implementation
struct XAudio2Impl : ComBase {
    HRESULT QueryInterface(const GUID* riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IXAudio2)) {
            *ppv = this;
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT CreateMasteringVoice(void** ppVoice, uint32_t channels, uint32_t sample_rate,
                                 uint32_t flags, void* device_id, void* send_list) {
        (void)flags; (void)device_id; (void)send_list;
        if (!ppVoice) return E_INVALIDARG;
        if (!channels) channels = 2;
        if (!sample_rate) sample_rate = 48000;
        // Return a dummy mastering voice pointer
        *ppVoice = this; // Reuse for simplicity
        return S_OK;
    }
    HRESULT CreateSourceVoice(void** ppVoice, const void* format, uint32_t flags,
                              float max_freq, void* callback, void* context, void* send_list) {
        (void)flags; (void)max_freq; (void)callback; (void)context; (void)send_list;
        if (!ppVoice || !format) return E_INVALIDARG;
        *ppVoice = this; // Reuse for simplicity
        return S_OK;
    }
    HRESULT StartEngine() { return S_OK; }
    HRESULT StopEngine() { return S_OK; }
    HRESULT CommitChanges(uint32_t op_set) { (void)op_set; return S_OK; }
    HRESULT GetPerformanceData(void* data) { (void)data; return S_OK; }
    HRESULT SetDebugConfiguration(void* config, void* reserved) { (void)config; (void)reserved; return S_OK; }
};

// Factory function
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

    XAudio2Impl* impl = new XAudio2Impl();
    HRESULT hr = impl->QueryInterface(iid, ppv);
    impl->Release(); // Release our initial ref
    return hr;
}

// C ABI exports
extern "C" {

bool is_xaudio2_clsid(const void* clsid) {
    return is_xaudio2_clsid_impl(static_cast<const GUID*>(clsid));
}

HRESULT xaudio2_cocreate(const void* clsid, const void* iid, void** ppv) {
    return xaudio2_cocreate_impl(static_cast<const GUID*>(clsid), static_cast<const GUID*>(iid), ppv);
}

} // extern "C"

namespace acshim {

// AAudio Engine for actual audio output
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

    void set_master_volume(float volume) {
        m_master_volume = volume;
    }

private:
    static aaudio_data_callback_result_t data_callback_static(AAudioStream* stream,
                                                               void* userData,
                                                               void* audioData,
                                                               int32_t numFrames) {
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

} // namespace acshim