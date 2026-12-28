// Phase 3 — Oodle Decompression Bridge (postlift53)
// Single-TU wrapper around vendored zao/ooz (GPL-3.0-or-later) + Lzb16_DecodeQuantum
// (MIT, from oozextract). See ooz/THIRD_PARTY_NOTICE.md for exact provenance & license.

#include "ooz/stdafx.h"
#include "ooz/lzna.cpp"
#include "ooz/bitknit.cpp"
#include "ooz/kraken.cpp"

#include "host_internal.hpp"
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <vector>
#include <memory>
#include <mutex>
#include <android/log.h>

namespace {

constexpr size_t kOozSafeSpace = 64u;
constexpr size_t kMaxWindowPrefix = 16u * 1024u * 1024u;

static std::atomic<uint64_t> g_oodle_ok{0};
static std::atomic<uint64_t> g_oodle_fail{0};
// postlift187: temporary Oodle CPU-time counters (removed cleanly in postlift189).
static std::atomic<uint64_t> g_prof_oodle_calls{0};
static std::atomic<uint64_t> g_prof_oodle_us{0};
static std::atomic<uint64_t> g_prof_oodle_bytes{0};

struct StreamDecoder {
    KrakenDecoder* dec = nullptr;
    std::vector<uint8_t> in_buf;
    std::vector<uint8_t> hist;
    size_t hist_pos = 0;
    ~StreamDecoder() { if (dec) Kraken_Destroy(dec); }
};

static std::mutex g_decoder_mutex;
static std::vector<std::unique_ptr<StreamDecoder>> g_decoders;

} // namespace

extern "C" {

void ac_oodle_prof_get(uint64_t* calls, uint64_t* us, uint64_t* bytes_out) {
    if (calls) *calls = g_prof_oodle_calls.load(std::memory_order_relaxed);
    if (us) *us = g_prof_oodle_us.load(std::memory_order_relaxed);
    if (bytes_out) *bytes_out = g_prof_oodle_bytes.load(std::memory_order_relaxed);
}

// Exact Win64 oo2core_4_win64.dll!OodleLZ_Decompress signature (14 args).
// Returns rawLen on success, 0 on failure (OO_SINTa).
size_t OodleLZ_Decompress(
    const void* compBuf, size_t compBufSize,
    void* rawBuf, size_t rawLen,
    int fuzzSafe, int checkCRC, int verbosity,
    void* decBufBase, size_t decBufSize,
    void* fpCallback, void* callbackUserData,
    void* decoderMemory, size_t decoderMemorySize,
    int threadPhase)
{
    (void)fuzzSafe; (void)checkCRC; (void)verbosity;
    (void)fpCallback; (void)callbackUserData;
    (void)decoderMemory; (void)decoderMemorySize;
    (void)threadPhase;

    if (!compBuf || !rawBuf || compBufSize == 0) return 0;
    if (rawLen == 0) return 0;

    const uint8_t* src = static_cast<const uint8_t*>(compBuf);
    uint8_t* dst = static_cast<uint8_t*>(rawBuf);

    // Handle optional sliding-window dictionary base (decBufBase < rawBuf).
    size_t prefix = 0;
    if (decBufBase && decBufBase != rawBuf) {
        const uint8_t* base = static_cast<const uint8_t*>(decBufBase);
        if (dst > base) {
            const size_t diff = (size_t)(dst - base);
            if (diff <= kMaxWindowPrefix && (decBufSize == 0 || diff + rawLen <= decBufSize)) {
                prefix = diff;
            }
        }
    }

    // postlift186: reuse thread_local scratch buffers instead of per-chunk alloc/zero-fill/free.
    // Zero only the 64-byte SAFE_SPACE tail guard so ooz never overreads/overwrites past bounds.
    thread_local std::vector<uint8_t> t_src_pad;
    thread_local std::vector<uint8_t> t_dst_pad;

    const size_t src_need = compBufSize + kOozSafeSpace;
    if (t_src_pad.size() < src_need) t_src_pad.resize(src_need);
    std::memcpy(t_src_pad.data(), src, compBufSize);
    std::memset(t_src_pad.data() + compBufSize, 0, kOozSafeSpace);

    const size_t dst_need = prefix + rawLen + kOozSafeSpace;
    if (t_dst_pad.size() < dst_need) t_dst_pad.resize(dst_need);
    if (prefix > 0) {
        std::memcpy(t_dst_pad.data(), decBufBase, prefix);
    }
    std::memset(t_dst_pad.data() + prefix + rawLen, 0, kOozSafeSpace);

    const auto t0 = std::chrono::steady_clock::now();
    int dec_ret = Kraken_DecompressWindowed(t_src_pad.data(), compBufSize, t_dst_pad.data(), prefix, rawLen);
    if (dec_ret == (int)rawLen) {
        std::memcpy(dst, t_dst_pad.data() + prefix, rawLen);
        const uint64_t dt = (uint64_t)std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - t0).count();
        g_prof_oodle_calls.fetch_add(1ull, std::memory_order_relaxed);
        g_prof_oodle_us.fetch_add(dt, std::memory_order_relaxed);
        g_prof_oodle_bytes.fetch_add((uint64_t)rawLen, std::memory_order_relaxed);
        const uint64_t ok = g_oodle_ok.fetch_add(1, std::memory_order_relaxed);
        if (ok < 8 || ok == 99 || ok == 999) {
            const uint8_t b0 = compBufSize > 0 ? src[0] : 0;
            const uint8_t b1 = compBufSize > 1 ? src[1] : 0;
            uint8_t h[8] = {};
            const size_t hn = rawLen < 8 ? rawLen : 8;
            std::memcpy(h, dst, hn);
            __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                "oodle-ok #%llu comp=0x%zx raw=0x%zx pref=0x%zx -> ret=0x%d hdr=%02x%02x out=%02x%02x%02x%02x%02x%02x%02x%02x",
                (unsigned long long)ok, compBufSize, rawLen, prefix, dec_ret, b0, b1,
                h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        }
        return rawLen;
    }

    // Fallback: if prefix failed (unexpected decBufBase layout), retry standalone once? No—surface real fail cleanly.
    const uint64_t fail = g_oodle_fail.fetch_add(1, std::memory_order_relaxed);
    if (fail < 16) {
        const uint8_t b0 = compBufSize > 0 ? src[0] : 0;
        const uint8_t b1 = compBufSize > 1 ? src[1] : 0;
        __android_log_print(ANDROID_LOG_WARN, "ACOrigins",
            "oodle-fail #%llu comp=0x%zx raw=0x%zx pref=0x%zx -> ret=%d hdr=%02x%02x",
            (unsigned long long)fail, compBufSize, rawLen, prefix, dec_ret, b0, b1);
    }
    return 0;
}

void* OodleLZDecoder_Create(int compressor, int max_window_size) {
    (void)compressor;
    auto sd = std::make_unique<StreamDecoder>();
    sd->dec = Kraken_Create();
    if (!sd->dec) return nullptr;
    if (max_window_size > 0 && (size_t)max_window_size <= kMaxWindowPrefix) {
        sd->hist.resize((size_t)max_window_size + kOozSafeSpace, 0);
    }
    std::lock_guard<std::mutex> lk(g_decoder_mutex);
    for (size_t i = 0; i < g_decoders.size(); ++i) {
        if (!g_decoders[i]) {
            g_decoders[i] = std::move(sd);
            return reinterpret_cast<void*>(i + 1);
        }
    }
    g_decoders.push_back(std::move(sd));
    return reinterpret_cast<void*>(g_decoders.size());
}

int OodleLZDecoder_DecodeSome(void* decoder, const void* src_buf, size_t src_len,
                              void* dst_buf, size_t dst_len,
                              int flush, int* used_input) {
    (void)flush;
    if (!decoder || !dst_buf) return -1;
    const size_t idx = reinterpret_cast<size_t>(decoder) - 1;
    std::lock_guard<std::mutex> lk(g_decoder_mutex);
    if (idx >= g_decoders.size() || !g_decoders[idx] || !g_decoders[idx]->dec) return -1;
    StreamDecoder* sd = g_decoders[idx].get();
    if (src_buf && src_len > 0) {
        const uint8_t* s = static_cast<const uint8_t*>(src_buf);
        sd->in_buf.insert(sd->in_buf.end(), s, s + src_len);
    }
    std::vector<uint8_t> src_pad(sd->in_buf.size() + kOozSafeSpace, 0);
    if (!sd->in_buf.empty()) std::memcpy(src_pad.data(), sd->in_buf.data(), sd->in_buf.size());
    std::vector<uint8_t> dst_pad(dst_len + kOozSafeSpace, 0);
    if (!Kraken_DecodeStep(sd->dec, dst_pad.data(), 0, dst_len, src_pad.data(), sd->in_buf.size(), 0)) {
        return -2;
    }
    if (used_input) *used_input = (int)sd->dec->src_used;
    if (sd->dec->src_used > 0 && sd->dec->src_used <= sd->in_buf.size()) {
        sd->in_buf.erase(sd->in_buf.begin(), sd->in_buf.begin() + sd->dec->src_used);
    }
    if (sd->dec->dst_used > 0 && sd->dec->dst_used <= dst_len) {
        std::memcpy(dst_buf, dst_pad.data(), sd->dec->dst_used);
    }
    return (int)sd->dec->dst_used;
}

void OodleLZDecoder_Destroy(void* decoder) {
    if (!decoder) return;
    const size_t idx = reinterpret_cast<size_t>(decoder) - 1;
    std::lock_guard<std::mutex> lk(g_decoder_mutex);
    if (idx < g_decoders.size()) g_decoders[idx].reset();
}

} // extern "C"
