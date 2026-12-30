// Phase 3 — Bink Video Playback via NDK MediaCodec
// Decodes H.265 .mp4 cutscenes from <asset_root>/videos/ using NDK MediaExtractor/MediaCodec.
// Falls back to timed blank frames if video file absent during bring-up.

#include "host_internal.hpp"
#include "ac_input_bridge.h"
#include <media/NdkMediaExtractor.h>
#include <media/NdkMediaCodec.h>
#include <media/NdkMediaFormat.h>
#include <android/native_window.h>
#include <android/native_window_jni.h>
#include <android/log.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <atomic>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <queue>
#include <string>
#include <unordered_set>
#include <vector>
#include <cctype>
#include <cstring>
#include <cstdint>
#include <cstddef>

extern "C" {
void ac_aaudio_clip_clear();
uint32_t ac_aaudio_sample_rate();
uint64_t ac_aaudio_clip_queued_frames();
size_t ac_aaudio_clip_push_f32(const float* interleaved_lr, size_t frames,
                               uint32_t src_sr, uint32_t src_ch, float vol);
}

namespace acshim {

// ---------------------------------------------------------------------
// RAD Bink 2 guest-visible structs (verified against ACOrigins.exe 0x00B1A230/0x00B26D90/0x00B55200)
#pragma pack(push, 1)
struct GuestBink {
    uint32_t Width;         // +0x00
    uint32_t Height;        // +0x04
    uint32_t Frames;        // +0x08
    uint32_t FrameNum;      // +0x0C (1-based)
    uint32_t LastFrameNum;  // +0x10
    uint32_t OpenFlags;     // +0x14
    uint32_t FrameRate;     // +0x18
    uint32_t FrameRateDiv;  // +0x1C (ACOrigins 0x00B26E68 compares against 0)
    uint32_t ReadError;     // +0x20 (bit 0x10 checked at 0x00B554E6 for BT.709 matrix)
    uint8_t  pad[0x400 - 0x24];
};
struct GuestBinkPlane {
    uint64_t Buffer;        // +0x00
    uint32_t Allocate;      // +0x08
    uint32_t BufferPitch;   // +0x0C
};
struct GuestBinkFramePlaneSet {
    GuestBinkPlane YPlane;   // +0x00
    GuestBinkPlane cRPlane;  // +0x10 (V)
    GuestBinkPlane cBPlane;  // +0x20 (U)
    GuestBinkPlane APlane;   // +0x30
    GuestBinkPlane HPlane;   // +0x40
};
struct GuestBinkFrameBuffers {
    int32_t  TotalFrames;      // +0x00
    uint32_t YABufferWidth;    // +0x04
    uint32_t YABufferHeight;   // +0x08
    uint32_t cRcBBufferWidth;  // +0x0C
    uint32_t cRcBBufferHeight; // +0x10
    int32_t  FrameNum;         // +0x14 (active slot index 0..TotalFrames-1)
    GuestBinkFramePlaneSet Frames[2]; // +0x18 (stride 0x50)
};
#pragma pack(pop)
static_assert(sizeof(GuestBinkFramePlaneSet) == 0x50, "BINKFRAMEPLANESET size");
static_assert(sizeof(GuestBinkFrameBuffers) == 0xB8, "BINKFRAMEBUFFERS size");

struct RegisteredSlot {
    uint8_t* y = nullptr;
    uint8_t* cr = nullptr;
    uint8_t* cb = nullptr;
    uint32_t y_pitch = 0;
    uint32_t cr_pitch = 0;
    uint32_t cb_pitch = 0;
};

// Bink Handle (guest receives &bink->guest directly as HBINK)
struct BinkHandle {
    GuestBink guest{};
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t fps_num = 30;
    uint32_t fps_den = 1;
    uint32_t frame_count = 0;
    uint32_t current_frame = 0;
    bool playing = false;
    std::atomic<bool> paused{false};
    std::atomic<float> volume{1.0f};
    std::string clip_name;
    uint32_t pause_logs = 0;
    uint32_t eof_next_logs = 0;

    // Guest registered framebuffers (from BinkRegisterFrameBuffers)
    GuestBinkFrameBuffers* guest_fb = nullptr;
    RegisteredSlot reg_slots[2]{};
    int32_t reg_total_frames = 0;
    uint32_t fb_slot_cursor = 0;
    uint32_t delivered_frames = 0;
    uint32_t wait_logs = 0;
    uint32_t doframe_logs = 0;

    // MediaCodec video state
    AMediaExtractor* extractor = nullptr;
    AMediaFormat* video_format = nullptr;
    AMediaCodec* codec = nullptr;
    int media_fd = -1;
    ANativeWindow* surface = nullptr; // Unused (bytebuffer YUV output path)
    std::thread decoder_thread;

    // postlift197: MediaCodec AAC audio decode -> AAudio clip mixer (optional; trackless keeps [STUB:no-audio])
    AMediaExtractor* audio_extractor = nullptr;
    AMediaFormat* audio_format = nullptr;
    AMediaCodec* audio_codec = nullptr;
    int audio_fd = -1;
    std::string audio_mime;
    int32_t audio_sr = 48000;
    int32_t audio_ch = 2;
    int32_t audio_pcm_enc = 2; // ENCODING_PCM_16BIT=2, ENCODING_PCM_FLOAT=4
    bool has_audio = false;
    std::thread audio_thread;
    std::atomic<bool> audio_running{false};
    std::atomic<uint64_t> audio_frames_decoded{0};
    std::atomic<float> audio_peak{0.0f};
    std::atomic<int64_t> open_ms{0};
    std::mutex frame_mutex;
    std::condition_variable frame_cv;
    std::condition_variable consume_cv;
    std::vector<uint8_t> current_frame_data;
    std::vector<uint8_t> pending_y;
    std::vector<uint8_t> pending_u;
    std::vector<uint8_t> pending_v;
    uint32_t current_frame_size = 0;
    bool frame_ready = false;
    bool eof = false;
    bool error = false;
    std::atomic<bool> thread_running{false};
    bool eof_logged = false;
    bool out_fmt_logged = false;
    int32_t out_color_fmt = 0;
    int32_t out_stride = 0;
    int32_t out_slice_h = 0;
    int32_t out_crop_l = 0;
    int32_t out_crop_t = 0;
    int32_t out_width = 0;
    int32_t out_height = 0;
    std::string video_mime;
    int64_t duration_us = 0;

    // Fallback blank frame
    std::vector<uint8_t> blank_frame;
};

// Global Bink handles (unique_ptr keeps &bink->guest pointer stable across push_back)
static std::mutex g_bink_mutex;
static std::vector<std::unique_ptr<BinkHandle>> g_binks;
static std::unordered_set<std::string> g_bink_warned_missing; // log-once per missing/bad clip (capped at 256)

static bool should_log_missing_locked(const std::string& key) {
    if (g_bink_warned_missing.count(key)) return false;
    if (g_bink_warned_missing.size() < 256) g_bink_warned_missing.insert(key);
    return true;
}

static BinkHandle* lookup_bink_locked(uint64_t handle) {
    if (!handle) return nullptr;
    for (auto& p : g_binks) {
        if (p && reinterpret_cast<uint64_t>(&p->guest) == handle) return p.get();
    }
    return nullptr;
}

static inline uint32_t align16(uint32_t v) { return (v + 15u) & ~15u; }

static void init_guest_bink(BinkHandle* bink, uint32_t flags) {
    std::memset(&bink->guest, 0, sizeof(bink->guest));
    bink->guest.Width = bink->width;
    bink->guest.Height = bink->height;
    bink->guest.Frames = bink->frame_count > 0 ? bink->frame_count : 1u;
    bink->guest.FrameNum = 1u;
    bink->guest.LastFrameNum = 0u;
    bink->guest.OpenFlags = flags;
    bink->guest.FrameRate = bink->fps_num ? bink->fps_num : 30u;
    bink->guest.FrameRateDiv = 0u; // Skips ACOrigins 0x00B26E68 reset branch
    bink->guest.ReadError = 0x10u; // Selects BT.709 color matrix at 0x00B554E6
}

// ---------------------------------------------------------------------
// Bink Frame Format: B8G8R8A8 (32-bit) matching typical Bink output
static inline uint32_t make_rgba(uint8_t r, uint8_t g, uint8_t b, uint8_t a = 255) {
    return (uint32_t)r | ((uint32_t)g << 8) | ((uint32_t)b << 16) | ((uint32_t)a << 24);
}

// Generate blank frame (black with frame counter pattern for debugging)
static void generate_blank_frame(BinkHandle* bink) {
    bink->blank_frame.resize(bink->width * bink->height * 4);
    uint32_t* pixels = reinterpret_cast<uint32_t*>(bink->blank_frame.data());
    uint32_t frame_num = bink->current_frame;
    for (uint32_t y = 0; y < bink->height; ++y) {
        for (uint32_t x = 0; x < bink->width; ++x) {
            // Subtle pattern based on frame number
            uint8_t val = (uint8_t)((x ^ y ^ frame_num) & 0x3F);
            pixels[y * bink->width + x] = make_rgba(val, val, val);
        }
    }
}

// ---------------------------------------------------------------------
// MediaCodec Decoder Thread
static void bink_decoder_loop(BinkHandle* bink) {
    bink->thread_running = true;

    const char* mime = bink->video_mime.empty() ? "video/avc" : bink->video_mime.c_str();
    AMediaFormat* format = bink->video_format;
    bool owns_format = false;
    if (!format) {
        format = AMediaFormat_new();
        AMediaFormat_setString(format, AMEDIAFORMAT_KEY_MIME, mime);
        AMediaFormat_setInt32(format, AMEDIAFORMAT_KEY_WIDTH, bink->width);
        AMediaFormat_setInt32(format, AMEDIAFORMAT_KEY_HEIGHT, bink->height);
        owns_format = true;
    }

    auto fail_decoder = [&](const char* reason, int code, const char* detail) {
        if (bink->codec) {
            AMediaCodec_delete(bink->codec);
            bink->codec = nullptr;
        }
        {
            std::lock_guard<std::mutex> lk(bink->frame_mutex);
            bink->error = true;
            bink->eof = true;
            bink->playing = false;
            bink->frame_cv.notify_all();
        }
#if defined(__ANDROID__)
        bool do_log = false;
        {
            std::lock_guard<std::mutex> glk(g_bink_mutex);
            do_log = should_log_missing_locked(std::string("dec:") + bink->clip_name);
        }
        if (do_log) {
            __android_log_print(ANDROID_LOG_WARN, "ACOrigins",
                                "BinkDecode: %s st=%d detail=%s clip=%s [STUB:quick-eof]",
                                reason, code, detail ? detail : "", bink->clip_name.c_str());
        }
#else
        (void)reason; (void)code; (void)detail;
#endif
        bink->thread_running = false;
    };

    bink->codec = AMediaCodec_createDecoderByType(mime);
    if (!bink->codec) {
        if (owns_format) AMediaFormat_delete(format);
        fail_decoder("no decoder", -1, mime);
        return;
    }

    media_status_t status = AMediaCodec_configure(bink->codec, format, bink->surface, nullptr, 0);
    if (owns_format) AMediaFormat_delete(format);
    if (status != AMEDIA_OK) {
        fail_decoder("configure failed", (int)status, mime);
        return;
    }

    status = AMediaCodec_start(bink->codec);
    if (status != AMEDIA_OK) {
        fail_decoder("start failed", (int)status, mime);
        return;
    }
#if defined(__ANDROID__)
    __android_log_print(ANDROID_LOG_INFO, "ACOrigins", "BinkDecode: started mime=%s %ux%u [REAL:mediacodec]", mime, bink->width, bink->height);
#endif

    auto update_out_fmt = [&](AMediaFormat* ofmt) {
        if (!ofmt) return;
        int32_t cf = 0, st = 0, sh = 0, ow = 0, oh = 0;
        int32_t cl = 0, ct = 0, cr = 0, cb = 0;
        AMediaFormat_getInt32(ofmt, "color-format", &cf);
        AMediaFormat_getInt32(ofmt, "stride", &st);
        AMediaFormat_getInt32(ofmt, "slice-height", &sh);
        AMediaFormat_getInt32(ofmt, AMEDIAFORMAT_KEY_WIDTH, &ow);
        AMediaFormat_getInt32(ofmt, AMEDIAFORMAT_KEY_HEIGHT, &oh);
        AMediaFormat_getInt32(ofmt, "crop-left", &cl);
        AMediaFormat_getInt32(ofmt, "crop-top", &ct);
        AMediaFormat_getInt32(ofmt, "crop-right", &cr);
        AMediaFormat_getInt32(ofmt, "crop-bottom", &cb);
        bink->out_color_fmt = cf;
        bink->out_stride = st > 0 ? st : (ow > 0 ? ow : (int32_t)bink->width);
        bink->out_slice_h = sh > 0 ? sh : (oh > 0 ? oh : (int32_t)bink->height);
        bink->out_crop_l = cl;
        bink->out_crop_t = ct;
        bink->out_width = (cr > cl) ? (cr - cl + 1) : (ow > 0 ? ow : (int32_t)bink->width);
        bink->out_height = (cb > ct) ? (cb - ct + 1) : (oh > 0 ? oh : (int32_t)bink->height);
#if defined(__ANDROID__)
        if (!bink->out_fmt_logged) {
            bink->out_fmt_logged = true;
            __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                                "BinkDecode: out_fmt cf=0x%x stride=%d slice_h=%d raw=%dx%d crop=(%d,%d)-(%d,%d) eff=%dx%d",
                                (unsigned)cf, bink->out_stride, bink->out_slice_h, ow, oh, cl, ct, cr, cb,
                                bink->out_width, bink->out_height);
        }
#endif
    };

    // Decoder loop
    bool input_eos = false;
    while (bink->thread_running && !bink->error) {
        if (bink->paused) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            continue;
        }

        // Dequeue input buffer (only until input EOS is queued once)
        if (!input_eos) {
            ssize_t input_index = AMediaCodec_dequeueInputBuffer(bink->codec, 10000);
            if (input_index >= 0) {
                size_t buffer_size = 0;
                uint8_t* input_buffer = AMediaCodec_getInputBuffer(bink->codec, input_index, &buffer_size);
                if (input_buffer) {
                    ssize_t sample_size = AMediaExtractor_readSampleData(bink->extractor, input_buffer, buffer_size);
                    if (sample_size > 0) {
                        int64_t presentation_time = AMediaExtractor_getSampleTime(bink->extractor);
                        AMediaCodec_queueInputBuffer(bink->codec, input_index, 0, (size_t)sample_size,
                                                     presentation_time, 0);
                        AMediaExtractor_advance(bink->extractor);
                    } else {
                        AMediaCodec_queueInputBuffer(bink->codec, input_index, 0, 0, 0, AMEDIACODEC_BUFFER_FLAG_END_OF_STREAM);
                        input_eos = true;
                    }
                }
            }
        }

        // Backpressure: hold at most 1 decoded frame so MediaCodec never drains past AC Origins.
        {
            std::unique_lock<std::mutex> lk(bink->frame_mutex);
            if (bink->frame_ready && bink->thread_running) {
                bink->consume_cv.wait_for(lk, std::chrono::milliseconds(20), [&] {
                    return !bink->frame_ready || !bink->thread_running;
                });
                if (bink->frame_ready) continue;
            }
        }

        // Dequeue output buffer
        AMediaCodecBufferInfo info{};
        ssize_t output_index = AMediaCodec_dequeueOutputBuffer(bink->codec, &info, 10000);
        if (output_index >= 0) {
            if (info.flags & AMEDIACODEC_BUFFER_FLAG_END_OF_STREAM) {
                std::lock_guard<std::mutex> lk(bink->frame_mutex);
                bink->eof = true;
                bink->playing = false;
                bink->frame_cv.notify_all();
                if (!bink->eof_logged) {
                    bink->eof_logged = true;
#if defined(__ANDROID__)
                    __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                                        "BinkDecode: EOS after %u frames", bink->current_frame);
#endif
                }
                AMediaCodec_releaseOutputBuffer(bink->codec, output_index, false);
                break;
            } else if (info.size > 0) {
                if (bink->out_stride <= 0) {
                    AMediaFormat* ofmt = AMediaCodec_getOutputFormat(bink->codec);
                    if (ofmt) { update_out_fmt(ofmt); AMediaFormat_delete(ofmt); }
                }
                size_t out_buf_sz = 0;
                uint8_t* out_buf = AMediaCodec_getOutputBuffer(bink->codec, output_index, &out_buf_sz);
                if (out_buf && (size_t)info.offset + (size_t)info.size <= out_buf_sz) {
                    const uint32_t w = bink->width;
                    const uint32_t h = bink->height;
                    const uint32_t cw = (w + 1u) / 2u;
                    const uint32_t ch = (h + 1u) / 2u;
                    const uint32_t stride = (uint32_t)(bink->out_stride > 0 ? bink->out_stride : (int32_t)w);
                    const uint32_t slice_h = (uint32_t)(bink->out_slice_h > 0 ? bink->out_slice_h : (int32_t)h);
                    const uint32_t crop_l = (uint32_t)std::max(0, bink->out_crop_l);
                    const uint32_t crop_t = (uint32_t)std::max(0, bink->out_crop_t);
                    const uint8_t* base = out_buf + info.offset;
                    const size_t y_plane_sz = (size_t)stride * slice_h;
                    const size_t avail = (size_t)info.size;
                    const bool is_planar_i420 = (bink->out_color_fmt == 19); // COLOR_FormatYUV420Planar
                    if (avail >= y_plane_sz + ((size_t)stride * ch) / 2u) {
                        std::lock_guard<std::mutex> lk(bink->frame_mutex);
                        bink->pending_y.resize((size_t)w * h);
                        bink->pending_u.resize((size_t)cw * ch);
                        bink->pending_v.resize((size_t)cw * ch);
                        for (uint32_t y = 0; y < h; ++y) {
                            const uint32_t sy = crop_t + y;
                            const size_t soff = (size_t)sy * stride + crop_l;
                            if (soff + w <= avail) {
                                std::memcpy(bink->pending_y.data() + (size_t)y * w, base + soff, w);
                            }
                        }
                        if (is_planar_i420) {
                            const uint32_t u_stride = stride / 2u;
                            const uint32_t u_slice_h = slice_h / 2u;
                            const uint8_t* u_src = base + y_plane_sz;
                            const uint8_t* v_src = u_src + (size_t)u_stride * u_slice_h;
                            const size_t u_off_base = y_plane_sz;
                            const size_t v_off_base = y_plane_sz + (size_t)u_stride * u_slice_h;
                            for (uint32_t y = 0; y < ch; ++y) {
                                const uint32_t sy = (crop_t / 2u) + y;
                                const size_t soff = (size_t)sy * u_stride + (crop_l / 2u);
                                if (u_off_base + soff + cw <= avail)
                                    std::memcpy(bink->pending_u.data() + (size_t)y * cw, u_src + soff, cw);
                                if (v_off_base + soff + cw <= avail)
                                    std::memcpy(bink->pending_v.data() + (size_t)y * cw, v_src + soff, cw);
                            }
                        } else {
                            // NV12 / QOMX semi-planar: Y then interleaved U,V
                            const uint8_t* uv_src = base + y_plane_sz;
                            for (uint32_t y = 0; y < ch; ++y) {
                                const uint32_t sy = (crop_t / 2u) + y;
                                const size_t soff = (size_t)sy * stride + (crop_l & ~1u);
                                uint8_t* u_dst = bink->pending_u.data() + (size_t)y * cw;
                                uint8_t* v_dst = bink->pending_v.data() + (size_t)y * cw;
                                if (y_plane_sz + soff + (size_t)cw * 2u <= avail) {
                                    const uint8_t* row = uv_src + soff;
                                    for (uint32_t x = 0; x < cw; ++x) {
                                        u_dst[x] = row[x * 2u + 0u];
                                        v_dst[x] = row[x * 2u + 1u];
                                    }
                                }
                            }
                        }
                        bink->current_frame++;
                        if (bink->current_frame == 1u) {
#if defined(__ANDROID__)
                            uint8_t ysum = 0;
                            for (size_t k = 0; k < bink->pending_y.size(); k += 1024) ysum |= bink->pending_y[k];
                            __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                                                "BinkDecode: frame#1 extracted %ux%u fmt=0x%x planar=%d avail=%zu y0=%u,%u,%u,%u nz=%u",
                                                w, h, (unsigned)bink->out_color_fmt, (int)is_planar_i420, avail,
                                                bink->pending_y[0], bink->pending_y[w/2], bink->pending_y[bink->pending_y.size()/2],
                                                bink->pending_y.back(), ysum ? 1u : 0u);
#endif
                        }
                        bink->frame_ready = true;
                        bink->frame_cv.notify_all();
                    } else if (bink->current_frame == 0u) {
#if defined(__ANDROID__)
                        __android_log_print(ANDROID_LOG_WARN, "ACOrigins",
                                            "BinkDecode: short out buf avail=%zu need=%zu cf=0x%x stride=%u slice_h=%u",
                                            avail, y_plane_sz + ((size_t)stride * ch) / 2u,
                                            (unsigned)bink->out_color_fmt, stride, slice_h);
#endif
                    }
                }
            }
            AMediaCodec_releaseOutputBuffer(bink->codec, output_index, false);
        } else if (output_index == AMEDIACODEC_INFO_OUTPUT_FORMAT_CHANGED) {
            AMediaFormat* ofmt = AMediaCodec_getOutputFormat(bink->codec);
            if (ofmt) { update_out_fmt(ofmt); AMediaFormat_delete(ofmt); }
        } else if (output_index == AMEDIACODEC_INFO_TRY_AGAIN_LATER) {
            if (input_eos) std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }

    if (bink->codec) {
        AMediaCodec_stop(bink->codec);
        AMediaCodec_delete(bink->codec);
        bink->codec = nullptr;
    }
    bink->thread_running = false;
}

// postlift197: Decode MP4 AAC audio track to PCM F32 and feed the live WASAPI->AAudio mixer.
static void bink_audio_loop(BinkHandle* bink) {
    const char* mime = bink->audio_mime.empty() ? "audio/mp4a-latm" : bink->audio_mime.c_str();
    AMediaCodec* codec = AMediaCodec_createDecoderByType(mime);
    if (!codec) {
#if defined(__ANDROID__)
        __android_log_print(ANDROID_LOG_WARN, "ACOrigins", "BinkAudio: no decoder for mime=%s [STUB:no-audio]", mime);
#endif
        bink->audio_running = false;
        return;
    }
    media_status_t st = AMediaCodec_configure(codec, bink->audio_format, nullptr, nullptr, 0);
    if (st != AMEDIA_OK) {
#if defined(__ANDROID__)
        __android_log_print(ANDROID_LOG_WARN, "ACOrigins", "BinkAudio: configure failed st=%d [STUB:no-audio]", (int)st);
#endif
        AMediaCodec_delete(codec);
        bink->audio_running = false;
        return;
    }
    st = AMediaCodec_start(codec);
    if (st != AMEDIA_OK) {
        AMediaCodec_delete(codec);
        bink->audio_running = false;
        return;
    }
    bink->audio_codec = codec;

    int32_t out_sr = bink->audio_sr > 0 ? bink->audio_sr : 48000;
    int32_t out_ch = bink->audio_ch > 0 ? bink->audio_ch : 2;
    int32_t out_enc = bink->audio_pcm_enc;
    std::vector<float> tmp_f32;
    bool input_eos = false;
    bool output_eos = false;
    uint64_t total_frames = 0;
    float local_pk = 0.0f;

    while (bink->audio_running.load(std::memory_order_relaxed) && !output_eos) {
        if (bink->paused.load(std::memory_order_relaxed)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            continue;
        }
        // Backpressure so the clip ring keeps <= ~250 ms buffered (zero overrun drops).
        const uint32_t max_q = ac_aaudio_sample_rate() / 4u;
        while (bink->audio_running.load(std::memory_order_relaxed) &&
               !bink->paused.load(std::memory_order_relaxed) &&
               ac_aaudio_clip_queued_frames() > max_q) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        if (!bink->audio_running.load(std::memory_order_relaxed)) break;

        if (!input_eos) {
            ssize_t in_idx = AMediaCodec_dequeueInputBuffer(codec, 5000);
            if (in_idx >= 0) {
                size_t in_cap = 0;
                uint8_t* in_buf = AMediaCodec_getInputBuffer(codec, (size_t)in_idx, &in_cap);
                ssize_t sz = in_buf ? AMediaExtractor_readSampleData(bink->audio_extractor, in_buf, in_cap) : -1;
                if (sz < 0) {
                    AMediaCodec_queueInputBuffer(codec, (size_t)in_idx, 0, 0, 0, AMEDIACODEC_BUFFER_FLAG_END_OF_STREAM);
                    input_eos = true;
                } else {
                    int64_t pts = AMediaExtractor_getSampleTime(bink->audio_extractor);
                    AMediaCodec_queueInputBuffer(codec, (size_t)in_idx, 0, (size_t)sz, (uint64_t)(pts > 0 ? pts : 0), 0);
                    AMediaExtractor_advance(bink->audio_extractor);
                }
            }
        }

        AMediaCodecBufferInfo info{};
        ssize_t out_idx = AMediaCodec_dequeueOutputBuffer(codec, &info, 5000);
        if (out_idx >= 0) {
            if (info.size > 0 && out_ch > 0) {
                size_t out_cap = 0;
                uint8_t* out_buf = AMediaCodec_getOutputBuffer(codec, (size_t)out_idx, &out_cap);
                if (out_buf) {
                    const uint8_t* pcm = out_buf + info.offset;
                    const bool is_f32 = (out_enc == 4);
                    const size_t bps = is_f32 ? 4u : 2u;
                    const size_t samples = (size_t)info.size / bps;
                    const size_t frames = samples / (size_t)out_ch;
                    tmp_f32.resize(frames * (size_t)out_ch);
                    if (is_f32) {
                        std::memcpy(tmp_f32.data(), pcm, frames * (size_t)out_ch * 4u);
                    } else {
                        const int16_t* s16 = reinterpret_cast<const int16_t*>(pcm);
                        for (size_t k = 0; k < frames * (size_t)out_ch; ++k) {
                            tmp_f32[k] = (float)s16[k] / 32768.0f;
                        }
                    }
                    for (size_t k = 0; k < frames * (size_t)out_ch; ++k) {
                        float av = std::fabs(tmp_f32[k]);
                        if (av > local_pk) local_pk = av;
                    }
                    const float vol = std::clamp(bink->volume.load(std::memory_order_relaxed), 0.0f, 1.0f);
                    size_t off = 0;
                    while (off < frames && bink->audio_running.load(std::memory_order_relaxed)) {
                        size_t pushed = ac_aaudio_clip_push_f32(
                            tmp_f32.data() + off * (size_t)out_ch,
                            frames - off, (uint32_t)out_sr, (uint32_t)out_ch, vol);
                        if (pushed == 0) {
                            std::this_thread::sleep_for(std::chrono::milliseconds(5));
                            continue;
                        }
                        off += pushed;
                    }
                    total_frames += frames;
                }
            }
            if (info.flags & AMEDIACODEC_BUFFER_FLAG_END_OF_STREAM) output_eos = true;
            AMediaCodec_releaseOutputBuffer(codec, (size_t)out_idx, false);
        } else if (out_idx == AMEDIACODEC_INFO_OUTPUT_FORMAT_CHANGED) {
            AMediaFormat* ofmt = AMediaCodec_getOutputFormat(codec);
            if (ofmt) {
                int32_t sr = 0, ch = 0, enc = 0;
                if (AMediaFormat_getInt32(ofmt, AMEDIAFORMAT_KEY_SAMPLE_RATE, &sr) && sr > 0) out_sr = sr;
                if (AMediaFormat_getInt32(ofmt, AMEDIAFORMAT_KEY_CHANNEL_COUNT, &ch) && ch > 0) out_ch = ch;
                if (AMediaFormat_getInt32(ofmt, "pcm-encoding", &enc) && (enc == 2 || enc == 4)) out_enc = enc;
                AMediaFormat_delete(ofmt);
            }
        }
    }

    bink->audio_frames_decoded.store(total_frames, std::memory_order_relaxed);
    bink->audio_peak.store(local_pk, std::memory_order_relaxed);
    AMediaCodec_stop(codec);
    AMediaCodec_delete(codec);
    bink->audio_codec = nullptr;
    bink->audio_running = false;
}

// ---------------------------------------------------------------------
// Bink API Implementation (matching bink2w64 signatures)

extern "C" {

static std::string to_lower_copy(const std::string& s) {
    std::string out = s;
    for (char& ch : out) ch = (char)std::tolower((unsigned char)ch);
    return out;
}

static std::string normalize_bink_rel_path(const char* filename) {
    std::string raw = filename ? filename : "";
    while (!raw.empty() && std::isspace((unsigned char)raw.front())) raw.erase(0, 1);
    while (!raw.empty() && std::isspace((unsigned char)raw.back())) raw.pop_back();
    std::string s;
    s.reserve(raw.size() + 8);
    for (char ch : raw) {
        if (ch == '\\') ch = '/';
        if (ch == '/' && !s.empty() && s.back() == '/') continue;
        s.push_back(ch);
    }
    while (s.rfind("./", 0) == 0) s.erase(0, 2);

    std::string lo = to_lower_copy(s);
    // Strip drive prefix (e.g. "C:/videos/<locale>/<clip>.bk2") or absolute path through "/videos/" or "/dlc_".
    if (s.size() >= 3 && std::isalpha((unsigned char)s[0]) && s[1] == ':' && s[2] == '/') {
        s.erase(0, 3);
        while (!s.empty() && s[0] == '/') s.erase(0, 1);
        lo = to_lower_copy(s);
    } else if (!s.empty() && s[0] == '/') {
        size_t pos = lo.rfind("/videos/");
        if (pos != std::string::npos) {
            s.erase(0, pos + 8);
            lo = to_lower_copy(s);
        } else {
            size_t dpos = lo.rfind("/dlc_");
            if (dpos != std::string::npos) {
                s.erase(0, dpos + 1);
                lo = to_lower_copy(s);
            }
        }
    }
    const bool is_dlc_rel = (lo.rfind("dlc_", 0) == 0);
    if (!is_dlc_rel) {
        while (lo.rfind("videos/", 0) == 0) {
            s.erase(0, 7);
            lo = to_lower_copy(s);
        }
    }
    while (!s.empty() && s[0] == '/') s.erase(0, 1);

    if (s.size() >= 4) {
        std::string ext = to_lower_copy(s.substr(s.size() - 4));
        if (ext == ".bik" || ext == ".bk2") {
            s = s.substr(0, s.size() - 4) + ".mp4";
        }
    }
    return is_dlc_rel ? s : ("videos/" + s);
}

static std::string find_case_insensitive_file(const std::string& path) {
    if (path.empty() || path[0] != '/') return {};
    // Split relative to the asset root ("/files/") when present so multi-level mixed-case subdirs resolve cleanly.
    std::string cur;
    std::string tail;
    size_t marker = path.find("/files/");
    if (marker != std::string::npos) {
        cur = path.substr(0, marker + 6);
        tail = path.substr(marker + 7);
    } else {
        size_t slash = path.find_last_of('/');
        if (slash == std::string::npos) return {};
        cur = path.substr(0, slash);
        tail = path.substr(slash + 1);
    }
    std::vector<std::string> parts;
    size_t pos = 0;
    while (pos < tail.size() && parts.size() < 8) {
        size_t next = tail.find('/', pos);
        std::string seg = (next == std::string::npos) ? tail.substr(pos) : tail.substr(pos, next - pos);
        if (!seg.empty()) parts.push_back(std::move(seg));
        if (next == std::string::npos) break;
        pos = next + 1;
    }
    if (parts.empty()) return {};
    for (const std::string& seg : parts) {
        DIR* dir = opendir(cur.c_str());
        if (!dir) return {};
        std::string matched;
        while (struct dirent* ent = readdir(dir)) {
            if (strcasecmp(ent->d_name, seg.c_str()) == 0) {
                matched = ent->d_name;
                break;
            }
        }
        closedir(dir);
        if (matched.empty()) return {};
        cur += "/";
        cur += matched;
    }
    return cur;
}

// BinkOpen: Open a Bink file (we map to .mp4 in asset_root/videos/ with mods/ override)
AC_EXPORT uint64_t BinkOpen(const char* filename, uint32_t flags) {
    (void)flags;
    if (!filename || !filename[0]) return 0;

    std::string rel_path = normalize_bink_rel_path(filename);
    std::string path = resolve_asset_path(rel_path);
    if (path.empty()) return 0;

    std::lock_guard<std::mutex> lk(g_bink_mutex);

    // Create new Bink handle
    auto bink = std::make_unique<BinkHandle>();

    // Try to open with MediaExtractor (retry case-insensitive path if exact fails)
    bink->extractor = AMediaExtractor_new();
    if (!bink->extractor) {
        return 0;
    }

    auto open_fd = [](const std::string& p, int64_t& sz) -> int {
        int fd = open(p.c_str(), O_RDONLY);
        if (fd < 0) return -1;
        struct stat st{};
        if (fstat(fd, &st) != 0 || st.st_size <= 0) { close(fd); return -1; }
        sz = (int64_t)st.st_size;
        return fd;
    };
    int64_t file_sz = 0;
    int fd = open_fd(path, file_sz);
    int open_err = errno;
    if (fd < 0) {
        std::string ci_path = find_case_insensitive_file(path);
        if (!ci_path.empty() && ci_path != path) {
            fd = open_fd(ci_path, file_sz);
            open_err = errno;
            if (fd >= 0) path = std::move(ci_path);
        }
    }
    media_status_t status = AMEDIA_ERROR_UNKNOWN;
    if (fd >= 0) {
        bink->clip_name = path;
        // Use FD so Android 15 media.extractor does not hit EACCES on /Android/data/<pkg>/files/.
        status = AMediaExtractor_setDataSourceFd(bink->extractor, fd, 0, file_sz);
        bink->media_fd = fd;
    }
    if (status != AMEDIA_OK) {
        if (bink->media_fd >= 0) { close(bink->media_fd); bink->media_fd = -1; }
        // File not found - quick-EOF blank handle so boot/cutscenes never stall (no eager 8 MB alloc).
        AMediaExtractor_delete(bink->extractor);
        bink->extractor = nullptr;
        bink->width = 1920;
        bink->height = 1080;
        bink->fps_num = 30;
        bink->fps_den = 1;
        bink->frame_count = 0;
        bink->playing = false;
        bink->eof = true;
#if defined(__ANDROID__)
        if (should_log_missing_locked(rel_path)) {
            __android_log_print(ANDROID_LOG_WARN, "ACOrigins",
                                "BinkOpen: missing/unreadable mp4, quick-EOF handle: %s (raw='%s' fd=%d sz=%lld err=%d st=%d) [STUB:quick-eof]",
                                path.c_str(), filename, fd, (long long)file_sz, open_err, (int)status);
        }
#endif
    } else {
        // Get video track (and count audio tracks for honest status logging)
        bool found_video = false;
        uint32_t audio_tracks = 0;
        const size_t track_count = AMediaExtractor_getTrackCount(bink->extractor);
        for (size_t i = 0; i < track_count; ++i) {
            AMediaFormat* fmt = AMediaExtractor_getTrackFormat(bink->extractor, i);
            if (!fmt) continue;
            const char* mime = nullptr;
            if (AMediaFormat_getString(fmt, AMEDIAFORMAT_KEY_MIME, &mime) && mime) {
                if (strncmp(mime, "audio/", 6) == 0) {
                    ++audio_tracks;
                } else if (!found_video && strncmp(mime, "video/", 6) == 0) {
                    AMediaExtractor_selectTrack(bink->extractor, i);
                    bink->video_mime = mime;
                    bink->video_format = fmt;
                    fmt = nullptr; // ownership transferred to BinkHandle (keeps csd-0/csd-1!)
                    AMediaFormat* vfmt = bink->video_format;
                    int32_t w = 0, h = 0;
                    if (AMediaFormat_getInt32(vfmt, AMEDIAFORMAT_KEY_WIDTH, &w) &&
                        AMediaFormat_getInt32(vfmt, AMEDIAFORMAT_KEY_HEIGHT, &h)) {
                        bink->width = (uint32_t)w;
                        bink->height = (uint32_t)h;
                    }
                    int32_t fps = 0;
                    if (AMediaFormat_getInt32(vfmt, AMEDIAFORMAT_KEY_FRAME_RATE, &fps) && fps > 0) {
                        bink->fps_num = (uint32_t)fps;
                        bink->fps_den = 1;
                    }
                    int64_t dur_us = 0;
                    if (AMediaFormat_getInt64(vfmt, AMEDIAFORMAT_KEY_DURATION, &dur_us) && dur_us > 0) {
                        bink->duration_us = dur_us;
                        bink->frame_count = (uint32_t)((dur_us * (int64_t)bink->fps_num) / (1000000LL * (int64_t)bink->fps_den));
                    }
                    found_video = true;
                }
            }
            if (fmt) AMediaFormat_delete(fmt);
        }

        if (!found_video) {
#if defined(__ANDROID__)
            if (should_log_missing_locked(std::string("novid:") + rel_path)) {
                __android_log_print(ANDROID_LOG_WARN, "ACOrigins",
                                    "BinkOpen: no video track in %s (raw='%s' audio_tracks=%u), quick-EOF handle [STUB:quick-eof]",
                                    path.c_str(), filename, audio_tracks);
            }
#endif
            AMediaExtractor_delete(bink->extractor);
            bink->extractor = nullptr;
            if (bink->media_fd >= 0) { close(bink->media_fd); bink->media_fd = -1; }
            bink->width = 1920;
            bink->height = 1080;
            bink->fps_num = 30;
            bink->fps_den = 1;
            bink->playing = false;
            bink->eof = true;
        } else {
            // postlift198: Open a fresh O_RDONLY fd (not dup) so video/audio extractors never share seek offsets.
            if (audio_tracks > 0 && !path.empty()) {
                int afd = open(path.c_str(), O_RDONLY);
                if (afd >= 0) {
                    AMediaExtractor* aex = AMediaExtractor_new();
                    if (aex && AMediaExtractor_setDataSourceFd(aex, afd, 0, file_sz) == AMEDIA_OK) {
                        const size_t atc = AMediaExtractor_getTrackCount(aex);
                        for (size_t i = 0; i < atc; ++i) {
                            AMediaFormat* afmt = AMediaExtractor_getTrackFormat(aex, i);
                            if (!afmt) continue;
                            const char* amime = nullptr;
                            if (AMediaFormat_getString(afmt, AMEDIAFORMAT_KEY_MIME, &amime) && amime &&
                                strncmp(amime, "audio/", 6) == 0) {
                                AMediaExtractor_selectTrack(aex, i);
                                bink->audio_mime = amime;
                                bink->audio_format = afmt;
                                afmt = nullptr;
                                int32_t sr = 0, ch = 0, enc = 2;
                                if (AMediaFormat_getInt32(bink->audio_format, AMEDIAFORMAT_KEY_SAMPLE_RATE, &sr) && sr > 0)
                                    bink->audio_sr = sr;
                                if (AMediaFormat_getInt32(bink->audio_format, AMEDIAFORMAT_KEY_CHANNEL_COUNT, &ch) && ch > 0)
                                    bink->audio_ch = ch;
                                if (AMediaFormat_getInt32(bink->audio_format, "pcm-encoding", &enc) && (enc == 2 || enc == 4))
                                    bink->audio_pcm_enc = enc;
                                bink->audio_extractor = aex;
                                bink->audio_fd = afd;
                                bink->has_audio = true;
                                break;
                            }
                            if (afmt) AMediaFormat_delete(afmt);
                        }
                    }
                    if (!bink->has_audio) {
                        if (aex) AMediaExtractor_delete(aex);
                        close(afd);
                    }
                }
            }
            if (bink->width == 0) bink->width = 1920;
            if (bink->height == 0) bink->height = 1080;
            if (bink->fps_num == 0) bink->fps_num = 30;
            if (bink->fps_den == 0) bink->fps_den = 1;
            bink->playing = true;
            bink->eof = false;
            bink->current_frame = 0;
#if defined(__ANDROID__)
            __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                                "BinkOpen: opened %s (raw='%s' %ux%u @ %u/%u fps, flags=0x%x, mime=%s, est_frames=%u, audio_tracks=%u %s) [REAL:video-open]",
                                path.c_str(), filename, bink->width, bink->height, bink->fps_num, bink->fps_den,
                                flags, bink->video_mime.c_str(), bink->frame_count, audio_tracks,
                                bink->has_audio ? "[REAL:aac->aaudio]" : "[STUB:no-audio]");
#endif
        }
    }
    init_guest_bink(bink.get(), flags);
    if (bink->playing && bink->extractor) {
        bink->open_ms.store((int64_t)now_ms(), std::memory_order_relaxed);
        bink->thread_running = true;
        bink->decoder_thread = std::thread(bink_decoder_loop, bink.get());
        if (bink->has_audio && bink->audio_extractor) {
            ac_aaudio_clip_clear();
            bink->audio_running = true;
            bink->audio_thread = std::thread(bink_audio_loop, bink.get());
        }
    }
    const uint64_t ret_handle = reinterpret_cast<uint64_t>(&bink->guest);
    g_binks.push_back(std::move(bink));
    return ret_handle;
}

AC_EXPORT void BinkClose(uint64_t handle) {
    if (!handle) return;
    std::unique_ptr<BinkHandle> owned;
    {
        std::lock_guard<std::mutex> lk(g_bink_mutex);
        for (size_t i = 0; i < g_binks.size(); ++i) {
            if (g_binks[i] && reinterpret_cast<uint64_t>(&g_binks[i]->guest) == handle) {
                owned = std::move(g_binks[i]);
                g_binks.erase(g_binks.begin() + (ptrdiff_t)i);
                break;
            }
        }
    }
    if (!owned) return;
#if defined(__ANDROID__)
    __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                        "BinkClose: clip=%s fn=%u/%u eof=%d playing=%d paused=%d delivered=%u reg=%d",
                        owned->clip_name.c_str(), owned->guest.FrameNum, owned->guest.Frames,
                        (int)owned->eof, (int)owned->playing, (int)owned->paused,
                        owned->delivered_frames, owned->reg_total_frames);
#endif

    // Stop decoder threads outside g_bink_mutex so wait/doframe never deadlock.
    owned->thread_running = false;
    owned->audio_running = false;
    owned->consume_cv.notify_all();
    owned->frame_cv.notify_all();
    if (owned->audio_thread.joinable()) {
        owned->audio_thread.join();
    }
    if (owned->has_audio) {
        const int64_t vdur = (int64_t)now_ms() - owned->open_ms.load(std::memory_order_relaxed);
        const uint64_t af = owned->audio_frames_decoded.load(std::memory_order_relaxed);
        const int64_t adur = owned->audio_sr > 0 ? (int64_t)((af * 1000ull) / (uint64_t)owned->audio_sr) : 0;
#if defined(__ANDROID__)
        __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                            "BinkAudio: closed clip=%s sr=%d ch=%d dec_frames=%llu a_ms=%lld v_ms=%lld pk=%.4f [REAL:aac->aaudio]",
                            owned->clip_name.c_str(), owned->audio_sr, owned->audio_ch,
                            (unsigned long long)af, (long long)adur, (long long)vdur,
                            owned->audio_peak.load(std::memory_order_relaxed));
#endif
        ac_aaudio_clip_clear();
    }
    if (owned->decoder_thread.joinable()) {
        owned->decoder_thread.join();
    }
    if (owned->audio_extractor) {
        AMediaExtractor_delete(owned->audio_extractor);
        owned->audio_extractor = nullptr;
    }
    if (owned->audio_format) {
        AMediaFormat_delete(owned->audio_format);
        owned->audio_format = nullptr;
    }
    if (owned->audio_fd >= 0) {
        close(owned->audio_fd);
        owned->audio_fd = -1;
    }
    if (owned->extractor) {
        AMediaExtractor_delete(owned->extractor);
        owned->extractor = nullptr;
    }
    if (owned->video_format) {
        AMediaFormat_delete(owned->video_format);
        owned->video_format = nullptr;
    }
    if (owned->media_fd >= 0) {
        close(owned->media_fd);
        owned->media_fd = -1;
    }
}

AC_EXPORT int BinkDoFrame(uint64_t handle) {
    std::lock_guard<std::mutex> lk(g_bink_mutex);
    BinkHandle* bink = lookup_bink_locked(handle);
    if (!bink) return 0;

    if (bink->extractor && !bink->paused) {
        std::unique_lock<std::mutex> flk(bink->frame_mutex);
        if (!bink->frame_ready && !bink->eof && bink->thread_running) {
            bink->frame_cv.wait_for(flk, std::chrono::milliseconds(50), [&] {
                return bink->frame_ready || bink->eof || !bink->thread_running;
            });
        }
        if (bink->frame_ready && !bink->pending_y.empty()) {
            const uint32_t w = bink->width;
            const uint32_t h = bink->height;
            const uint32_t cw = (w + 1u) / 2u;
            const uint32_t ch = (h + 1u) / 2u;
            if (bink->reg_total_frames > 0) {
                const uint32_t slot = bink->fb_slot_cursor % (uint32_t)std::min(2, bink->reg_total_frames);
                const RegisteredSlot& rs = bink->reg_slots[slot];
                if (rs.y && rs.y_pitch >= w) {
                    for (uint32_t y = 0; y < h; ++y)
                        std::memcpy(rs.y + (size_t)y * rs.y_pitch, bink->pending_y.data() + (size_t)y * w, w);
                }
                if (rs.cr && rs.cr_pitch >= cw) {
                    for (uint32_t y = 0; y < ch; ++y)
                        std::memcpy(rs.cr + (size_t)y * rs.cr_pitch, bink->pending_v.data() + (size_t)y * cw, cw);
                }
                if (rs.cb && rs.cb_pitch >= cw) {
                    for (uint32_t y = 0; y < ch; ++y)
                        std::memcpy(rs.cb + (size_t)y * rs.cb_pitch, bink->pending_u.data() + (size_t)y * cw, cw);
                }
                if (bink->guest_fb) bink->guest_fb->FrameNum = (int32_t)slot;
                bink->fb_slot_cursor = slot + 1u;
            }
            bink->delivered_frames++;
            bink->frame_ready = false;
            bink->consume_cv.notify_all();
            if (bink->doframe_logs < 4u) {
                bink->doframe_logs++;
#if defined(__ANDROID__)
                __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                                    "BinkDoFrame #%u: fn=%u/%u slot=%d reg=%d y=%p cr=%p cb=%p [REAL:yuv-upload]",
                                    bink->doframe_logs, bink->guest.FrameNum, bink->guest.Frames,
                                    bink->guest_fb ? bink->guest_fb->FrameNum : -1, bink->reg_total_frames,
                                    bink->reg_slots[0].y, bink->reg_slots[0].cr, bink->reg_slots[0].cb);
#endif
            }
        }
    }
    bink->guest.LastFrameNum = bink->guest.FrameNum;
    if (bink->eof && bink->guest.FrameNum < bink->guest.Frames) {
        bink->guest.FrameNum = bink->guest.Frames;
    }
    return 0;
}

AC_EXPORT int BinkNextFrame(uint64_t handle) {
    std::lock_guard<std::mutex> lk(g_bink_mutex);
    BinkHandle* bink = lookup_bink_locked(handle);
    if (!bink) return 0;
    if (bink->guest.FrameNum < bink->guest.Frames) {
        bink->guest.FrameNum++;
    } else if (bink->eof) {
        const uint32_t n = bink->eof_next_logs++;
#if defined(__ANDROID__)
        if (n < 2u) {
            __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                                "BinkNextFrame@EOF: clip=%s fn=%u/%u playing=%d paused=%d",
                                bink->clip_name.c_str(), bink->guest.FrameNum, bink->guest.Frames,
                                (int)bink->playing, (int)bink->paused);
        }
#endif
    }
    return bink->playing ? 1 : 0;
}

AC_EXPORT int BinkWait(uint64_t handle) {
    std::lock_guard<std::mutex> lk(g_bink_mutex);
    BinkHandle* bink = lookup_bink_locked(handle);
    if (!bink) return 0;
    // Bink SDK polarity (verified at ACOrigins 0x00B26E27): 0 = frame ready, non-zero = wait.
    if (!bink->playing || bink->paused || bink->eof || bink->error || !bink->thread_running) return 0;
    std::unique_lock<std::mutex> flk(bink->frame_mutex);
    if (!bink->frame_ready && !bink->eof) {
        bink->frame_cv.wait_for(flk, std::chrono::milliseconds(4), [&] {
            return bink->frame_ready || bink->eof || !bink->thread_running;
        });
    }
    const int wait_ret = (bink->frame_ready || bink->eof || !bink->thread_running) ? 0 : 1;
    if (bink->wait_logs < 4u) {
        bink->wait_logs++;
#if defined(__ANDROID__)
        __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                            "BinkWait #%u: ret=%d ready=%d fn=%u/%u eof=%d",
                            bink->wait_logs, wait_ret, (int)bink->frame_ready,
                            bink->guest.FrameNum, bink->guest.Frames, (int)bink->eof);
#endif
    }
    return wait_ret;
}

AC_EXPORT int BinkCopyToBuffer(uint64_t handle, void* buffer, uint32_t pitch, uint32_t height, uint32_t format, uint32_t flags) {
    (void)format; (void)flags;
    if (!handle || !buffer || pitch < 4 || height == 0) return 0;
    std::lock_guard<std::mutex> lk(g_bink_mutex);
    BinkHandle* bink = lookup_bink_locked(handle);
    if (!bink) return 0;

    // Copy current frame to buffer (assume B8G8R8A8 32-bit); lazily allocate blank buffer on demand.
    const size_t need_bytes = (size_t)bink->width * bink->height * 4u;
    const bool use_decoded = !bink->current_frame_data.empty() &&
                             bink->current_frame_data.size() >= need_bytes;
    if (!use_decoded && bink->blank_frame.size() < need_bytes) {
        if (need_bytes == 0) return 0;
        bink->blank_frame.assign(need_bytes, 0);
    }
    const uint8_t* src = use_decoded ? bink->current_frame_data.data() : bink->blank_frame.data();
    if (!src) return 0;
    uint8_t* dst = static_cast<uint8_t*>(buffer);
    uint32_t copy_height = std::min(height, bink->height);
    uint32_t copy_width = std::min(pitch / 4, bink->width);

    for (uint32_t y = 0; y < copy_height; ++y) {
        std::memcpy(dst + y * pitch, src + y * bink->width * 4, copy_width * 4);
    }

    return 1;
}

AC_EXPORT void BinkSetVolume(uint64_t handle, uint32_t trackid, int volume) {
    std::lock_guard<std::mutex> lk(g_bink_mutex);
    BinkHandle* bink = lookup_bink_locked(handle);
    if (!bink) return;
    static uint32_t s_vol_logs = 0;
    // Bink 2 uses 0..32768 = 0.0..1.0 (0 dB); >32768 is boost, clamped safely to 1.0.
    const float v = std::clamp((float)volume / 32768.0f, 0.0f, 1.0f);
    if (s_vol_logs < 6u) {
        ++s_vol_logs;
#if defined(__ANDROID__)
        __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                            "BinkSetVolume: track=%u raw=%d -> %.4f (%s)",
                            trackid, volume, v, bink->clip_name.c_str());
#endif
    }
    bink->volume.store(v, std::memory_order_relaxed);
}

AC_EXPORT void BinkSetSpeakerVolumes(uint64_t handle, int num_speakers, const int* volumes) {
    // Not implemented for Phase 3
    (void)handle; (void)num_speakers; (void)volumes;
}

AC_EXPORT void BinkPause(uint64_t handle, int pause) {
    std::lock_guard<std::mutex> lk(g_bink_mutex);
    BinkHandle* bink = lookup_bink_locked(handle);
    if (!bink) return;
    bink->paused = pause != 0;
    if (bink->pause_logs < 4u) {
        bink->pause_logs++;
#if defined(__ANDROID__)
        __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                            "BinkPause: clip=%s pause=%d fn=%u/%u eof=%d playing=%d",
                            bink->clip_name.c_str(), pause, bink->guest.FrameNum, bink->guest.Frames,
                            (int)bink->eof, (int)bink->playing);
#endif
    }
}

AC_EXPORT void BinkGoto(uint64_t handle, uint32_t frame, int pause) {
    std::lock_guard<std::mutex> lk(g_bink_mutex);
    BinkHandle* bink = lookup_bink_locked(handle);
    if (!bink) return;
    bink->current_frame = frame;
    bink->guest.FrameNum = frame ? frame : 1u;
    bink->guest.LastFrameNum = 0u;
    bink->paused = pause != 0;
#if defined(__ANDROID__)
    __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                        "BinkGoto: clip=%s frame=%u pause=%d",
                        bink->clip_name.c_str(), frame, pause);
#endif

    // Seek in extractor if available
    if (bink->extractor && bink->fps_num > 0) {
        int64_t time_us = (int64_t)frame * 1000000 * bink->fps_den / bink->fps_num;
        AMediaExtractor_seekTo(bink->extractor, time_us, AMEDIAEXTRACTOR_SEEK_PREVIOUS_SYNC);
    }
}

AC_EXPORT void BinkSetSoundTrack(uint64_t handle, int track) { (void)handle; (void)track; }
AC_EXPORT void BinkSetSoundSystem2(uint64_t handle, void* system) { (void)handle; (void)system; }
AC_EXPORT void BinkSetOSFileCallbacks(uint64_t handle, void* callbacks) { (void)handle; (void)callbacks; }
AC_EXPORT void BinkSetIOSize(uint64_t handle, uint32_t size) { (void)handle; (void)size; }
AC_EXPORT void BinkSetMemory(uint64_t handle, void* memory, uint32_t size) { (void)handle; (void)memory; (void)size; }
AC_EXPORT int BinkGetFrameBuffersInfo(uint64_t handle, void* info) {
    std::lock_guard<std::mutex> lk(g_bink_mutex);
    BinkHandle* bink = lookup_bink_locked(handle);
    if (!bink || !info) return 0;
    auto* fb = static_cast<GuestBinkFrameBuffers*>(info);
    std::memset(fb, 0, sizeof(*fb));
    const uint32_t yw = align16(bink->width ? bink->width : 1920u);
    const uint32_t yh = align16(bink->height ? bink->height : 1080u);
    const uint32_t cw = yw / 2u;
    const uint32_t ch = yh / 2u;
    fb->TotalFrames = 2;
    fb->YABufferWidth = yw;
    fb->YABufferHeight = yh;
    fb->cRcBBufferWidth = cw;
    fb->cRcBBufferHeight = ch;
    fb->FrameNum = 0;
    for (int i = 0; i < 2; ++i) {
        fb->Frames[i].YPlane.Allocate = 1u;
        fb->Frames[i].YPlane.BufferPitch = yw;
        fb->Frames[i].cRPlane.Allocate = 1u;
        fb->Frames[i].cRPlane.BufferPitch = cw;
        fb->Frames[i].cBPlane.Allocate = 1u;
        fb->Frames[i].cBPlane.BufferPitch = cw;
        fb->Frames[i].APlane.Allocate = 0u;
        fb->Frames[i].HPlane.Allocate = 0u;
    }
#if defined(__ANDROID__)
    __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                        "BinkGetFrameBuffersInfo: total=%d YA=%ux%u cRcB=%ux%u [REAL:yuv-fb]",
                        fb->TotalFrames, yw, yh, cw, ch);
#endif
    return 1;
}
AC_EXPORT int BinkRegisterFrameBuffers(uint64_t handle, void* buffers) {
    std::lock_guard<std::mutex> lk(g_bink_mutex);
    BinkHandle* bink = lookup_bink_locked(handle);
    if (!bink || !buffers) return 0;
    auto* fb = static_cast<GuestBinkFrameBuffers*>(buffers);
    bink->guest_fb = fb;
    bink->reg_total_frames = std::max(0, std::min(2, fb->TotalFrames));
    bink->fb_slot_cursor = 0;
    for (int i = 0; i < bink->reg_total_frames; ++i) {
        auto& rs = bink->reg_slots[i];
        rs.y = fb->Frames[i].YPlane.Buffer ? reinterpret_cast<uint8_t*>(ac::xlate(fb->Frames[i].YPlane.Buffer)) : nullptr;
        rs.cr = fb->Frames[i].cRPlane.Buffer ? reinterpret_cast<uint8_t*>(ac::xlate(fb->Frames[i].cRPlane.Buffer)) : nullptr;
        rs.cb = fb->Frames[i].cBPlane.Buffer ? reinterpret_cast<uint8_t*>(ac::xlate(fb->Frames[i].cBPlane.Buffer)) : nullptr;
        rs.y_pitch = fb->Frames[i].YPlane.BufferPitch;
        rs.cr_pitch = fb->Frames[i].cRPlane.BufferPitch;
        rs.cb_pitch = fb->Frames[i].cBPlane.BufferPitch;
    }
#if defined(__ANDROID__)
    __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                        "BinkRegisterFrameBuffers: total=%d s0(y=%p/%u cr=%p/%u cb=%p/%u) [REAL:yuv-fb]",
                        bink->reg_total_frames,
                        bink->reg_slots[0].y, bink->reg_slots[0].y_pitch,
                        bink->reg_slots[0].cr, bink->reg_slots[0].cr_pitch,
                        bink->reg_slots[0].cb, bink->reg_slots[0].cb_pitch);
#endif
    return 1;
}
AC_EXPORT int BinkShouldSkip(uint64_t handle) { (void)handle; return 0; }
AC_EXPORT int BinkOpenXAudio27(uint64_t handle, void* xaudio2) { (void)handle; (void)xaudio2; return 1; }
AC_EXPORT int BinkOpenXAudio28(uint64_t handle, void* xaudio2) { (void)handle; (void)xaudio2; return 1; }

} // extern "C"

} // namespace acshim