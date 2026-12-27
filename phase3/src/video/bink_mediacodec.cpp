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
#include <thread>
#include <mutex>
#include <condition_variable>
#include <queue>
#include <string>
#include <vector>
#include <cctype>
#include <cstring>
#include <cstdint>
#include <cstddef>

namespace acshim {

// ---------------------------------------------------------------------
// Bink Handle (opaque pointer matching guest expectations)
struct BinkHandle {
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t fps_num = 30;
    uint32_t fps_den = 1;
    uint32_t frame_count = 0;
    uint32_t current_frame = 0;
    bool playing = false;
    bool paused = false;
    float volume = 1.0f;

    // MediaCodec state
    AMediaExtractor* extractor = nullptr;
    AMediaCodec* codec = nullptr;
    ANativeWindow* surface = nullptr; // For rendering to texture
    std::thread decoder_thread;
    std::mutex frame_mutex;
    std::condition_variable frame_cv;
    std::vector<uint8_t> current_frame_data;
    uint32_t current_frame_size = 0;
    bool frame_ready = false;
    bool eof = false;
    bool error = false;
    bool thread_running = false;
    bool eof_logged = false;
    std::string video_mime;
    int64_t duration_us = 0;

    // Fallback blank frame
    std::vector<uint8_t> blank_frame;
};

// Global Bink handles
static std::mutex g_bink_mutex;
static std::vector<std::unique_ptr<BinkHandle>> g_binks;
static std::vector<bool> g_bink_in_use;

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

    const char* mime = bink->video_mime.empty() ? "video/hevc" : bink->video_mime.c_str();
    AMediaFormat* format = AMediaFormat_new();
    AMediaFormat_setString(format, AMEDIAFORMAT_KEY_MIME, mime);
    AMediaFormat_setInt32(format, AMEDIAFORMAT_KEY_WIDTH, bink->width);
    AMediaFormat_setInt32(format, AMEDIAFORMAT_KEY_HEIGHT, bink->height);

    bink->codec = AMediaCodec_createDecoderByType(mime);
    if (!bink->codec) {
#if defined(__ANDROID__)
        __android_log_print(ANDROID_LOG_WARN, "ACOrigins", "BinkDecode: no decoder for mime=%s", mime);
#endif
        bink->error = true;
        AMediaFormat_delete(format);
        bink->thread_running = false;
        return;
    }

    media_status_t status = AMediaCodec_configure(bink->codec, format, bink->surface, nullptr, 0);
    AMediaFormat_delete(format);
    if (status != AMEDIA_OK) {
        bink->error = true;
        bink->thread_running = false;
        return;
    }

    status = AMediaCodec_start(bink->codec);
    if (status != AMEDIA_OK) {
        bink->error = true;
        bink->thread_running = false;
        return;
    }

    // Decoder loop
    while (bink->thread_running && !bink->error) {
        if (bink->paused) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            continue;
        }

        // Dequeue input buffer
        ssize_t input_index = AMediaCodec_dequeueInputBuffer(bink->codec, 10000);
        if (input_index >= 0) {
            size_t buffer_size;
            uint8_t* input_buffer = AMediaCodec_getInputBuffer(bink->codec, input_index, &buffer_size);
            if (input_buffer) {
                // Read sample from extractor
                ssize_t sample_size = AMediaExtractor_readSampleData(bink->extractor, input_buffer, buffer_size);
                if (sample_size > 0) {
                    int64_t presentation_time = AMediaExtractor_getSampleTime(bink->extractor);
                    AMediaCodec_queueInputBuffer(bink->codec, input_index, 0, sample_size,
                                                 presentation_time, 0);
                    AMediaExtractor_advance(bink->extractor);
                } else {
                    // EOF
                    AMediaCodec_queueInputBuffer(bink->codec, input_index, 0, 0, 0, AMEDIACODEC_BUFFER_FLAG_END_OF_STREAM);
                    bink->eof = true;
                }
            }
        }

        // Dequeue output buffer
        AMediaCodecBufferInfo info;
        ssize_t output_index = AMediaCodec_dequeueOutputBuffer(bink->codec, &info, 10000);
        if (output_index >= 0) {
            if (info.flags & AMEDIACODEC_BUFFER_FLAG_END_OF_STREAM) {
                bink->eof = true;
                if (!bink->eof_logged) {
                    bink->eof_logged = true;
#if defined(__ANDROID__)
                    __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                                        "BinkDecode: EOS after %u frames", bink->current_frame);
#endif
                }
            } else if (info.size > 0) {
                // Frame ready - in real implementation, this would be rendered to surface
                // For Phase 3 bring-up, we just signal frame readiness
                std::lock_guard<std::mutex> lk(bink->frame_mutex);
                bink->current_frame++;
                bink->frame_ready = true;
                bink->frame_cv.notify_one();
            }
            AMediaCodec_releaseOutputBuffer(bink->codec, output_index, info.size > 0);
        } else if (output_index == AMEDIACODEC_INFO_OUTPUT_FORMAT_CHANGED) {
            // Format changed, could query new format here
        } else if (output_index == AMEDIACODEC_INFO_TRY_AGAIN_LATER) {
            // No output yet
        }
    }

    if (bink->codec) {
        AMediaCodec_stop(bink->codec);
        AMediaCodec_delete(bink->codec);
        bink->codec = nullptr;
    }
    bink->thread_running = false;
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
    std::string s = filename ? filename : "";
    for (char& ch : s) if (ch == '\\') ch = '/';
    while (s.rfind("./", 0) == 0) s.erase(0, 2);

    std::string lo = to_lower_copy(s);
    // Strip drive prefix (e.g. "C:/videos/en/Epilepsy.bk2") or absolute path through "/videos/".
    if (s.size() >= 3 && std::isalpha((unsigned char)s[0]) && s[1] == ':' && s[2] == '/') {
        s.erase(0, 3);
        while (!s.empty() && s[0] == '/') s.erase(0, 1);
        lo = to_lower_copy(s);
    } else if (!s.empty() && s[0] == '/') {
        size_t pos = lo.rfind("/videos/");
        if (pos != std::string::npos) {
            s.erase(0, pos + 8);
            lo = to_lower_copy(s);
        }
    }
    while (lo.rfind("videos/", 0) == 0) {
        s.erase(0, 7);
        lo = to_lower_copy(s);
    }
    while (!s.empty() && s[0] == '/') s.erase(0, 1);

    if (s.size() >= 4) {
        std::string ext = to_lower_copy(s.substr(s.size() - 4));
        if (ext == ".bik" || ext == ".bk2") {
            s = s.substr(0, s.size() - 4) + ".mp4";
        }
    }
    return "videos/" + s;
}

// BinkOpen: Open a Bink file (we map to .mp4 in asset_root/videos/ with mods/ override)
AC_EXPORT uint64_t BinkOpen(const char* filename, uint32_t flags) {
    (void)flags;
    if (!filename) return 0;

    std::string rel_path = normalize_bink_rel_path(filename);
    std::string path = resolve_asset_path(rel_path);
    if (path.empty()) return 0;

    std::lock_guard<std::mutex> lk(g_bink_mutex);

    // Create new Bink handle
    auto bink = std::make_unique<BinkHandle>();

    // Try to open with MediaExtractor
    bink->extractor = AMediaExtractor_new();
    if (!bink->extractor) {
        return 0;
    }

    media_status_t status = AMediaExtractor_setDataSource(bink->extractor, path.c_str());
    if (status != AMEDIA_OK) {
        // File not found - create fallback blank frame handle
        AMediaExtractor_delete(bink->extractor);
        bink->extractor = nullptr;
        bink->width = 1920;
        bink->height = 1080;
        bink->fps_num = 30;
        bink->fps_den = 1;
        bink->frame_count = 0;
        generate_blank_frame(bink.get());
#if defined(__ANDROID__)
        __android_log_print(ANDROID_LOG_WARN, "ACOrigins", "BinkOpen: file not found, using blank frames: %s", path.c_str());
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
                    int32_t w = 0, h = 0;
                    if (AMediaFormat_getInt32(fmt, AMEDIAFORMAT_KEY_WIDTH, &w) &&
                        AMediaFormat_getInt32(fmt, AMEDIAFORMAT_KEY_HEIGHT, &h)) {
                        bink->width = (uint32_t)w;
                        bink->height = (uint32_t)h;
                    }
                    int32_t fps = 0;
                    if (AMediaFormat_getInt32(fmt, AMEDIAFORMAT_KEY_FRAME_RATE, &fps) && fps > 0) {
                        bink->fps_num = (uint32_t)fps;
                        bink->fps_den = 1;
                    }
                    int64_t dur_us = 0;
                    if (AMediaFormat_getInt64(fmt, AMEDIAFORMAT_KEY_DURATION, &dur_us) && dur_us > 0) {
                        bink->duration_us = dur_us;
                        bink->frame_count = (uint32_t)((dur_us * (int64_t)bink->fps_num) / (1000000LL * (int64_t)bink->fps_den));
                    }
                    found_video = true;
                }
            }
            AMediaFormat_delete(fmt);
        }

        if (!found_video) {
#if defined(__ANDROID__)
            __android_log_print(ANDROID_LOG_WARN, "ACOrigins",
                                "BinkOpen: no video track in %s (audio_tracks=%u), using blank frames",
                                path.c_str(), audio_tracks);
#endif
            AMediaExtractor_delete(bink->extractor);
            bink->extractor = nullptr;
            bink->width = 1920;
            bink->height = 1080;
            generate_blank_frame(bink.get());
        } else {
#if defined(__ANDROID__)
            __android_log_print(ANDROID_LOG_INFO, "ACOrigins",
                                "BinkOpen: opened %s (%ux%u @ %u/%u fps, mime=%s, est_frames=%u, audio_tracks=%u [STUB:no-audio]) [REAL:video-open]",
                                path.c_str(), bink->width, bink->height, bink->fps_num, bink->fps_den,
                                bink->video_mime.c_str(), bink->frame_count, audio_tracks);
#endif
            bink->decoder_thread = std::thread(bink_decoder_loop, bink.get());
        }
    }

    // Allocate handle
    for (size_t i = 0; i < g_binks.size(); ++i) {
        if (!g_bink_in_use[i]) {
            g_binks[i] = std::move(bink);
            g_bink_in_use[i] = true;
            return reinterpret_cast<uint64_t>(i + 1);
        }
    }

    g_binks.push_back(std::move(bink));
    g_bink_in_use.push_back(true);
    return reinterpret_cast<uint64_t>(g_binks.size());
}

AC_EXPORT void BinkClose(uint64_t handle) {
    if (!handle) return;
    size_t idx = reinterpret_cast<size_t>(handle) - 1;

    std::lock_guard<std::mutex> lk(g_bink_mutex);
    if (idx >= g_binks.size() || !g_bink_in_use[idx] || !g_binks[idx]) return;

    BinkHandle* bink = g_binks[idx].get();

    // Stop decoder thread
    bink->thread_running = false;
    if (bink->decoder_thread.joinable()) {
        bink->decoder_thread.join();
    }

    if (bink->extractor) {
        AMediaExtractor_delete(bink->extractor);
        bink->extractor = nullptr;
    }

    g_binks[idx].reset();
    g_bink_in_use[idx] = false;
}

AC_EXPORT int BinkDoFrame(uint64_t handle) {
    if (!handle) return 0;
    size_t idx = reinterpret_cast<size_t>(handle) - 1;

    std::lock_guard<std::mutex> lk(g_bink_mutex);
    if (idx >= g_binks.size() || !g_bink_in_use[idx] || !g_binks[idx]) return 0;

    BinkHandle* bink = g_binks[idx].get();
    if (!bink->playing || bink->paused) return 0;

    // In real implementation, this would decode one frame
    // For Phase 3 bring-up, just advance frame counter
    if (bink->extractor && !bink->eof) {
        // Wait for frame ready (with timeout)
        std::unique_lock<std::mutex> flk(bink->frame_mutex);
        if (!bink->frame_ready) {
            bink->frame_cv.wait_for(flk, std::chrono::milliseconds(33));
        }
        bink->frame_ready = false;
    }
    bink->current_frame++;

    return 1;
}

AC_EXPORT int BinkNextFrame(uint64_t handle) {
    if (!handle) return 0;
    size_t idx = reinterpret_cast<size_t>(handle) - 1;

    std::lock_guard<std::mutex> lk(g_bink_mutex);
    if (idx >= g_binks.size() || !g_bink_in_use[idx] || !g_binks[idx]) return 0;

    BinkHandle* bink = g_binks[idx].get();
    return bink->playing ? 1 : 0;
}

AC_EXPORT int BinkWait(uint64_t handle) {
    if (!handle) return 0;
    size_t idx = reinterpret_cast<size_t>(handle) - 1;

    std::lock_guard<std::mutex> lk(g_bink_mutex);
    if (idx >= g_binks.size() || !g_bink_in_use[idx] || !g_binks[idx]) return 0;

    BinkHandle* bink = g_binks[idx].get();
    // Frame rate limiting
    int frame_time_ms = (1000 * bink->fps_den) / bink->fps_num;
    std::this_thread::sleep_for(std::chrono::milliseconds(frame_time_ms));
    return 1;
}

AC_EXPORT int BinkCopyToBuffer(uint64_t handle, void* buffer, uint32_t pitch, uint32_t height, uint32_t format, uint32_t flags) {
    if (!handle || !buffer) return 0;
    size_t idx = reinterpret_cast<size_t>(handle) - 1;

    std::lock_guard<std::mutex> lk(g_bink_mutex);
    if (idx >= g_binks.size() || !g_bink_in_use[idx] || !g_binks[idx]) return 0;

    BinkHandle* bink = g_binks[idx].get();

    // Copy current frame to buffer (assume B8G8R8A8 32-bit)
    uint8_t* dst = static_cast<uint8_t*>(buffer);
    const uint8_t* src = bink->blank_frame.data();
    uint32_t copy_height = std::min(height, bink->height);
    uint32_t copy_width = std::min(pitch / 4, bink->width);

    for (uint32_t y = 0; y < copy_height; ++y) {
        std::memcpy(dst + y * pitch, src + y * bink->width * 4, copy_width * 4);
    }

    return 1;
}

AC_EXPORT void BinkSetVolume(uint64_t handle, int volume) {
    if (!handle) return;
    size_t idx = reinterpret_cast<size_t>(handle) - 1;

    std::lock_guard<std::mutex> lk(g_bink_mutex);
    if (idx >= g_binks.size() || !g_bink_in_use[idx] || !g_binks[idx]) return;

    BinkHandle* bink = g_binks[idx].get();
    bink->volume = volume / 10000.0f; // Bink uses 0-10000
}

AC_EXPORT void BinkSetSpeakerVolumes(uint64_t handle, int num_speakers, const int* volumes) {
    // Not implemented for Phase 3
    (void)handle; (void)num_speakers; (void)volumes;
}

AC_EXPORT void BinkPause(uint64_t handle, int pause) {
    if (!handle) return;
    size_t idx = reinterpret_cast<size_t>(handle) - 1;

    std::lock_guard<std::mutex> lk(g_bink_mutex);
    if (idx >= g_binks.size() || !g_bink_in_use[idx] || !g_binks[idx]) return;

    BinkHandle* bink = g_binks[idx].get();
    bink->paused = pause != 0;
}

AC_EXPORT void BinkGoto(uint64_t handle, uint32_t frame, int pause) {
    if (!handle) return;
    size_t idx = reinterpret_cast<size_t>(handle) - 1;

    std::lock_guard<std::mutex> lk(g_bink_mutex);
    if (idx >= g_binks.size() || !g_bink_in_use[idx] || !g_binks[idx]) return;

    BinkHandle* bink = g_binks[idx].get();
    bink->current_frame = frame;
    bink->paused = pause != 0;

    // Seek in extractor if available
    if (bink->extractor) {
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
    if (!handle || !info) return 0;
    // Fill minimal frame buffer info
    return 1;
}
AC_EXPORT int BinkRegisterFrameBuffers(uint64_t handle, void* buffers) { (void)handle; (void)buffers; return 1; }
AC_EXPORT int BinkShouldSkip(uint64_t handle) { (void)handle; return 0; }
AC_EXPORT int BinkOpenXAudio27(uint64_t handle, void* xaudio2) { (void)handle; (void)xaudio2; return 1; }
AC_EXPORT int BinkOpenXAudio28(uint64_t handle, void* xaudio2) { (void)handle; (void)xaudio2; return 1; }

} // extern "C"

} // namespace acshim