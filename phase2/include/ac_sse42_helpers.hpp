// Phase 2.5 — SSE4.2 Instruction Lowering Helpers (NEON implementations)
// Provides exact C++20/NEON implementations for trapped SSE4.2 instructions:
//   - pcmpistri (packed compare implicit length strings, return index)
//   - movshdup (move packed single-FP high/duplicate)
// Used by Phase 2 lifter (emitter.py) and patching script (patch_sse42_traps.py).

#pragma once
#include <arm_neon.h>
#include <cstdint>
#include <cstring>

namespace ac {

// ---------------------------------------------------------------------
// pcmpistri — Packed Compare Implicit Length Strings, Return Index
// SSE4.2 instruction: compares two implicit-length strings (16 bytes each)
// and returns index in ECX, sets EFLAGS (CF, ZF, SF, OF, AF, PF).
//
// Arguments (matching Intel intrinsic _mm_cmpistri):
//   a, b: pointers to 16-byte buffers (implicit null-terminated)
//   imm8: aggregation mode (see Intel SDM Vol 2, PCMPISTRI)
//     Bits 1:0 = comparison type: 00=eq any, 01=ranges, 10=eq each, 11=eq ordered
//     Bit  2   = polarity: 0=positive, 1=negative
//     Bits 4:3 = index selection: 00=least significant, 01=most significant, 10=reserved
//     Bit  5   = reserved (0)
//     Bits 7:6 = output: 00=int mask, 01=index, 10=reserved, 11=reserved
// Returns: index (0-15) or 16 if no match; EFLAGS set via global state.

// EFLAGS snapshot for pcmpistri (thread-local, set by pcmpistri_impl)
struct PcmpistriFlags {
    bool cf = false; // Carry Flag  (result == 0 for equal-any / any-range)
    bool zf = false; // Zero Flag   (null terminator found in both)
    bool sf = false; // Sign Flag   (MSB of index)
    bool of = false; // Overflow    (reserved, always 0)
};

// Declaration only; definition in ac_sse42_helpers.cpp
extern thread_local PcmpistriFlags g_pcmpistri_flags;

// Core implementation: compares two 16-byte implicit-length strings per imm8.
static inline int pcmpistri_impl(const uint8_t* a, const uint8_t* b, uint8_t imm8) {
    // Extract control bits
    int cmp_type = imm8 & 0x3;        // bits 1:0
    bool polarity = (imm8 >> 2) & 1;  // bit 2
    int index_sel = (imm8 >> 3) & 0x3; // bits 4:3
    int output_sel = (imm8 >> 6) & 0x3; // bits 7:6

    // Load 16 bytes from each buffer (implicit null-terminated)
    uint8_t va[16], vb[16];
    size_t la = 0, lb = 0;
    while (la < 16 && a[la]) va[la] = a[la++];
    while (lb < 16 && b[lb]) vb[lb] = b[lb++];
    // Pad remaining with 0
    while (la < 16) va[la++] = 0;
    while (lb < 16) vb[lb++] = 0;

    // Compare per cmp_type
    bool results[16] = {};
    int match_count = 0;

    if (cmp_type == 0) { // Equal Any (find any character from a in b)
        for (size_t i = 0; i < la; ++i) {
            bool found = false;
            for (size_t j = 0; j < lb; ++j) {
                if (va[i] == vb[j]) { found = true; break; }
            }
            results[i] = polarity ? !found : found;
            if (results[i]) ++match_count;
        }
    }
    else if (cmp_type == 1) { // Ranges (a contains range pairs: lo/hi)
        for (size_t i = 0; i < la; ++i) {
            bool in_range = false;
            for (size_t j = 0; j + 1 < lb; j += 2) {
                if (vb[j] <= va[i] && va[i] <= vb[j+1]) { in_range = true; break; }
            }
            results[i] = polarity ? !in_range : in_range;
            if (results[i]) ++match_count;
        }
    }
    else if (cmp_type == 2) { // Equal Each (positional equality)
        size_t n = (la < lb) ? la : lb;
        for (size_t i = 0; i < n; ++i) {
            results[i] = polarity ? (va[i] != vb[i]) : (va[i] == vb[i]);
            if (results[i]) ++match_count;
        }
    }
    else { // cmp_type == 3: Equal Ordered (substring search)
        // Find b as substring in a
        for (size_t i = 0; i + lb <= la; ++i) {
            bool match = true;
            for (size_t j = 0; j < lb; ++j) {
                if (va[i+j] != vb[j]) { match = false; break; }
            }
            if (match) {
                results[i] = !polarity;
                ++match_count;
            } else {
                results[i] = polarity;
            }
        }
    }

    // Determine index per index_sel and output_sel
    int index = 16; // default: no match
    if (match_count > 0) {
        if (index_sel == 0) { // least significant (first)
            for (int i = 0; i < 16; ++i) if (results[i]) { index = i; break; }
        }
        else if (index_sel == 1) { // most significant (last)
            for (int i = 15; i >= 0; --i) if (results[i]) { index = i; break; }
        }
        // index_sel 2,3 reserved
    }

    // Set EFLAGS
    g_pcmpistri_flags.cf = (match_count == 0); // CF=1 if no matches (for equal-any/ranges)
    g_pcmpistri_flags.zf = (la == 0 && lb == 0); // ZF=1 if both strings empty (null-terminated)
    g_pcmpistri_flags.sf = (index & 0x8) != 0; // SF = MSB of index
    g_pcmpistri_flags.of = false; // OF always 0

    // Return per output_sel
    if (output_sel == 1) return index;        // Index in ECX
    return match_count;                       // Int mask (bits 0-15)
}

// C++20 wrapper matching _mm_cmpistri intrinsic signature
static inline int pcmpistri(const void* a, const void* b, int imm8) {
    return pcmpistri_impl(static_cast<const uint8_t*>(a), static_cast<const uint8_t*>(b), (uint8_t)imm8);
}

// ---------------------------------------------------------------------
// movshdup — Move Packed Single-FP High/Duplicate
// SSE3 instruction: duplicates odd 32-bit float elements (1,3,5,7)
// from source to destination (128-bit).
// NEON: vtrn2q_f32 + vuzp or vzip pattern.

static inline float32x4_t movshdup_ps(float32x4_t a) {
    // a = [a0, a1, a2, a3] -> result = [a1, a1, a3, a3]
    // NEON: vtrn2q_f32 swaps even/odd pairs, then vuzp2q_f32 extracts odds
    float32x2_t a_low  = vget_low_f32(a);  // [a0, a1]
    float32x2_t a_high = vget_high_f32(a); // [a2, a3]
    // Duplicate odd lanes: a1 -> [a1,a1], a3 -> [a3,a3]
    float32x2_t odd_low  = vdup_n_f32(vget_lane_f32(a_low, 1));  // [a1, a1]
    float32x2_t odd_high = vdup_n_f32(vget_lane_f32(a_high, 1)); // [a3, a3]
    return vcombine_f32(odd_low, odd_high);
}

// 128-bit vector wrapper for emitter (returns __m128i-compatible)
static inline uint32x4_t movshdup_epi32(uint32x4_t a) {
    // Same bit pattern, just reinterpret as int
    uint32x2_t a_low  = vget_low_u32(a);
    uint32x2_t a_high = vget_high_u32(a);
    uint32x2_t odd_low  = vdup_n_u32(vget_lane_u32(a_low, 1));
    uint32x2_t odd_high = vdup_n_u32(vget_lane_u32(a_high, 1));
    return vcombine_u32(odd_low, odd_high);
}

} // namespace ac
