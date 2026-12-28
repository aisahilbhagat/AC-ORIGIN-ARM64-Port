#!/usr/bin/env python3
"""Batch-translate DXBC blobs -> Vulkan 1.1 SPIR-V via ac_dxbc2spv.exe,
deduplicate duplicate OpDecorate ArrayStride emitted by vkd3d 2.2 on multi-SSBO CS,
validate every module with NDK spirv-val --target-env vulkan1.1, and pack SPAK shaders.pack.
"""
import argparse
import collections
import hashlib
import os
import struct
import subprocess
from concurrent.futures import ThreadPoolExecutor

SPAK_MAGIC = 0x4B415053
STAGE_ID = {"vs": 0, "ps": 1, "cs": 2, "gs": 3, "hs": 4, "ds": 5}


def fix_vkd3d_quirks(spv_bytes: bytes) -> tuple[bytes, bool]:
    """Fix two vkd3d 2.2 Vulkan 1.1 validation quirks without altering semantics:
    1) Remove duplicate OpDecorate <id> ArrayStride <n> instructions.
    2) Rewrite OpCompositeExtract %scalar_t %scalar 0 -> OpCopyObject %scalar_t %scalar.
    """
    if len(spv_bytes) < 20 or len(spv_bytes) % 4 != 0:
        return spv_bytes, False
    words = list(struct.unpack(f"<{len(spv_bytes)//4}I", spv_bytes))
    if words[0] != 0x07230203:
        return spv_bytes, False
    # Collect scalar type IDs (OpTypeBool=20, OpTypeInt=21, OpTypeFloat=22) and result types.
    scalar_types = set()
    val_types = {}
    i = 5
    n = len(words)
    while i < n:
        wc = words[i] >> 16
        op = words[i] & 0xFFFF
        if wc == 0 or i + wc > n:
            return spv_bytes, False
        if op in (20, 21, 22) and wc >= 2:
            scalar_types.add(words[i + 1])
        elif op == 61 and wc >= 4:  # OpLoad: res_type, res_id, ptr
            val_types[words[i + 2]] = words[i + 1]
        i += wc

    out = words[:5]
    seen_stride = set()
    changed = False
    i = 5
    while i < n:
        wc = words[i] >> 16
        op = words[i] & 0xFFFF
        # OpDecorate = 71, Decoration ArrayStride = 6
        if op == 71 and wc == 4 and words[i + 2] == 6:
            key = (words[i + 1], words[i + 3])
            if key in seen_stride:
                changed = True
                i += wc
                continue
            seen_stride.add(key)
        # OpCompositeExtract = 81: res_type, res_id, composite, idx0
        elif op == 81 and wc == 5 and words[i + 4] == 0:
            res_t = words[i + 1]
            src_id = words[i + 3]
            if res_t in scalar_types and val_types.get(src_id) == res_t:
                # OpCopyObject = 83, wc = 4
                out.extend([(4 << 16) | 83, res_t, words[i + 2], src_id])
                val_types[words[i + 2]] = res_t
                changed = True
                i += wc
                continue
        out.extend(words[i:i + wc])
        i += wc
    if not changed:
        return spv_bytes, False
    return struct.pack(f"<{len(out)}I", *out), True


def fnv64_hash(buf: bytes) -> int:
    h = 1469598103934665603
    mask = (1 << 64) - 1
    for b in buf:
        h ^= b
        h = (h * 1099511628211) & mask
    return h


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in-dir", default=r"F:\AC-ORIGIN\phase4\shader_dump_live")
    ap.add_argument("--out-dir", default=r"F:\AC-ORIGIN\phase4\shaders_spv_live")
    ap.add_argument("--pack", default=r"F:\AC-ORIGIN\phase4\shaders.pack")
    ap.add_argument("--compiler", default=r"F:\AC-ORIGIN\tools\vkd3d-build\ac_dxbc2spv.exe")
    ap.add_argument("--validator", default=r"F:\AC-ORIGIN\tools\android-ndk-r27c\shader-tools\windows-x86_64\spirv-val.exe")
    ap.add_argument("--workers", type=int, default=4)
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    files = sorted(f for f in os.listdir(args.in_dir) if f.endswith(".dxbc"))
    print(f"Translating {len(files)} DXBC blobs -> Vulkan 1.1 SPIR-V (workers={args.workers})...")

    def process(fn):
        stem = fn[:-5]
        h_hex, st = stem.rsplit("_", 1)
        dxbc_hash = int(h_hex, 16)
        inp = os.path.join(args.in_dir, fn)
        out = os.path.join(args.out_dir, stem + ".spv")
        if not os.path.exists(out):
            r1 = subprocess.run([args.compiler, inp, out], capture_output=True, text=True)
            if r1.returncode != 0:
                return (st, "comp_fail", dxbc_hash, None, "compile_error")
        with open(out, "rb") as f:
            raw = f.read()
        fixed, was_fixed = fix_vkd3d_quirks(raw)
        if was_fixed:
            with open(out, "wb") as f:
                f.write(fixed)
            raw = fixed
        r2 = subprocess.run([args.validator, "--target-env", "vulkan1.1", out], capture_output=True, text=True)
        if r2.returncode != 0:
            err = (r2.stderr.strip().splitlines() or ["val_err"])[0][:120]
            return (st, "val_fail", dxbc_hash, None, err)
        return (st, "ok_fixed" if was_fixed else "ok", dxbc_hash, raw, "")

    stats = collections.defaultdict(collections.Counter)
    errs = collections.Counter()
    entries = []  # (dxbc_hash, stage_id, spv_bytes)
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        for st, status, h, data, err in ex.map(process, files):
            stats[st][status] += 1
            if data is not None:
                entries.append((h, STAGE_ID.get(st, 0), data))
            elif err:
                errs[f"[{st}:{status}] {err}"] += 1

    total_ok = len(entries)
    print("\n=== Validation Summary (spirv-val --target-env vulkan1.1) ===")
    for st in sorted(stats):
        c = stats[st]
        ok = c["ok"] + c["ok_fixed"]
        print(f"  {st.upper()}: ok={ok} (dedup_fixed={c['ok_fixed']}) comp_fail={c['comp_fail']} val_fail={c['val_fail']}")
    print(f"TOTAL VALID: {total_ok} / {len(files)} ({100.0*total_ok/max(1,len(files)):.2f}%)")
    if errs:
        print("Top errors:")
        for k, v in errs.most_common(12):
            print(f"  {v:4d}x {k}")

    # Pack SPAK (header 32B, entries 28B, 4B-aligned SPIR-V blobs)
    entries.sort(key=lambda t: t[0])
    index_off = 32
    data_off = index_off + len(entries) * 28
    buf_parts = []
    idx_parts = []
    cur = 0
    for h, sid, spv in entries:
        sh = int.from_bytes(hashlib.blake2b(spv, digest_size=8).digest(), "little")
        idx_parts.append(struct.pack("<QQIIHH", h, sh, cur, len(spv), sid, 0))
        buf_parts.append(spv)
        cur += len(spv)
    header = struct.pack("<IIQQQ", SPAK_MAGIC, 1, len(entries), index_off, data_off)
    with open(args.pack, "wb") as f:
        f.write(header)
        for p in idx_parts:
            f.write(p)
        for p in buf_parts:
            f.write(p)
    sz = os.path.getsize(args.pack)
    print(f"\nPACKED: {args.pack} ({len(entries)} shaders, {sz:,} bytes / {sz/1048576:.2f} MiB)")


if __name__ == "__main__":
    main()
