#!/usr/bin/env python3
"""Reusable headless Bink 2 (.bk2) -> Android-safe H.264/AAC (.mp4) batch converter.

Uses RAD Video Tools (radvideo64.exe BinkConv) strictly for Bink 2 video decoding
(splitting long clips with /Include(s-e) so temp raw AVIs stay safely below 2 GiB),
and FFmpeg for H.264 yuv420p (+faststart) encoding and binkaudio_dct -> stereo AAC
extraction (with a BinkConv /NoVideo .wav fallback if needed).

All generated .mp4 / .avi / .wav intermediates remain local and gitignored.
"""

from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BINKALPHA_FLAG = 0x00100000
DEFAULT_RAD = r"C:\Program Files (x86)\RADVideo\radvideo64.exe"
DEFAULT_SRC = r"E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\videos"
DEFAULT_OUT = r"F:\AC-ORIGIN\phase3\assets\videos"


def parse_bk2_header(path: Path) -> dict:
    with path.open("rb") as f:
        hdr = f.read(44)
    if len(hdr) < 44 or hdr[:3] != b"KB2":
        raise ValueError(f"Not a Bink 2 file (sig={hdr[:4]!r}): {path}")
    sig = hdr[:4].decode("latin1", "replace")
    (
        file_size,
        frames,
        _largest,
        _frames2,
        width,
        height,
        fps_num,
        fps_den,
        flags,
        num_tracks,
    ) = struct.unpack_from("<10I", hdr, 4)
    return {
        "sig": sig,
        "file_size": file_size,
        "frames": frames,
        "width": width,
        "height": height,
        "fps_num": fps_num or 30,
        "fps_den": fps_den or 1,
        "flags": flags,
        "num_tracks": num_tracks,
        "has_alpha": bool(flags & BINKALPHA_FLAG),
    }


def probe_video_streams(ffprobe: str, path: Path) -> list[dict]:
    cmd = [
        ffprobe,
        "-v",
        "error",
        "-show_entries",
        "stream=index,codec_type,codec_name,width,height,sample_rate,channels,r_frame_rate,nb_frames",
        "-of",
        "compact=p=0:nk=0",
        str(path),
    ]
    out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
    streams: list[dict] = []
    for line in out.splitlines():
        if not line.strip():
            continue
        item: dict[str, str] = {}
        for tok in line.split("|"):
            if "=" in tok:
                k, v = tok.split("=", 1)
                item[k] = v
        streams.append(item)
    return streams


def run_rad_binkconv(rad: Path, args: list[str], timeout_s: int) -> None:
    # Do not attach redirected stdout/stderr pipes to the RAD GUI binary.
    proc = subprocess.Popen(
        [str(rad), "BinkConv", *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        rc = proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired as exc:
        proc.kill()
        proc.wait(timeout=5)
        raise RuntimeError(f"radvideo64.exe BinkConv timed out after {timeout_s}s: {args}") from exc
    if rc != 0:
        raise RuntimeError(f"radvideo64.exe BinkConv exited rc={rc}: {args}")


def convert_one(
    src: Path,
    dst: Path,
    rad: Path,
    ffmpeg: str,
    ffprobe: str,
    max_chunk_mb: int,
    crf: int,
    preset: str,
    overwrite: bool,
    dry_run: bool,
    timeout_s: int,
) -> dict:
    info = parse_bk2_header(src)
    if info["has_alpha"]:
        return {"status": "skipped_alpha", "src": str(src), "dst": str(dst), "info": info}
    if dst.exists() and dst.stat().st_size > 0 and not overwrite:
        return {"status": "skipped_exists", "src": str(src), "dst": str(dst), "bytes": dst.stat().st_size, "info": info}

    w, h, frames = info["width"], info["height"], info["frames"]
    bytes_per_frame = max(1, w * h * 3)
    max_bytes = max_chunk_mb * 1024 * 1024
    chunk_frames = max(1, min(frames or 1, max_bytes // bytes_per_frame))
    ranges: list[tuple[int, int]] = []
    start = 1
    total = max(1, frames)
    while start <= total:
        end = min(total, start + chunk_frames - 1)
        ranges.append((start, end))
        start = end + 1

    if dry_run:
        return {
            "status": "dry_run",
            "src": str(src),
            "dst": str(dst),
            "chunks": len(ranges),
            "info": info,
        }

    dst.parent.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    tmp_root = Path(tempfile.mkdtemp(prefix="binkconv_", dir=str(dst.parent)))
    try:
        chunk_mp4s: list[Path] = []
        # Pad odd dimensions (e.g. 415x233 Abilities clips) to even so libx264 yuv420p succeeds cleanly.
        vf = "pad=ceil(iw/2)*2:ceil(ih/2)*2"
        for idx, (s_fr, e_fr) in enumerate(ranges):
            avi_path = tmp_root / f"chunk_{idx:03d}.avi"
            cmp4_path = tmp_root / f"chunk_{idx:03d}.mp4"
            rad_args = [str(src), str(avi_path), "/NoAudio"]
            if len(ranges) > 1:
                rad_args.append(f"/Include({s_fr}-{e_fr})")
            rad_args.extend(["/O", "/#"])
            run_rad_binkconv(rad, rad_args, timeout_s=timeout_s)
            if not avi_path.exists() or avi_path.stat().st_size == 0:
                raise RuntimeError(f"Missing chunk AVI after BinkConv: {avi_path}")
            ff_cmd = [
                ffmpeg,
                "-hide_banner",
                "-loglevel",
                "error",
                "-y",
                "-i",
                str(avi_path),
                "-vf",
                vf,
                "-an",
                "-c:v",
                "libx264",
                "-preset",
                preset,
                "-crf",
                str(crf),
                "-pix_fmt",
                "yuv420p",
                "-g",
                "60",
                "-video_track_timescale",
                "90000",
                str(cmp4_path),
            ]
            subprocess.check_call(ff_cmd)
            avi_path.unlink(missing_ok=True)
            chunk_mp4s.append(cmp4_path)

        # Concat encoded video chunks (or reuse single chunk directly).
        if len(chunk_mp4s) == 1:
            vid_mp4 = chunk_mp4s[0]
        else:
            list_txt = tmp_root / "chunks.txt"
            list_txt.write_text(
                "\n".join(f"file '{p.as_posix()}'" for p in chunk_mp4s) + "\n",
                encoding="utf-8",
            )
            vid_mp4 = tmp_root / "video_only.mp4"
            subprocess.check_call(
                [
                    ffmpeg,
                    "-hide_banner",
                    "-loglevel",
                    "error",
                    "-y",
                    "-f",
                    "concat",
                    "-safe",
                    "0",
                    "-i",
                    str(list_txt),
                    "-c",
                    "copy",
                    str(vid_mp4),
                ]
            )

        # Audio handling: extract track 0 directly via FFmpeg binkaudio_dct; fall back to RAD WAV.
        audio_input: Path | None = None
        if info["num_tracks"] > 0:
            if info["num_tracks"] > 1:
                print(
                    f"  NOTE: {src.name} has {info['num_tracks']} audio tracks; mapping primary track 0",
                    flush=True,
                )
            audio_m4a = tmp_root / "audio_t0.m4a"
            try:
                subprocess.check_call(
                    [
                        ffmpeg,
                        "-hide_banner",
                        "-loglevel",
                        "error",
                        "-y",
                        "-i",
                        str(src),
                        "-map",
                        "0:a:0",
                        "-vn",
                        "-ac",
                        "2",
                        "-ar",
                        "48000",
                        "-c:a",
                        "aac",
                        "-b:a",
                        "192k",
                        str(audio_m4a),
                    ]
                )
                audio_input = audio_m4a
            except subprocess.CalledProcessError:
                wav_path = tmp_root / "audio_t0.wav"
                run_rad_binkconv(
                    rad,
                    [str(src), str(wav_path), "/NoVideo", "/InputTrack0", "/OutputSndRate48000", "/O", "/#"],
                    timeout_s=timeout_s,
                )
                if wav_path.exists() and wav_path.stat().st_size > 0:
                    audio_input = wav_path

        out_tmp = tmp_root / "final.mp4"
        mux_cmd = [ffmpeg, "-hide_banner", "-loglevel", "error", "-y", "-i", str(vid_mp4)]
        if audio_input is not None:
            mux_cmd.extend(["-i", str(audio_input), "-map", "0:v:0", "-map", "1:a:0", "-c:v", "copy"])
            if audio_input.suffix.lower() == ".m4a":
                mux_cmd.extend(["-c:a", "copy"])
            else:
                mux_cmd.extend(["-ac", "2", "-ar", "48000", "-c:a", "aac", "-b:a", "192k"])
            mux_cmd.append("-shortest")
        else:
            mux_cmd.extend(["-map", "0:v:0", "-c:v", "copy"])
        mux_cmd.extend(["-movflags", "+faststart", str(out_tmp)])
        subprocess.check_call(mux_cmd)

        # Verify output streams before moving into place.
        streams = probe_video_streams(ffprobe, out_tmp)
        has_v = any(s.get("codec_type") == "video" for s in streams)
        if not has_v:
            raise RuntimeError(f"Output MP4 missing video stream: {dst}")
        shutil.move(str(out_tmp), str(dst))
        elapsed = time.time() - t0
        return {
            "status": "converted",
            "src": str(src),
            "dst": str(dst),
            "bytes": dst.stat().st_size,
            "chunks": len(ranges),
            "audio": audio_input is not None,
            "elapsed_s": round(elapsed, 2),
            "info": info,
            "streams": streams,
        }
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


def discover_clips(
    src_dir: Path,
    only: list[str] | None,
    include_abilities: bool,
    include_locales: bool,
) -> list[str]:
    if only:
        return [o.replace("\\", "/").lstrip("/") for o in only]
    rels: list[str] = []
    for dp, _dn, fn in os.walk(src_dir):
        for name in sorted(fn):
            if not name.lower().endswith(".bk2"):
                continue
            full = Path(dp) / name
            rel = full.relative_to(src_dir).as_posix()
            parts = rel.split("/")
            if len(parts) > 1:
                top = parts[0].lower()
                if top == "abilities" and not include_abilities:
                    continue
                if top != "abilities" and top != "en" and not include_locales:
                    continue
            rels.append(rel)
    return sorted(rels)


def main() -> int:
    ap = argparse.ArgumentParser(description="Batch convert Bink 2 (.bk2) to Android-safe H.264/AAC (.mp4)")
    ap.add_argument("--src-dir", default=DEFAULT_SRC, help="Read-only source videos directory")
    ap.add_argument("--out-dir", default=DEFAULT_OUT, help="Gitignored output videos directory")
    ap.add_argument("--rad", default=DEFAULT_RAD, help="Path to radvideo64.exe")
    ap.add_argument("--only", nargs="*", help="Specific relative .bk2 paths under --src-dir")
    ap.add_argument("--include-abilities", action="store_true", help="Include Abilities/*.bk2 when scanning")
    ap.add_argument("--include-locales", action="store_true", help="Include non-en locale subfolders when scanning")
    ap.add_argument("--max-chunk-mb", type=int, default=1600, help="Max raw BGR24 AVI chunk size in MiB (< 2 GiB)")
    ap.add_argument("--crf", type=int, default=20, help="libx264 CRF quality (default 20)")
    ap.add_argument("--preset", default="veryfast", help="libx264 preset (default veryfast)")
    ap.add_argument("--timeout", type=int, default=300, help="Per-chunk BinkConv timeout in seconds")
    ap.add_argument("--overwrite", action="store_true", help="Overwrite existing .mp4 files")
    ap.add_argument("--dry-run", action="store_true", help="Inspect headers and chunk plans without converting")
    args = ap.parse_args()

    src_dir = Path(args.src_dir)
    out_dir = Path(args.out_dir)
    rad = Path(args.rad)
    ffmpeg = shutil.which("ffmpeg")
    ffprobe = shutil.which("ffprobe")
    if not rad.exists():
        print(f"ERROR: RAD Video Tools not found: {rad}", file=sys.stderr)
        return 2
    if not ffmpeg or not ffprobe:
        print("ERROR: ffmpeg/ffprobe not found on PATH", file=sys.stderr)
        return 2
    if not src_dir.exists():
        print(f"ERROR: source directory not found: {src_dir}", file=sys.stderr)
        return 2

    rels = discover_clips(src_dir, args.only, args.include_abilities, args.include_locales)
    print(f"Discovered {len(rels)} .bk2 clip(s) under {src_dir}", flush=True)
    ok = skip = err = alpha = 0
    for rel in rels:
        src = src_dir / rel
        if not src.exists():
            print(f"[MISS] {rel}", flush=True)
            err += 1
            continue
        dst_rel = Path(rel).with_suffix(".mp4")
        dst = out_dir / dst_rel
        try:
            res = convert_one(
                src=src,
                dst=dst,
                rad=rad,
                ffmpeg=ffmpeg,
                ffprobe=ffprobe,
                max_chunk_mb=args.max_chunk_mb,
                crf=args.crf,
                preset=args.preset,
                overwrite=args.overwrite,
                dry_run=args.dry_run,
                timeout_s=args.timeout,
            )
        except Exception as exc:
            print(f"[FAIL] {rel}: {exc}", flush=True)
            err += 1
            continue
        st = res["status"]
        info = res["info"]
        if st == "converted":
            ok += 1
            print(
                f"[OK] {rel} -> {dst_rel.as_posix()} "
                f"({info['width']}x{info['height']} f={info['frames']} chunks={res['chunks']} "
                f"audio={int(res['audio'])} sz={res['bytes']:,d} B dt={res['elapsed_s']}s)",
                flush=True,
            )
        elif st == "skipped_alpha":
            alpha += 1
            print(f"[ALPHA-SKIP] {rel} (flags=0x{info['flags']:x})", flush=True)
        elif st == "skipped_exists":
            skip += 1
            print(f"[EXISTS] {dst_rel.as_posix()} ({res['bytes']:,d} B)", flush=True)
        else:
            print(
                f"[PLAN] {rel} -> {dst_rel.as_posix()} "
                f"({info['width']}x{info['height']} f={info['frames']} chunks={res['chunks']} trk={info['num_tracks']})",
                flush=True,
            )
    print(f"Summary: converted={ok} exists={skip} alpha_skipped={alpha} failed={err}", flush=True)
    return 1 if err else 0


if __name__ == "__main__":
    raise SystemExit(main())
