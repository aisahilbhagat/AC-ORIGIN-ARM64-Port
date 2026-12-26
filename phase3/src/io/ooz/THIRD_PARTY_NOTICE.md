# Third-Party Notice (`phase3/src/io/ooz`)

## 1. `kraken.cpp`, `lzna.cpp`, `bitknit.cpp`
- **Source:** https://github.com/zao/ooz (fork of https://github.com/powzix/ooz)
- **Commit:** `ff5aeb9e45e362e8d6bb1199aa82406285dd2a18` (2025-10-24)
- **Upstream origin:** https://github.com/powzix/ooz @ `05038060aa68f9187ae9923b2388ca8db40e58d1` (2019-02-13)
- **License:** **GNU General Public License v3.0 or later (GPL-3.0-or-later)** (per source header in `kraken.cpp`; neither upstream repo contains a separate `LICENSE` file).
- **Copyleft warning:** Because these decoder files are GPL-3.0-or-later, track this directory separately when preparing public releases or non-GPL documentation bundles.
- **Local modifications:**
  - `stdafx.h` replaced with a minimal ARM64 compatibility shim mapping the 31 `simde_mm_*` intrinsics used by `ooz` onto `phase2/include/sse2neon.h` and defining `OOZ_BUILD_DLL=1`.
  - `kraken.cpp`:
    - `OOZ_DLL_PUBLIC` emptied so `libacorigins.so` stays locked to the 5 symbols in `phase4/exports.map`.
    - Added `Lzb16_DecodeQuantum` (`decoder_type == 2`) in `Kraken_ParseHeader` and `Kraken_DecodeStep`.
    - Added `bool force_hdr = false` parameter to `Kraken_DecodeStep` and `Kraken_DecompressWindowed` helper for non-zero `decBufBase` sliding-window offsets.

## 2. `Lzb16_DecodeQuantum` (inside `kraken.cpp`)
- **Reference/port:** https://github.com/lvlvllvlvllvlvl/oozextract (`src/algorithm/lzb16.rs`)
- **Commit:** `f78768845bde41a7c528815e57660d5c5ceec369` (2026-12-21, v0.5.8)
- **License:** **MIT** (per `Cargo.toml`; note `oozextract` itself derives from `powzix/ooz`, so treat the combined `kraken.cpp` unit as **GPL-3.0-or-later**).
