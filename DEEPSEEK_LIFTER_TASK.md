# Task Spec: Fix `.pdata`-Split Fallthrough Bug (+ Separate `leaf_step` Batch)

## Guardrails & Invariants (Read First)
- Workspace: `F:\AC-ORIGIN`. Python venv: `F:\AC-ORIGIN\tools\.venv\Scripts\python.exe`.
- Target: static x86-64 → ARM64 AOT port of `ACOrigins.exe` (`ImageBase = 0x140000000`, `SIZE_OF_IMAGE = 0x5761000`, `.text = [0x1000, 0x3492000)`).
- **DO NOT** run the full 142-shard rebuild or full `ninja` build inside this session.
- **DO NOT** edit: `phase2\include\ac_runtime.hpp`, `phase2\include\global_symbols.hpp`, `phase2\include\sse_xlate_wrap.hpp`, `phase2\exports.map`, `phase2\CMakeLists.txt`, or individual generated shards under `phase2\src\generated\`.
- **DO NOT** delete or modify any of the `393` existing `kRvaOverrides` entries in `phase2\src\runtime\runtime.cpp` for the first boot test (`CMakeLists.txt` and `link_sym.cmd` link with `-Wl,--allow-multiple-definition`, so `runtime.cpp.o` overrides win cleanly).
- Preserve deterministic ASCII LF output (`newline="\n"`), Win64 `c.rsp` balance (32-byte shadow space, `16n+8` on entry), non-volatile registers (`rbx`, `rbp`, `rsi`, `rdi`, `r12`–`r15`), existing `sub_XXXXXXXX` symbol names, and the exact 5-export gate (`JNI_OnLoad`, `ac_host_main`, `ac_input_inject_gamepad`, `ac_input_inject_mouse_delta`, `ac_register_touch_callback`).
- **DO NOT** revert existing SSE fixes in `phase2\scripts\lifter\emitter.py` (lines `121, 123, 147, 149, 736–808` already fix store operand direction and emit `xlate()`).
- Never read generated shard `.cpp` files in full (use targeted line slices or Python scripts).
- PowerShell is Windows PowerShell 5.1 (`;` not `&&`).

## Problem Scale & Header Side Effects
- PE `.pdata` (`IMAGE_DIRECTORY_ENTRY_EXCEPTION`, `273,579` entries) contains `140,689` split RVAs: `49,457` chained parents, `105,700` chained children, `380` overlapping ranges.
- `139 / 142` generated shards contain un-overridden split RVAs (`140,078` defs). Within BFS depth 6 of `sub_02BF1ED0`'s 45 remaining calls (`41` unique roots), `164` of `194` split functions are un-overridden.
- **Header/output impact of `phase2\scripts\run_full_codegen.ps1`:**
  - `ac_runtime.hpp` and `global_symbols.hpp`: **NOT touched** (only `emit_symbols.py` writes `global_symbols.hpp` / `*.inc` / `quarantined_stubs.cpp`).
  - `phase2\src\generated\vtable_thunks\part_000.cpp`: **regenerated** by line 35 (`lift_to_cpp20.py --side-units --no-clean`).
  - `batch_01_math_simd\part_007.cpp` and `part_008.cpp` rely on `phase2\scripts\patch_sse42_traps.py` (must run after codegen; `overnight_rebuild.ps1` does this automatically).
  - `phase2\CMakeLists.txt:44–45` uses `file(GLOB ... CONFIGURE_DEPENDS src/generated/*/*.cpp)`, so Ninja picks up shard changes automatically without deleting `phase2\build`.

## Exact Root Cause & Source Locations
The bug is in **`F:\AC-ORIGIN\phase2\scripts\lift_to_cpp20.py`** (NOT primarily `emitter.py`):
1. `lift_to_cpp20.py:350–359` (`main`): creates one isolated `Unit(rva, int(fn["end_rva"]), "function", bid, fn)` per `.pdata` `RUNTIME_FUNCTION` from `phase1\output\batches\batch_0*.json`. Never parses PE `.pdata` to group `UNW_FLAG_CHAININFO` (`0x04`) chains or overlapping ranges.
2. `lift_to_cpp20.py:109–126` (`disasm_normal`): disassembles only the single chunk `[unit.rva, unit.end)`.
3. `lift_to_cpp20.py:283–285` (`emit_unit`): when a chunk's last instruction is not `ret`/`retn`/`retf`/`retfq`/`jmp`/`ljmp`, it silently appends `return;`, dropping fallthrough into the next chained chunk and leaking `c.rsp`.
4. `phase2\scripts\lifter\emitter.py:220–228, 405–423, 438–455`: `in_func(target)` checks `self.cur_labels`, which only holds `[unit.rva, unit.end)`. Branches to chained/overlapping sibling chunks therefore emit `ac_dispatch(c, 0xTARGETull); return;` instead of `goto L_XXXXXXXX;`. (Once `lift_to_cpp20.py` merges sibling chunks into `unit.insns`, `collect_labels` and `emitter.py` handle them automatically.)
5. Reference `.pdata` chain walker: `C:\Users\sahil\.gemini\antigravity\brain\862152d2-5492-400c-9967-d298f2a03e61\scratch\pdata_chain.py`.
   - **Known caveat in `pdata_chain.py`:** its binary-search `find_rf` misses overlapping entries (e.g. `0x02E0FD10` has `02E0FD10-02E0FD36`, `02E0FD24-02E0FDAC`, `02E0FD36-02E0FDA4`). Scan raw sorted entries using `b < hi and e > lo`.

## Task A (Primary — Run First): Fix `.pdata`-Split Stitching in `lift_to_cpp20.py`
Do **not** mix Task B into Task A edits.

1. **Parse PE `.pdata` directly from `blob`** (`phase2\data\pe_image_blob.bin`, already loaded at `lift_to_cpp20.py:317` — no dependency on `ACOrigins.exe`):
   - Read `e_lfanew = struct.unpack_from("<I", blob, 0x3C)[0]`, verify `PE\0\0`, parse PE32+ Optional Header (`e_lfanew + 24`, magic `0x20B`), read `DATA_DIRECTORY[3]` (offset `e_lfanew + 24 + 112 + 3*8`): `(pdata_rva, pdata_size)`.
   - Extract all `(begin, end, unwind)` triples with `0 < begin < end <= TEXT_END`. Sort by `(begin, end)` and track prefix `max_end` for fast overlap queries (`b < hi and e > lo`).
2. **Walk chains accurately with cycle guard:**
   - If `unwind & 1` (`RUNTIME_FUNCTION_INDIRECT`): dereference `target = unwind & ~1` to read indirect `(b2, e2, u2)` (add `b2` to `seen` cycle guard).
   - Read `UNWIND_INFO` header `<BBBB` at `unwind`: `(ver_flags, prolog, count_codes, frame_reg)`.
   - If `(ver_flags >> 3) & 0x4` (`UNW_FLAG_CHAININFO`): read chained parent `RUNTIME_FUNCTION` at `unwind + 4 + ((count_codes + 1) & ~1) * 2` (bounds-checked against `len(blob)`).
   - Build reverse map `chain_children[root_begin]` = transitive list of all chained child `(b, e)` segments.
   - Also detect overlapping sibling ranges (`b < hi and e > lo`) whose chain root matches `root_begin` or whose range overlaps the primary chunk (handles `0x02E0FD10`).
3. **Stitch multi-chunk functions in `CodeGen`:**
   - For any `Unit` with `kind == "function"` whose `rva` is a chain root (has `chain_children`) or overlaps sibling `.pdata` entries, collect all segments `[(unit.rva, unit.end)] + chain_children + overlapping_siblings` (deduplicated, sorted by `(start, end)`).
   - Disassemble each segment excluding `self.table_ranges(unit.fn)` (and also merge `switch_tables` from child `fn` records if present). Deduplicate instructions by `insn.address` (handles overlapping bytes like `0x02E0FD24..0x02E0FD36`!), sort `unit.insns` by `insn.address`.
   - Rebuild `unit.labels = self.collect_labels(unit, merged_ranges)` over the full merged `unit.insns`.
   - **Important (keep non-contiguous fallthroughs exact):** if instruction `k` is not a terminator (`ret`/`retn`/`retf`/`retfq`/`jmp`/`ljmp`/`int3`/`ud2`/`hlt`) and `insns[k].address + insns[k].size != insns[k+1].address`, emit `goto L_<fallthrough_addr>;` right after instruction `k` if `fallthrough_addr` is in `unit.labels` (else `ac_dispatch(c, 0x<fallthrough_addr>ull); return;`). Also keep `fallthrough_addr` in `unit.labels` whenever `next_addr` jumps across a segment gap!
   - **Important (link compatibility — zero header drift):** keep emitting non-primary child RVAs (`sub_<child>`) as separate units in their original batch so `global_symbols.hpp` / `function_table.inc` stay valid. In `emit_unit()` lines `283–285`, if the final instruction of any non-terminal unit is **not** a terminator, emit `ac_dispatch(c, 0x<last_end>ull); return;` (or inline the continuation if `last_end` is not in `self.func_rvas`, avoiding dangling `return;` with leaked `c.rsp`). Wait: if a child is in `qset`, keep skipping it in `lift_to_cpp20.py` (`quarantined_stubs.cpp` owns it).
   - Check memory/speed: batch `batch_03_engine_core` runs in slices of 2,000 functions (`--offset/--limit`); parsing `.pdata` once per slice takes <0.5 s and stays well inside 12 GB RAM.

### 7 Hand-Verified Test Functions (Mandatory Before Finishing Task A)
All 7 currently have **zero** hits in `quarantine.json` and currently fail in `phase2\src\generated\`:

| Primary RVA | `.pdata` Chunks / Overlaps | Current Shard & Line | Current Bug |
|---|---|---|---|
| `0x02DCFFC0` | `02DCFFC0-02DCFFD3`, kids `02DCFFD3-02DD0075`, `02DD0075-02DD008C`, `02DD008C-02DD008D` | `batch_03_engine_core/part_114.cpp:74570` | drops fallthrough (`return;` after `sub rsp, 0x20`) |
| `0x02DE53B0` | `02DE53B0-02DE53DD`, kids `02DE53DD-02DE5414`, `02DE5414-02DE542C` | `batch_03_engine_core/part_114.cpp:100946` | drops fallthrough + external `ac_dispatch(0x2DE5414)` |
| `0x02E0FD10` | `02E0FD10-02E0FD36`, overlap `02E0FD24-02E0FDAC`, cold `02E0FD36-02E0FDA4` | `batch_03_engine_core/part_115.cpp:5296` | drops fallthrough + external `ac_dispatch(0x2E0FDA4)` |
| `0x02E108F0` | `02E108F0-02E10925`, kids `02E10925-02E109D8`, `02E109D8-02E109E3` | `batch_03_engine_core/part_115.cpp:6253` | drops fallthrough + external `ac_dispatch(0x2E109D8)` |
| `0x02E32A70` | `02E32A70-02E32A8C`, kids `02E32A8C-02E32AEA`, `02E32AEA-02E32AF5` | `batch_03_engine_core/part_115.cpp:44824` | drops fallthrough (leaked `-0x28` B × 5) + `ac_dispatch(0x2E32AEA)` |
| `0x02E447C0` | `02E447C0-02E447E1`, kids `02E447E1-02E44881`, `02E44881-02E44896` | `batch_03_engine_core/part_115.cpp:65332` | drops fallthrough + external `ac_dispatch(0x2E44881)` |
| `0x02E6B220` | `02E6B220-02E6B24B`, kids `02E6B24B-02E6B2B2`, `02E6B2B2-02E6B2CD` | `batch_03_engine_core/part_115.cpp:98012` | drops fallthrough + external `ac_dispatch(0x2E6B2B2)` |

*(Exact batch counts verified in `phase1\output\batches\`: `batch_01_math_simd`=17,964; `batch_02_crt_runtime`=14; `batch_03_engine_core`=253,492; `batch_04_physics_animation`=831; `batch_05_audio`=75; `batch_06_platform_online_io`=685; `batch_07_d3d11_render_frontend`=506.)*

### Verification Gate for Task A (Run Before Handing Back)
1. Dry-run **only** slices `part_114` (`--offset 228000 --limit 2000`) and `part_115` (`--offset 230000 --limit 2000`) into a scratch directory (do **not** overwrite `phase2\src\generated`):
   ```powershell
   $py = 'F:\AC-ORIGIN\tools\.venv\Scripts\python.exe'
   $out = 'F:\AC-ORIGIN\phase2\logs\lifter_canary'
   Remove-Item -Recurse -Force $out -ErrorAction SilentlyContinue
   & $py F:\AC-ORIGIN\phase2\scripts\lift_to_cpp20.py --batch batch_03_engine_core --offset 228000 --limit 2000 --out $out --no-clean
   & $py F:\AC-ORIGIN\phase2\scripts\lift_to_cpp20.py --batch batch_03_engine_core --offset 230000 --limit 2000 --out $out --no-clean
   ```
   *(Verify slice offsets contain all 7 RVAs; adjust `--offset` if `qset` shifts slice boundaries.)*
2. Assert programmatically on the canary `.cpp` files:
   - All 7 primary `sub_XXXXXXXX` functions are emitted once (zero duplicate definitions inside each shard).
   - None of the 7 end in bare `return;` without `c.rsp += 8` / tail `ac_dispatch`.
   - Internal sibling targets (`0x2DE5414`, `0x2E0FDA4`, `0x2E109D8`, `0x2E32AEA`, `0x2E44881`, `0x2E6B2B2`) emit `goto L_XXXXXXXX;` inside their primary function (not external `ac_dispatch`).
   - Run `patch_sse42_traps.py` compatibility check (do not alter `include "global_symbols.hpp"` line).
   - `git status` confirms `ac_runtime.hpp`, `global_symbols.hpp`, and `phase2\src\generated\*` are untouched.
3. **Compile ONE canary shard `.o`** using the exact flags from `phase2\CMakeLists.txt` (do **not** overwrite `phase2\build` object files):
   ```powershell
   $clang = 'F:\AC-ORIGIN\tools\android-ndk-r27c\toolchains\llvm\prebuilt\windows-x86_64\bin\clang++.exe'
   $sys = 'F:\AC-ORIGIN\tools\android-ndk-r27c\toolchains\llvm\prebuilt\windows-x86_64\sysroot'
   & $clang --target=aarch64-none-linux-android29 --sysroot=$sys -std=gnu++20 -O1 -g0 -DNDEBUG -fPIC -fno-strict-aliasing -ffunction-sections -fdata-sections -march=armv8-a+crypto -include F:/AC-ORIGIN/phase2/include/sse_xlate_wrap.hpp -IF:/AC-ORIGIN/phase2/include -IF:/AC-ORIGIN/phase2/src/shim -IF:/AC-ORIGIN/phase2/src/runtime -c F:/AC-ORIGIN/phase2/logs/lifter_canary/batch_03_engine_core/part_001.cpp -o F:/AC-ORIGIN/phase2/logs/lifter_canary/canary.o
   ```
   Expect exit code `0`. Remove `phase2\logs\lifter_canary\` when done (or keep summary log).

---

## Task B (Separate Follow-Up Pass — Do NOT Mix Into Task A)
Target file: `F:\AC-ORIGIN\phase2\src\runtime\runtime.cpp`.
- `leaf_step`: lines `17926–18613` (`0xC3` `ret` is at line `18044`; `is_term`, `tail_target`, `commit`).
- `leaf_dispatch`: lines `18615–18674` (on `is_term && !tail_target`, line `18666` executes `c.rsp += 8;`).
- Existing helpers:
  - `leaf_gpr_rd(const CPUContext& c, uint32_t reg, int w, bool has_rex)` (`17792–17799`)
  - `leaf_gpr_wr(CPUContext& c, uint32_t reg, uint64_t v, int w, bool has_rex)` (`17801–17820`; `w == 4` already zero-extends upper 32 bits via `*g[reg & 15] = (uint32_t)v;`)
  - `leaf_mem_rd(uint64_t ea, int w)` (`17822–17824`), `leaf_mem_wr(uint64_t ea, uint64_t v, int w)` (`17826–17831`)
  - `leaf_decode_modrm(const CPUContext& c, const uint8_t* m, uint32_t avail, uint8_t rex, bool commit, LeafModRM& out)` (`17843–17902`)
  - `atomic_xchg<T>(uint64_t a, T v)` in `ac_runtime.hpp:407–409` (wraps `__atomic_exchange_n((T*)xlate(a), v, __ATOMIC_SEQ_CST)`).
  - `resolve_ea(m, i, total)` and `reject_rsp_wr(reg, w)` are local lambdas inside `leaf_step` (`17958–17965`).

Implement both (in a separate commit/edit after Task A passes):
1. **`C2 imm16` (`ret imm16`)** — fixes `0x02ECCE20` (`c2 00 00`) and `0x02364A10` (`c2 00 00`):
   - In `leaf_step` right next to `if (op == 0xC3)` (line `18044`):
     - Require `avail - i >= 2`.
     - Read `uint16_t imm16; std::memcpy(&imm16, p + i, 2);`.
     - Set `is_term = true;`.
     - If `commit`: `c.rsp += imm16;` (`leaf_dispatch:18666` adds the remaining `8`, totaling `8 + imm16`).
     - Return `fin(i + 2, imm16);`.
2. **`86` / `87` (`xchg r/m, r`)** — fixes `8` hits (e.g. `0x00825FD0@0x00825FDA`):
   - Note: `0x86` is 8-bit (`mw = 1`), `0x87` is 16/32/64-bit (`mw = w`).
   - Decode ModRM via `leaf_decode_modrm(c, p + i, avail - i, rex, commit, m)`; `total = i + m.len`.
   - If `m.is_reg`: reject if `reject_rsp_wr(m.reg, mw) || reject_rsp_wr(m.rm, mw)`; on `commit`, read `a = leaf_gpr_rd(c, m.reg, mw, has_rex)` and `b = leaf_gpr_rd(c, m.rm, mw, has_rex)`, write swapped via `leaf_gpr_wr`.
   - If `!m.is_reg` (implicit `LOCK` on x86 memory `xchg`, even without `F0` prefix): reject if `reject_rsp_wr(m.reg, mw)`; on `commit`, `ea = resolve_ea(m, i, total)`, `val = leaf_gpr_rd(c, m.reg, mw, has_rex)`, call `atomic_xchg<uint{8,16,32,64}_t>(ea, (T)val)` (or `__atomic_exchange_n((T*)xlate(ea), (T)val, __ATOMIC_SEQ_CST)`), and write `old` back via `leaf_gpr_wr(c, m.reg, old, mw, has_rex)`.
   - Return `fin(total, 0);`.
- Verify Task B by compiling `CMakeFiles/acorigins.dir/src/runtime/runtime.cpp.o` only via `ninja.exe -d keeprsp -j 2` (do not run full shard build).
