# AC Origins Android Port — Asset Modding Map

**Generated:** 2026-12-12 07:07:16 UTC
**Target:** arm64-v8a / Android 29+ / AnvilNext 2.0

---

## 1. Path & Archive Topology

### Base Asset Root

`/sdcard/Android/data/com.acorigins.port/files/` (returned by `getExternalFilesDir(null)`)

### Override Resolution Order

```
<asset_root>/mods/<relative_path>   # Highest priority (user mods)
<asset_root>/<relative_path>         # Base tier pack
```

The engine calls `acshim::resolve_asset_path()` which:
1. Normalizes `\` → `/`
2. Strips drive prefixes (`C:/`) and leading `./`
3. Rejects `..` traversal
4. Checks `<asset_root>/mods/<norm_path>` first
5. Falls back to `<asset_root>/<norm_path>`

### Archive Mapping

| PC Source | Android Destination | Notes |
|-----------|---------------------|-------|
| `data/pc/forge/*.forge` | `<asset_root>/forge/*.forge` | Repacked with ASTC textures, mip stripping |
| `data/pc/videos/*.bk2` | `<asset_root>/videos/*.mp4` | H.265 transcoded, resolution scaled per tier |
| `data/pc/sound/*.pck` | `<asset_root>/audio/*.pck` | Wwise soundbanks, non-English filtered per tier |
| `data/pc/shaders/*.cso` | `<asset_root>/shaders.pack` | DXBC→SPIR-V indexed by 64-bit hash |

---

## 2. Container & Header Formats

### Repacked `.forge` / ASTC Texture Payload

```
struct ForgeHeader {
    uint32_t magic;           // 'FROG'
    uint32_t version;         // 2
    uint32_t file_count;
    uint32_t header_size;
    ForgeFileEntry files[];   // variable
};

struct ForgeFileEntry {
    uint64_t hash;            // xxHash64 of original path
    uint32_t offset;          // data offset in .forge
    uint32_t size;            // compressed size
    uint32_t flags;           // bit 0: is_texture
    uint32_t tex_info_idx;    // index into tex_info[] if is_texture
};

struct TextureInfo {
    uint16_t width, height;   // post-strip dimensions
    uint8_t mip_count;        // original mip count - stripped_mips
    uint8_t astc_block;       // 0=4x4, 1=5x5, 2=6x6, 3=8x8, 4=10x10, 5=12x12
    uint8_t format;           // 0=RGBA, 1=RGB, 2=RG, 3=R
    uint8_t stripped_mips;    // 0, 1, or 2 (per tier)
    uint32_t data_offset;     // ASTC payload offset
    uint32_t data_size;       // ASTC payload size
};
```

### `manifest.json` Chunk Schema

```json
{
  "tier": "profile_a",
  "config": {
    "astc_block": "4x4",
    "astc_block_ui": "4x4",
    "max_texture_dim": 2048,
    "stripped_mips": 1,
    "video_scale": "1600x900",
    "video_crf": 18,
    "video_preset": "slow"
  },
  "forge_files": [
    {
      "file": "main.forge",
      "total_size": 123456789,
      "chunks": [
        {"name": "main.forge.part000", "size": 268435456, "sha256": "..."},
        "..."
      ]
    }
  ],
  "video_files": [...],
  "shader_pack": "shaders.pack",
  "generated_utc": "2026-12-12T00:00:00Z"
}
```

### `shaders.pack` (DXBC Hash → SPIR-V Offset/Length Table)

```
struct ShaderPackHeader {
    uint32_t magic;       // 'SPAK'
    uint32_t version;     // 1
    uint64_t count;       // number of entries
    uint64_t index_off;   // offset to ShaderEntry[]
    uint64_t data_off;    // offset to concatenated SPIR-V blobs
};

struct ShaderEntry {
    uint64_t dxbc_hash;   // 64-bit hash of original DXBC bytecode
    uint64_t spirv_hash;  // SHA-256 of SPIR-V module (truncated to 64-bit)
    uint32_t offset;      // offset from data_off
    uint32_t length;      // SPIR-V module length in bytes
    uint16_t stage;       // 0=VS, 1=PS, 2=CS, 3=GS, 4=HS, 5=DS
    uint16_t flags;       // bit 0: stripped_debug_info
};
```

---

## 3. Tier Modding Specifications

### Profile A (Snapdragon 8+ Gen 1 / SM8475+, 12 GB+ RAM)

| Parameter | Value |
|-----------|-------|
| Max Texture Resolution | 2048×2048 (world), 4096×4096 (UI) |
| ASTC Block (world) | 4×4 |
| ASTC Block (UI/normal) | 4×4 |
| Mip Stripping | Mip 0 stripped (4K → 2K) |
| Video Scale | 1600×900 (Quality) / 1280×720 (Performance) |
| Dynamic Resolution | 100% → 75% (Quality), 100% (Performance) |
| Shadow Cascades | 4 |
| AO | Enabled |
| RAM Ceiling | 7.2 GB unified |

### Profile B (MediaTek MT6897 / Dimensity 8350 Apex, 7–8.5 GB RAM)

| Parameter | Value |
|-----------|-------|
| Max Texture Resolution | 1024×1024 |
| ASTC Block | 6×6 (world), 4×4 (UI) |
| Mip Stripping | Mip 0 stripped |
| Video Scale | 1280×720 |
| Dynamic Resolution | 90% |
| Shadow Cascades | 4 |
| AO | Disabled |
| Mali TBDR | `DONT_CARE` attachments |
| RAM Ceiling | 4.6 GB |

### Profile C (MediaTek MT6878 / Dimensity 7300 Energy, 5.2–6.5 GB RAM)

| Parameter | Value |
|-----------|-------|
| Max Texture Resolution | 1024×1024 (world), 512×512 (detail) |
| ASTC Block | 6×6 (world), 8×8 (detail) |
| Mip Stripping | Mip 0 & 1 stripped |
| Video Scale | 1280×720 |
| Dynamic Resolution | 75–85% |
| Shadow Cascades | 2 |
| AO | Disabled |
| RAM Ceiling | 3.2 GB |

---

## 4. Step-by-Step Modding Instructions

### Replacing a Texture

1. Identify the texture's original PC path (e.g., `data/pc/textures/terrain/ground_d.dds`)
2. Create replacement at target resolution (see tier max above)
3. Compress to ASTC using `astcenc`:
   ```bash
   astcenc -cl input.png output.astc 4x4 -medium
   ```
4. Place at `<asset_root>/mods/textures/terrain/ground_d.astc`
5. Update `manifest.json` chunk SHA-256 for the modified `.forge`
6. Re-chunk the `.forge` (256 MB chunks) and verify SHA-256 chain

### Replacing a SPIR-V Shader

1. Dump the original DXBC bytecode from PC `.cso` file
2. Compute 64-bit hash: `xxhash64(dxbc_bytes)`
3. Compile replacement GLSL/HLSL → SPIR-V:
   ```bash
   glslc shader.frag -o shader.frag.spv
   spirv-as shader.frag.spv.asm -o shader.frag.spv
   ```
4. Place at `<asset_root>/mods/shaders/<dxbc_hash>.spv`
5. The engine's `resolve_asset_path()` will pick up the modded SPIR-V via `shaders.pack` lookup

### Replacing Cutscene Video / Audio

1. Transcode replacement to H.265 MP4 at tier resolution:
   ```bash
   ffmpeg -i input.mp4 -vf scale=1600x900 -c:v libx265 -crf 18 -preset slow \
          -c:a aac -b:a 128k output.mp4
   ```
2. Place at `<asset_root>/mods/videos/intro.mp4`
3. For audio: replace `.pck` soundbank at `<asset_root>/mods/audio/` (non-English banks filtered per tier)

---

## 5. Memory Budget Guardrails

- **Profile A:** 7.2 GB unified (textures + shaders + video decode + audio + heap)
- **Profile B:** 4.6 GB (Mali TBDR `DONT_CARE` saves ~400 MB on G-buffer)
- **Profile C:** 3.2 GB (Mip 0/1 strip saves ~30% texture memory)

Exceeding budgets triggers OOM kill. Test with `adb shell dumpsys meminfo com.acorigins.port`.

---

## 6. Clean-Room Compliance

- No DRM bypass logic or proprietary DLLs
- All format specs derived from public documentation / clean-room analysis
- External tools: `ffmpeg`, `astcenc`, `vkd3d-shader`, `spirv-as` (user-provided)
- This document is safe for public GitHub publication