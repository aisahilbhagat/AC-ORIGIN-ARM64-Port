"""Phase 1 Step 1: PE32+ decomposition, IAT partitioning, stub generation.

Reads ACOrigins.exe and every co-located DLL in read-only mode.
Outputs:
  phase1/output/pe_manifest.json
  phase1/output/iat_classification.json
  phase1/stubs/<bucket>/<module>.{hpp,cpp} + .def + README/CMakeLists
"""
from __future__ import annotations

import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

TARGET_DIR = r"E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins"
OUT_DIR = r"F:\AC-ORIGIN\phase1\output"
STUB_DIR = r"F:\AC-ORIGIN\phase1\stubs"
WORK_DIR = r"F:\AC-ORIGIN\work"

BUCKET_WIN32 = "WIN32_CORE_OS"
BUCKET_GFX = "GRAPHICS_AND_AUDIO"
BUCKET_ONLINE = "ONLINE_AND_PLATFORM"
BUCKET_VENDOR = "VENDOR_EXTENSIONS"

BUCKET_ROUTING = {
    BUCKET_WIN32: "phase3_linux_android_ndk_shim",
    BUCKET_GFX: "phase4_arm64_dxvk_vulkan13_audio",
    BUCKET_ONLINE: "offline_no_network_stub",
    BUCKET_VENDOR: "phase1_noop_stub",
}

# Explicit module rules are evaluated in order. Patterns are lowercase regexes.
MODULE_RULES = [
    (r"^(uplay|steam_api|steamclient|winhttp|wininet|ws2_32|wsock32|ws2help|iphlpapi|dnsapi|netapi32|wininet)", BUCKET_ONLINE),
    (r"^(tobii|gfsdk)", BUCKET_VENDOR),
    (r"^(d3d11|d3d9|d3d10|d3d12|dxgi|d3dcompiler|opengl32|glu32|amd_ags|bink2w64|binkw|winmm|dsound|xaudio2|x3daudio|windowscodecs|gpudatabase|nvapi|atidxx|amdxc)", BUCKET_GFX),
]

# Kernel32/ntdll symbol subcategories. First match wins.
WIN32_SYMBOL_RULES = [
    ("thread_sync", r"(SRWLock|CriticalSection|Mutex|Semaphore|Event|WaitFor|WaitOn|SignalObject|Thread|Tls|Fls|ConditionVariable|InitOnce|Interlocked|Sleep|SwitchTo|ResumeThread|SuspendThread|GetCurrentThread|SetThread|CreateThread|ExitThread|Fiber|Ums|TimerQueue|CreateTimer|SetWaitable|CancelWaitable|ReleaseMutex|OpenMutex|OpenEvent|OpenSemaphore|CreateSemaphore)"),
    ("virtual_memory", r"(Virtual|Heap|MapView|UnmapView|FlushInstructionCache|FlushView|GlobalAlloc|GlobalFree|LocalAlloc|LocalFree|GetSystemInfo|GetNativeSystemInfo|GetProcessHeap|Alloc|SizeOfHeap|Protect|WriteProcessMemory|ReadProcessMemory)"),
    ("file_io", r"(File|ReadFile|WriteFile|CreateFile|OpenFile|CloseHandle|FindFirst|FindNext|FindClose|MoveFile|DeleteFile|CopyFile|ReplaceFile|DeviceIoControl|GetFile|SetFile|FlushFile|LockFile|UnlockFile|CreateIoCompletionPort|GetQueuedCompletionStatus|PostQueuedCompletionStatus|Overlapped|CancelIo|GetOverlappedResult|SetEndOfFile|SetFilePointer|GetDiskFreeSpace|GetDriveType|GetVolumeInformation|CreateDirectory|RemoveDirectory|GetTempPath|GetTempFileName|GetFullPathName|GetLongPathName|GetShortPathName|SearchPath|GetModuleFileName|GetModuleHandle|LoadLibrary|FreeLibrary|GetProcAddress|DisableThreadLibraryCalls)"),
    ("process", r"(Process|Job|Pipe|Console|CommandLine|Environment|ExitProcess|TerminateProcess|GetExitCode|CreateToolhelp|Process32|GetStartupInfo|SetErrorMode|GetLastError|SetLastError|SetUnhandledExceptionFilter|UnhandledExceptionFilter|SetConsole|GetConsole|AttachConsole|FreeConsole|AllocConsole|GetCommandLine|GetEnvironment|ExpandEnvironment|SetEnvironment|GetComputerName|GetUserName|GetVersion|GetTickCount|QueryPerformance|GetSystemTime|GetLocalTime|FileTime|SystemTimeTo|LocalTimeTo|GetTimeZone|GetLocale|GetACP|GetOEMCP|GetCPInfo|IsValidCodePage|GetStringType|MultiByteToWideChar|WideCharToMultiByte|LCMapString|CompareString|GetDateFormat|GetTimeFormat|EnumSystem|GetUserDefault|GetSystemDefault|GetWindowsDirectory|GetSystemDirectory|GetCurrentDirectory|SetCurrentDirectory|GetCurrentProcess|GetCurrentProcessId|OpenProcess|GetPriorityClass|SetPriorityClass|GetThreadPriority|SetThreadPriority|GetProcessTimes|GetThreadTimes|QueryFullProcessImageName|IsWow64Process|GetProductInfo|VerifyVersionInfo|Rtl|Wer|Dbg|DebugBreak|OutputDebugString|RaiseException|UnhandledException|AddVectoredException|RemoveVectoredException|SetThreadStackGuarantee|GetSystemFirmwareTable|EnumSystemFirmware|PowerCreateRequest|PowerSetRequest|PowerClearRequest|GetSystemPowerStatus|SetThreadExecutionState)"),
    ("crypto_security", r"(Crypt|BCrypt|NCrypt|Cert|SChannel|Sspi|Cred|Lsa|ConvertSid|GetToken|OpenProcessToken|AccessCheck|Privilege|SecurityDescriptor|InitializeSecurity|QuerySecurity|SetSecurity)"),
    ("library_loader", r"(LoadLibrary|GetProcAddress|FreeLibrary|GetModuleHandle|GetModuleFileName|DisableThreadLibraryCalls|AddDllDirectory|SetDefaultDllDirectories|EnumResource|FindResource|LoadResource|LockResource|SizeofResource|UpdateResource|BeginUpdateResource|EndUpdateResource)"),
    ("ui_input", r"(GetMessage|PeekMessage|DispatchMessage|TranslateMessage|PostMessage|SendMessage|DefWindowProc|RegisterClass|CreateWindow|DestroyWindow|ShowWindow|UpdateWindow|SetWindow|GetWindow|FindWindow|EnumWindows|SetCapture|ReleaseCapture|GetCapture|SetFocus|GetFocus|GetKeyState|GetAsyncKeyState|GetCursorPos|SetCursorPos|ClipCursor|ShowCursor|SetCursor|LoadCursor|SetTimer|KillTimer|MessageBox|DialogBox|CreateDialog|EndDialog|GetDlgItem|SetDlgItem|SendDlgItem|CheckDlgButton|IsDlgButton|EnableWindow|SetWindowLong|GetWindowLong|SetWindowPos|GetClientRect|GetWindowRect|MapWindowPoints|ScreenToClient|ClientToScreen|InvalidateRect|BeginPaint|EndPaint|GetDC|ReleaseDC|FillRect|DrawText|SetBkMode|SetTextColor|GetSystemMetrics|SystemParametersInfo|MonitorFrom|GetMonitorInfo|EnumDisplay|ChangeDisplay|SetWindowsHook|CallNextHook|UnhookWindowsHook|RegisterHotKey|UnregisterHotKey|GetKeyboardLayout|GetKeyboardState|MapVirtualKey|ToUnicode|VkKeyScan|GetMenuItem|CreateMenu|DestroyMenu|SetMenu|TrackPopupMenu|AppendMenu|InsertMenu|ModifyMenu|RemoveMenu|CheckMenuItem|EnableMenuItem|CreateAccelerator|TranslateAccelerator|LoadString|LoadIcon|LoadImage|LoadBitmap|CopyImage|DestroyIcon|DestroyCursor|RegisterClipboard|OpenClipboard|CloseClipboard|EmptyClipboard|SetClipboardData|GetClipboardData|IsClipboardFormatAvailable|EnumClipboardFormats|GetClipboardFormatName|SetClipboardViewer|ChangeClipboardChain)"),
    ("graphics_gdi", r"(BitBlt|StretchBlt|CreateCompatible|CreateDIBSection|CreateBitmap|CreateFont|CreatePen|CreateBrush|CreatePalette|SelectObject|DeleteObject|DeleteDC|GetObject|GetDIBits|SetDIBits|GetPixel|SetPixel|TextOut|ExtTextOut|GetTextExtent|GetTextMetrics|GetCharABC|GetGlyph|EnumFont|AddFont|RemoveFont|ChoosePixelFormat|SetPixelFormat|DescribePixelFormat|SwapBuffers|wgl|CreateSolidBrush|CreatePatternBrush|CreateHatchBrush|CreateRectRgn|CreateEllipticRgn|CreatePolygonRgn|CombineRgn|FillRgn|FrameRgn|PaintRgn|SelectClipRgn|SetROP2|SetBkColor|SetTextAlign|SetMapMode|SetViewport|SetWindowOrg|SetWindowExt|SetWorldTransform|ModifyWorldTransform|GetDeviceCaps|GetStockObject|GetSysColor|SetSysColors|DrawEdge|DrawFrameControl|DrawState|GradientFill|AlphaBlend|TransparentBlt|MaskBlt|PlgBlt)"),
]

MODULE_SUBCATEGORY = {
    "user32.dll": "ui_input",
    "gdi32.dll": "graphics_gdi",
    "advapi32.dll": "registry_security",
    "shell32.dll": "shell",
    "shlwapi.dll": "shell",
    "ole32.dll": "com",
    "oleaut32.dll": "com",
    "comctl32.dll": "ui_controls",
    "psapi.dll": "process",
    "setupapi.dll": "device_setup",
    "version.dll": "version_info",
    "pdh.dll": "performance",
    "wtsapi32.dll": "terminal_services",
    "hid.dll": "input_hid",
    "dinput8.dll": "input_directinput",
    "xinput9_1_0.dll": "input_xinput",
    "dbghelp64.dll": "debug_help",
    "dbghelp.dll": "debug_help",
    "dbdata.dll": "database_runtime",
    "oo2core_4_win64.dll": "compression_oodle",
    "windowscodecs.dll": "imaging_wic",
    "gpudatabase_win64.dll": "gpu_database",
    "d3d11.dll": "d3d11",
    "d3d9.dll": "d3d9_legacy",
    "dxgi.dll": "dxgi",
    "d3dcompiler_47.dll": "shader_compiler",
    "opengl32.dll": "opengl_legacy",
    "amd_ags_x64.dll": "amd_gpu_services",
    "bink2w64.dll": "bink_video_audio",
    "winmm.dll": "audio_legacy",
    "uplay_r1_loader64.dll": "uplay_platform",
    "steam_api64.dll": "steam_platform",
    "ws2_32.dll": "winsock",
    "iphlpapi.dll": "network_helpers",
    "tobii.gameintegration.dll": "tobii_eye_tracking",
    "gfsdk_aftermath_lib.x64.dll": "nvidia_aftermath",
}

ROUTING_HINTS = [
    (r"CreateIoCompletionPort|GetQueuedCompletionStatus|PostQueuedCompletionStatus", "phase3: io_uring completion queue + eventfd"),
    (r"ReadFileEx|WriteFileEx|OVERLAPPED|GetOverlappedResult|CancelIo", "phase3: io_uring async file I/O"),
    (r"AcquireSRWLock|ReleaseSRWLock|TryAcquireSRWLock|InitializeSRWLock", "phase3: pthread_rwlock_t"),
    (r"CriticalSection|EnterCriticalSection|LeaveCriticalSection|TryEnterCriticalSection", "phase3: pthread_mutex_t"),
    (r"CreateEvent|SetEvent|ResetEvent|WaitForSingleObject|WaitForMultipleObjects|WaitOnAddress|WakeByAddress", "phase3: pthread_cond_t / futex"),
    (r"CreateThread|ExitThread|GetCurrentThread|SetThread|TlsAlloc|TlsGetValue|TlsSetValue|FlsAlloc|FlsGetValue|FlsSetValue", "phase3: pthread_create / thread_local"),
    (r"Interlocked|CompareExchange|Exchange|FetchAdd|Increment|Decrement", "phase2: std::atomic acquire/release"),
    (r"VirtualAlloc|VirtualFree|VirtualProtect|VirtualQuery|MapViewOfFile|UnmapViewOfFile", "phase3: mmap/mprotect/munmap"),
    (r"GetSystemInfo|GetNativeSystemInfo|GlobalMemoryStatus|GetLogicalProcessor", "phase3: sysconf / /proc"),
    (r"d3d11|D3D11|DXGI|dxgi", "phase4: DXVK / Vulkan 1.3 ARM64"),
    (r"CreateDXGIFactory|EnumAdapters|GetAdapterDesc|CheckInterfaceSupport", "phase4: Vulkan physical-device enumeration"),
    (r"D3DCompile|D3DReflect", "phase4: glslang/DXC offline shader compilation"),
    (r"UPLAY_|SteamAPI_|SteamInternal_|Steam", "offline: deterministic no-op / false / empty list"),
    (r"getaddrinfo|connect|WSA|socket|send|recv|select|WinHttp|Internet", "offline: no-op + ENETUNREACH"),
    (r"Tobii_|GameIntegration", "phase1: no-op stub; eye tracking disabled"),
    (r"GFSDK_Aftermath", "phase1: no-op stub; GPU crash dumps disabled"),
    (r"Bink|bink", "phase4: Bink video/audio substitute or software decode"),
    (r"Oodle|oo2", "phase3: Oodle decompression shim"),
    (r"WIC|CreateDecoder|CreateEncoder|IWIC", "phase4: Android bitmap/NDK image decoder"),
]


def bucket_for_module(module: str) -> tuple[str, str]:
    m = module.lower()
    for pattern, bucket in MODULE_RULES:
        if re.search(pattern, m):
            return bucket, "explicit_module_rule"
    if m in MODULE_SUBCATEGORY:
        return BUCKET_WIN32, "co_located_support_module"
    return BUCKET_WIN32, "unknown_module_default_os"


def classify_symbol(module: str, symbol: str | None, ordinal: int | None) -> dict:
    module_l = module.lower()
    sym = symbol or f"Ordinal_{ordinal}"
    bucket, module_reason = bucket_for_module(module)
    subcategory = MODULE_SUBCATEGORY.get(module_l)
    confidence = "high" if module_reason == "explicit_module_rule" else "medium"

    if bucket == BUCKET_WIN32:
        if module_l in ("kernel32.dll", "ntdll.dll"):
            for sub, pattern in WIN32_SYMBOL_RULES:
                if re.search(pattern, sym, re.IGNORECASE):
                    subcategory = sub
                    break
            else:
                subcategory = "os_misc"
        elif module_l in MODULE_SUBCATEGORY:
            subcategory = MODULE_SUBCATEGORY[module_l]
        else:
            subcategory = "os_support"
            confidence = "low"
    elif bucket == BUCKET_GFX:
        if module_l in MODULE_SUBCATEGORY:
            subcategory = MODULE_SUBCATEGORY[module_l]
        else:
            subcategory = "graphics_audio"
    elif bucket == BUCKET_ONLINE:
        if module_l in MODULE_SUBCATEGORY:
            subcategory = MODULE_SUBCATEGORY[module_l]
        else:
            subcategory = "online_platform"
    elif bucket == BUCKET_VENDOR:
        subcategory = MODULE_SUBCATEGORY.get(module_l, "vendor_extension")

    routing_hint = None
    for pattern, hint in ROUTING_HINTS:
        if re.search(pattern, module + " " + sym, re.IGNORECASE):
            routing_hint = hint
            break

    stub_required = bucket in (BUCKET_ONLINE, BUCKET_VENDOR)
    if stub_required:
        routing = "phase1_noop_stub"
    else:
        routing = BUCKET_ROUTING[bucket]

    return {
        "bucket": bucket,
        "subcategory": subcategory,
        "module_bucket_reason": module_reason,
        "confidence": confidence,
        "stub_required": stub_required,
        "routing": routing,
        "routing_hint": routing_hint,
    }


def discover_modules() -> list[dict]:
    mods = []
    for name in sorted(os.listdir(TARGET_DIR)):
        path = os.path.join(TARGET_DIR, name)
        if not os.path.isfile(path):
            continue
        low = name.lower()
        if not (low.endswith(".exe") or low.endswith(".dll")):
            continue
        if low == "7za.exe":
            # Bundled archive utility, not part of the game/runtime module set.
            continue
        with open(path, "rb") as f:
            magic = f.read(2)
        if magic != b"MZ":
            continue
        role = "main_executable" if low == "acorigins.exe" else "co_located_module"
        mods.append({"file_name": name, "path": path, "role": role, "size": os.path.getsize(path)})
    return mods


def main() -> int:
    os.makedirs(OUT_DIR, exist_ok=True)
    os.makedirs(STUB_DIR, exist_ok=True)
    os.makedirs(WORK_DIR, exist_ok=True)

    modules = discover_modules()
    manifest_modules = []
    all_imports = []
    module_summaries = []
    parse_errors = []
    present_modules = {m["file_name"].lower() for m in modules}

    try:
        import lief
        lief_version = str(lief.__version__)
    except Exception as exc:
        lief_version = f"unavailable: {exc}"

    for mod in modules:
        try:
            info = common.parse_pe(mod["path"])
        except Exception as exc:
            parse_errors.append({"file_name": mod["file_name"], "error": repr(exc)})
            continue
        info["role"] = mod["role"]
        info["lief_cross_check"] = None
        try:
            import lief
            b = lief.parse(mod["path"])
            if b is not None:
                info["lief_cross_check"] = {
                    "format": str(getattr(b, "format", "PE")),
                    "sections": len(b.sections),
                    "imports": len(getattr(b, "imports", [])),
                    "exported_functions": len(getattr(b, "exported_functions", [])),
                    "imagebase": hex(int(getattr(b.optional_header, "imagebase", 0))),
                    "sections_match": len(b.sections) == len(info["sections"]),
                }
        except Exception as exc:
            info["lief_cross_check"] = {"error": repr(exc)}

        import_count = 0
        delay_count = 0
        for group in info["imports"]:
            for imp in group["imports"]:
                import_count += 1
                cls = classify_symbol(group["module"], imp["name"], imp["ordinal"])
                row = {
                    "file_name": mod["file_name"],
                    "module": group["module"],
                    "symbol": imp["name"],
                    "display_symbol": imp["name"] or f"Ordinal_{imp['ordinal']}",
                    "ordinal": imp["ordinal"],
                    "hint": imp["hint"],
                    "iat_va": imp["iat_va"],
                    "iat_rva": imp["iat_rva"],
                    "delay_load": False,
                    **cls,
                }
                all_imports.append(row)
        for group in info["delay_imports"]:
            for imp in group["imports"]:
                delay_count += 1
                cls = classify_symbol(group["module"], imp["name"], imp["ordinal"])
                row = {
                    "file_name": mod["file_name"],
                    "module": group["module"],
                    "symbol": imp["name"],
                    "display_symbol": imp["name"] or f"Ordinal_{imp['ordinal']}",
                    "ordinal": imp["ordinal"],
                    "hint": imp["hint"],
                    "iat_va": imp["iat_va"],
                    "iat_rva": imp["iat_rva"],
                    "delay_load": True,
                    **cls,
                }
                all_imports.append(row)

        imported_modules = sorted({g["module"] for g in info["imports"]} | {g["module"] for g in info["delay_imports"]})
        missing = sorted(m for m in imported_modules if m.lower() not in present_modules and not m.lower().startswith(("api-ms-", "ext-ms-")))
        info["import_summary"] = {
            "modules": imported_modules,
            "module_count": len(imported_modules),
            "import_count": import_count,
            "delay_import_count": delay_count,
            "missing_co_located_modules": missing,
        }
        module_summaries.append({
            "file_name": mod["file_name"],
            "role": mod["role"],
            "machine": info["machine"],
            "subsystem": info["optional_header"]["subsystem"],
            "image_base": info["optional_header"]["image_base"],
            "entry_point_rva": info["optional_header"]["address_of_entry_point"],
            "size": info["size"],
            "sha256": info["sha256"],
            "sections": len(info["sections"]),
            "exports": len(info["exports"]),
            "imports": import_count,
            "delay_imports": delay_count,
            "import_modules": imported_modules,
            "missing_co_located_modules": missing,
            "pdata_rva": info["exception_directory"]["virtual_address"],
            "pdata_size": info["exception_directory"]["size"],
            "pdata_entries": info["exception_directory"]["size"] // 12 if info["exception_directory"]["size"] >= 12 else 0,
            "cfg_function_count": info["cfg_function_table"]["count"],
        })
        # Keep the manifest manageable: full import detail lives in iat_classification.json.
        info["imports_detail_location"] = "iat_classification.json"
        info["imports"] = [
            {
                "module": g["module"],
                "count": len(g["imports"]),
                "symbols": [i["name"] or f"Ordinal_{i['ordinal']}" for i in g["imports"]],
            }
            for g in info["imports"]
        ]
        info["delay_imports"] = [
            {
                "module": g["module"],
                "count": len(g["imports"]),
                "symbols": [i["name"] or f"Ordinal_{i['ordinal']}" for i in g["imports"]],
            }
            for g in info["delay_imports"]
        ]
        manifest_modules.append(info)

    # Bucket aggregation.
    bucket_summary = {}
    for bucket in (BUCKET_WIN32, BUCKET_GFX, BUCKET_ONLINE, BUCKET_VENDOR):
        rows = [r for r in all_imports if r["bucket"] == bucket]
        bucket_summary[bucket] = {
            "import_count": len(rows),
            "unique_symbols": len({r["display_symbol"] for r in rows}),
            "modules": sorted({r["module"] for r in rows}),
            "stub_modules": sorted({r["module"] for r in rows if r["stub_required"]}),
            "routing": BUCKET_ROUTING[bucket],
        }

    main_imports = [r for r in all_imports if r["file_name"].lower() == "acorigins.exe"]
    iat = {
        "schema": "ac-origins-phase1-iat-classification-v1",
        "generated_utc": common.utc_now(),
        "target": TARGET_DIR,
        "image_base": 0x140000000,
        "bucket_count": 4,
        "buckets": bucket_summary,
        "summary": {
            "files_analyzed": len(manifest_modules),
            "imports_total": len(all_imports),
            "main_exe_imports": len(main_imports),
            "delay_imports_total": sum(1 for r in all_imports if r["delay_load"]),
            "stub_required_total": sum(1 for r in all_imports if r["stub_required"]),
            "unique_stub_symbols": len({(r["module"], r["display_symbol"]) for r in all_imports if r["stub_required"]}),
        },
        "module_summaries": module_summaries,
        "imports": all_imports,
        "parse_errors": parse_errors,
        "notes": [
            "All 4 buckets are exhaustive; unknown modules deterministically fall back to WIN32_CORE_OS with low confidence and are listed in module_bucket_reason.",
            "IAT RVAs are normalized to the PE image base; pefile reports the same slots as VAs.",
            "Delay-load imports are classified from the delay import descriptor, not merged into the regular IAT.",
        ],
    }
    with open(os.path.join(OUT_DIR, "iat_classification.json"), "w", encoding="utf-8") as f:
        json.dump(iat, f, indent=2, ensure_ascii=False)

    manifest = {
        "schema": "ac-origins-phase1-pe-manifest-v1",
        "generated_utc": common.utc_now(),
        "target_dir": TARGET_DIR,
        "main_executable": "ACOrigins.exe",
        "tools": {
            "python": sys.version.split()[0],
            "pefile": getattr(__import__("pefile"), "__version__", "unknown"),
            "lief": lief_version,
            "capstone": getattr(__import__("capstone"), "__version__", "unknown"),
            "networkx": getattr(__import__("networkx"), "__version__", "unknown"),
        },
        "modules": manifest_modules,
        "summary": {
            "modules_analyzed": len(manifest_modules),
            "dll_modules": sum(1 for m in manifest_modules if m["role"] == "co_located_module"),
            "total_file_bytes": sum(m["size"] for m in manifest_modules),
            "total_sections": sum(len(m["sections"]) for m in manifest_modules),
            "total_exports": sum(len(m["exports"]) for m in manifest_modules),
            "total_imports": sum(m["import_summary"]["import_count"] for m in manifest_modules),
            "total_delay_imports": sum(m["import_summary"]["delay_import_count"] for m in manifest_modules),
            "total_pdata_entries": sum((m["exception_directory"]["size"] // 12) for m in manifest_modules if m["exception_directory"]["size"] >= 12),
            "pdata_main_exe_entries": next((m["exception_directory"]["size"] // 12 for m in manifest_modules if m["file_name"].lower() == "acorigins.exe"), 0),
        },
        "ignored_files": [
            {"file_name": "7za.exe", "reason": "bundled archive utility, not a game/runtime module"},
            {"file_name": "uplay_r1_loader64.cdx", "reason": "non-PE data file"},
            {"file_name": "steam_api64.dll", "reason": "delay-load dependency referenced by ACOrigins.exe but not present in the co-located directory"},
        ],
        "parse_errors": parse_errors,
    }
    with open(os.path.join(OUT_DIR, "pe_manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)

    with open(os.path.join(WORK_DIR, "iat_classification.json"), "w", encoding="utf-8") as f:
        json.dump(iat, f, separators=(",", ":"), ensure_ascii=False)

    generate_stubs(all_imports)
    print(json.dumps({
        "modules": len(manifest_modules),
        "imports": len(all_imports),
        "buckets": {k: v["import_count"] for k, v in bucket_summary.items()},
        "stub_required": iat["summary"]["stub_required_total"],
    }, indent=2))
    return 0


# ---------------- stub generation ----------------
def _stub_group_dir(bucket: str) -> str:
    return os.path.join(STUB_DIR, bucket.lower())


def _module_stub_base(module: str) -> str:
    base = re.sub(r"\.(dll|exe)$", "", module, flags=re.IGNORECASE)
    return common.sanitize_ident(base)


def generate_stubs(main_imports: list[dict]) -> None:
    grouped: dict[str, list[dict]] = {}
    for row in main_imports:
        if not row["stub_required"]:
            continue
        grouped.setdefault(row["module"], []).append(row)

    if not grouped:
        return

    # Deduplicate by module+symbol, deterministic order.
    seen_global = {}
    for module, rows in grouped.items():
        unique = {}
        for r in rows:
            key = r["display_symbol"]
            unique.setdefault(key, r)
        grouped[module] = [unique[k] for k in sorted(unique)]

    header_includes = []
    cpp_includes = []
    module_entries = []

    for module in sorted(grouped):
        rows = grouped[module]
        base = _module_stub_base(module)
        bucket = rows[0]["bucket"]
        outdir = _stub_group_dir(bucket)
        os.makedirs(outdir, exist_ok=True)
        hpp_name = f"{base}.hpp"
        cpp_name = f"{base}.cpp"
        def_name = f"{base}.def"
        guard = f"REA_PHASE1_STUB_{base.upper()}_HPP"

        c_rows = [r for r in rows if common.is_c_identifier(r["display_symbol"])]
        mangled_rows = [r for r in rows if not common.is_c_identifier(r["display_symbol"])]

        with open(os.path.join(outdir, hpp_name), "w", encoding="utf-8", newline="\n") as f:
            f.write("// Auto-generated Phase 1 no-op ABI skeletons. Do not edit by hand.\n")
            f.write(f"// Module: {module}\n// Bucket: {bucket}\n")
            f.write("// ABI note: argument/return types are intentionally opaque. Replace with\n")
            f.write("// recovered signatures in Phase 2; calling-convention compatibility is x64 SysV/MS-x64.\n")
            f.write(f"#ifndef {guard}\n#define {guard}\n\n#include <cstdint>\n\n")
            f.write('extern "C" {\n')
            for r in c_rows:
                sym = r["display_symbol"]
                f.write(f"// bucket={r['bucket']} subcategory={r['subcategory']} iat_rva=0x{r['iat_rva']:X}\n")
                f.write(f"std::uintptr_t {sym}(std::uintptr_t = 0, ...) noexcept;\n")
            for r in mangled_rows:
                sym = r["display_symbol"]
                stub = "REA_STUB_" + common.sanitize_ident(base) + "_" + common.sanitize_ident(sym)
                f.write(f"// C++ mangled export {sym} -> .def alias {stub}\n")
                f.write(f"std::uintptr_t {stub}(std::uintptr_t = 0, ...) noexcept;\n")
            f.write('} // extern "C"\n\n')
            f.write(f"#endif // {guard}\n")

        with open(os.path.join(outdir, cpp_name), "w", encoding="utf-8", newline="\n") as f:
            f.write("// Auto-generated Phase 1 no-op ABI skeletons.\n")
            f.write(f'#include "{hpp_name}"\n\n')
            f.write('extern "C" {\n')
            for r in c_rows:
                sym = r["display_symbol"]
                f.write(f"std::uintptr_t {sym}(std::uintptr_t, ...) noexcept {{ return 0; }}\n")
            for r in mangled_rows:
                sym = r["display_symbol"]
                stub = "REA_STUB_" + common.sanitize_ident(base) + "_" + common.sanitize_ident(sym)
                f.write(f"std::uintptr_t {stub}(std::uintptr_t, ...) noexcept {{ return 0; }}\n")
            f.write('} // extern "C"\n')

        with open(os.path.join(outdir, def_name), "w", encoding="utf-8", newline="\r\n") as f:
            f.write(f"LIBRARY {module}\nEXPORTS\n")
            for r in c_rows:
                f.write(f"  {r['display_symbol']}\n")
            for r in mangled_rows:
                sym = r["display_symbol"]
                stub = "REA_STUB_" + common.sanitize_ident(base) + "_" + common.sanitize_ident(sym)
                f.write(f'  "{sym}"={stub}\n')

        header_includes.append((bucket, hpp_name))
        cpp_includes.append((bucket, cpp_name))
        module_entries.append({
            "module": module,
            "bucket": bucket,
            "header": f"{bucket.lower()}/{hpp_name}",
            "source": f"{bucket.lower()}/{cpp_name}",
            "def": f"{bucket.lower()}/{def_name}",
            "symbols": len(rows),
            "c_symbols": len(c_rows),
            "mangled_symbols": len(mangled_rows),
        })

    # Aggregate header.
    with open(os.path.join(STUB_DIR, "phase1_stubs.hpp"), "w", encoding="utf-8", newline="\n") as f:
        f.write("// Auto-generated aggregate of Phase 1 no-op stubs.\n#pragma once\n\n")
        last = None
        for bucket, hpp in sorted(header_includes):
            if bucket != last:
                f.write(f"// {bucket}\n")
                last = bucket
            f.write(f'#include "{bucket.lower()}/{hpp}"\n')

    with open(os.path.join(STUB_DIR, "README.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write("# Phase 1 online/platform and vendor no-op stubs\n\n")
        f.write("Generated from the actual IAT of `ACOrigins.exe` and its co-located\n")
        f.write("runtime modules. These are ABI-opaque\n")
        f.write("placeholders intended to make the imported surface explicit and linkable;\n")
        f.write("they are not behavioral reimplementations. Each symbol returns 0 and does\n")
        f.write("nothing. Replace signatures and semantics in Phase 2/3.\n\n")
        f.write("## Modules\n\n")
        for e in module_entries:
            f.write(f"- `{e['module']}` ({e['bucket']}): {e['symbols']} symbols "
                    f"({e['c_symbols']} C, {e['mangled_symbols']} C++ mangled) -> `{e['header']}`\n")
        f.write("\n## Build\n\n")
        f.write("Compile each `.cpp` as C++20 and link the resulting objects, or build the\n")
        f.write("provided CMake target. For DLL replacement, use the generated `.def` files;\n")
        f.write("the Tobii C++ constructor is exported through a `.def` alias because its\n")
        f.write("decorated name cannot be written as a C identifier.\n\n")
        f.write("## Important ABI caveat\n\n")
        f.write("The opaque `(uintptr_t, ...)` signatures are link-compatible on x86-64 for\n")
        f.write("integer/pointer arguments, but not for floating-point/vector arguments or\n")
        f.write("by-value structs. Phase 2 must recover exact prototypes from call sites and\n")
        f.write("RTTI before these stubs are used in anger.\n")

    with open(os.path.join(STUB_DIR, "CMakeLists.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write("cmake_minimum_required(VERSION 3.20)\nproject(rea_phase1_stubs LANGUAGES CXX)\n\n")
        f.write("set(CMAKE_CXX_STANDARD 20)\nset(CMAKE_CXX_STANDARD_REQUIRED ON)\n\n")
        for e in module_entries:
            target = "rea_stub_" + common.sanitize_ident(e["module"].replace(".", "_"))
            f.write(f"add_library({target} STATIC {e['source']})\n")
            f.write(f"target_include_directories({target} PUBLIC ${{CMAKE_CURRENT_SOURCE_DIR}})\n\n")

    with open(os.path.join(WORK_DIR, "stub_manifest.json"), "w", encoding="utf-8") as f:
        json.dump({"modules": module_entries}, f, indent=2)


if __name__ == "__main__":
    raise SystemExit(main())
