import json, os, re, shutil, subprocess, sys, hashlib
sys.dont_write_bytecode = True

ROOT = r"F:\AC-ORIGIN"
NDK = os.path.join(ROOT, "tools", "android-ndk-r27c")
BIN = os.path.join(NDK, "toolchains", "llvm", "prebuilt", "windows-x86_64", "bin")
CXX = os.path.join(BIN, "aarch64-linux-android29-clang++.cmd")
AR = os.path.join(BIN, "llvm-ar.exe")
NM = os.path.join(BIN, "llvm-nm.exe")
STUBS = os.path.join(ROOT, "phase1", "stubs")
OUT = os.path.join(ROOT, "phase2", "lib", "arm64-v8a")
BUILD = os.path.join(ROOT, "phase2", "build", "stubs")
LOG = os.path.join(ROOT, "phase2", "logs")
os.makedirs(OUT, exist_ok=True)
os.makedirs(BUILD, exist_ok=True)
os.makedirs(LOG, exist_ok=True)

MODULES = [
    ("GFSDK_Aftermath_Lib_x64", "vendor_extensions/GFSDK_Aftermath_Lib_x64.cpp", "GFSDK_Aftermath_Lib_x64.def"),
    ("IPHLPAPI", "online_and_platform/IPHLPAPI.cpp", "IPHLPAPI.def"),
    ("Tobii_GameIntegration", "vendor_extensions/Tobii_GameIntegration.cpp", "Tobii_GameIntegration.def"),
    ("WS2_32", "online_and_platform/WS2_32.cpp", "WS2_32.def"),
    ("steam_api64", "online_and_platform/steam_api64.cpp", "steam_api64.def"),
    ("uplay_r1_loader64", "online_and_platform/uplay_r1_loader64.cpp", "uplay_r1_loader64.def"),
]

def run(args):
    p = subprocess.run(args, capture_output=True, text=True, errors="replace")
    if p.returncode != 0:
        raise SystemExit("FAILED: " + " ".join(args) + "\n" + p.stdout[-4000:] + p.stderr[-4000:])
    return p.stdout + p.stderr

def def_exports(path):
    names = []
    for line in open(path, encoding="utf-8"):
        s = line.strip()
        if not s or s.upper().startswith("LIBRARY") or s.upper().startswith("EXPORTS"):
            continue
        if "=" in s:
            names.append(s.split("=", 1)[0].strip().strip('"'))
        else:
            names.append(s.strip('"'))
    return names

# ELF alias unit for the mangled MSVC Tobii constructor: an asm-labeled
# variadic wrapper definition materializes the exact decorated export name.
alias_cpp = os.path.join(BUILD, "tobii_alias.cpp")
open(alias_cpp, "w", encoding="utf-8").write(r'''
extern "C" unsigned long tobii_ctor_alias(unsigned long, ...) noexcept
    __asm__("??0InfiniteScreenSettings@GameIntegration@Tobii@@QEAA@XZ");
extern "C" unsigned long tobii_ctor_alias(unsigned long, ...) noexcept { return 0; }
''')

expected = {}
summary = {}
for mod, rel, deff in MODULES:
    src = os.path.join(STUBS, rel)
    obj = os.path.join(BUILD, mod + ".o")
    cmd = [CXX, "-c", src, "-o", obj, "-std=c++20", "-O2", "-fPIC",
           "-fvisibility=default", "-I", STUBS, "--target=aarch64-linux-android29"]
    run(cmd)
    objs = [obj]
    if mod == "Tobii_GameIntegration":
        alias_obj = os.path.join(BUILD, "tobii_alias.o")
        run([CXX, "-c", alias_cpp, "-o", alias_obj, "-std=c++20", "-O2", "-fPIC",
             "--target=aarch64-linux-android29"])
        objs.append(alias_obj)
    lib = os.path.join(OUT, "librea_stub_" + mod + ".a")
    if os.path.exists(lib):
        os.remove(lib)
    run([AR, "rcs", lib] + objs)
    exports = def_exports(os.path.join(STUBS, mod.split("_")[0] if False else os.path.dirname(rel), deff))
    expected[mod] = exports
    nmout = run([NM, "--defined-only", lib])
    defined = set()
    for line in nmout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] in ("T", "t", "W", "w", "D", "B", "R"):
            defined.add(parts[2])
    missing = [e for e in exports if e not in defined]
    extra = sorted(n for n in defined if n not in exports)
    summary[mod] = {"expected": len(exports), "defined": len(defined), "missing": missing,
                    "extra": extra, "lib_bytes": os.path.getsize(lib)}
    print(f"{mod}: expected={len(exports)} defined={len(defined)} missing={len(missing)} extra={len(extra)} bytes={os.path.getsize(lib)}")
    if missing:
        print("  MISSING:", missing[:8])

total_expected = sum(v["expected"] for v in summary.values())
total_defined = sum(v["defined"] for v in summary.values())
print("TOTAL expected", total_expected, "defined", total_defined)
json.dump(summary, open(os.path.join(LOG, "stub_symbol_audit.json"), "w"), indent=1)
