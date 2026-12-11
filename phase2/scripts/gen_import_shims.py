#!/usr/bin/env python3
# Generate acimp_NNNN wrappers for the 1,658 IAT imports.
#
# Each wrapper marshals the MS x64 positional argument slots (RCX/RDX/R8/R9 +
# stack slots at rsp+0x28...) into a raw array, calls the curated host handler
# and publishes the result in RAX / XMM0. Handlers are declared with C linkage
# so the generated translation unit can call them unqualified.
import json, os, re, sys
sys.dont_write_bytecode = True

ROOT = r"F:\AC-ORIGIN"
P2 = os.path.join(ROOT, "phase2")
imports = json.load(open(os.path.join(P2, "data", "imports.json"), encoding="utf-8"))
imports.sort(key=lambda x: int(x["index"]))

SRC_FILES = [
    os.path.join(P2, "src", "shim", "host_core.cpp"),
    os.path.join(P2, "src", "shim", "host_win32.cpp"),
    os.path.join(P2, "src", "shim", "host_misc.cpp"),
]
known = set()
for f in SRC_FILES:
    text = open(f, encoding="utf-8").read()
    known.update(re.findall(r"sh_([A-Za-z0-9_]+)\(CPUContext", text))
# Macro-generated math handlers.
known.update(["sin", "cos", "tan", "asin", "acos", "atan", "atan2", "exp", "log",
              "pow", "sinh", "cosh", "tanh", "ceil", "floor", "fmod", "sqrt"])

# symbol -> (handler, arg pattern, return kind)
#   pattern chars: i = integer/GPR slot, s = float in XMM slot, d = double in XMM slot
#   return kind:   '' = RAX, 's' = float XMM0, 'd' = double XMM0
EXACT = {
    # C++ runtime / metadata
    "??0InfiniteScreenSettings@GameIntegration@Tobii@@QEAA@XZ": ("sh_Tobii_Ctor", "", ""),
    "??1type_info@@UEAA@XZ": ("sh_typeinfo_dtor", "", ""),
    "??2@YAPEAX_K@Z": ("sh_op_new", "i", ""),
    "??3@YAXPEAX@Z": ("sh_op_delete", "i", ""),
    "??_U@YAPEAX_K@Z": ("sh_op_new", "i", ""),
    "??_V@YAXPEAX@Z": ("sh_op_delete", "i", ""),
    "?terminate@@YAXXZ": ("sh_terminate", "", ""),
    # CRT
    "atof": ("sh_atof_ret", "i", "d"),
    "strtod": ("sh_strtod_ret", "ii", "d"),
    "strtof": ("sh_strtof_ret", "ii", "s"),
    "modf": ("sh_modf", "di", "d"),
    "floorf": ("sh_floorf", "s", "s"),
    "ceilf": ("sh_ceilf", "s", "s"),
    "sqrtf": ("sh_sqrtf", "s", "s"),
    "sinf": ("sh_sinf", "s", "s"),
    "cosf": ("sh_cosf", "s", "s"),
    "tanf": ("sh_tanf", "s", "s"),
    "atan2f": ("sh_atan2f", "ss", "s"),
    "powf": ("sh_powf", "ss", "s"),
    "fmodf": ("sh_fmodf", "ss", "s"),
    "expf": ("sh_expf", "s", "s"),
    "logf": ("sh_logf", "s", "s"),
    "sin": ("sh_sin", "d", "d"),
    "cos": ("sh_cos", "d", "d"),
    "tan": ("sh_tan", "d", "d"),
    "asin": ("sh_asin", "d", "d"),
    "acos": ("sh_acos", "d", "d"),
    "atan": ("sh_atan", "d", "d"),
    "atan2": ("sh_atan2", "dd", "d"),
    "sinh": ("sh_sinh", "d", "d"),
    "cosh": ("sh_cosh", "d", "d"),
    "tanh": ("sh_tanh", "d", "d"),
    "exp": ("sh_exp", "d", "d"),
    "log": ("sh_log", "d", "d"),
    "pow": ("sh_pow", "dd", "d"),
    "fmod": ("sh_fmod", "dd", "d"),
    "ceil": ("sh_ceil", "d", "d"),
    "floor": ("sh_floor", "d", "d"),
    "sqrt": ("sh_sqrt", "d", "d"),
    # files
    "_wfsopen": ("sh__wfsopen", "iii", ""),
    "_wfopen": ("sh__wfopen", "ii", ""),
    "_wsopen": ("sh__wsopen", "iii", ""),
    "_wfullpath": ("sh__wfullpath", "iii", ""),
    "_wmakepath_s": ("sh__wmakepath_s", "iiiiii", ""),
    "_wsplitpath_s": ("sh__wsplitpath_s", "iiiiiiiii", ""),
    # system
    "CloseHandle": ("sh_CloseHandle", "i", ""),
    "ExitProcess": ("sh_ExitProcess", "i", ""),
    "GetProcAddress": ("sh_GetProcAddress", "ii", ""),
    "CreateProcessA": ("sh_CreateProcessA", "iiiiiiii", ""),
    "__C_specific_handler": ("sh_C_specific_handler", "", ""),
    "__CxxFrameHandler": ("sh_CxxFrameHandler", "", ""),
    "__CxxFrameHandler3": ("sh_CxxFrameHandler3", "", ""),
    "__unDName": ("sh__unDName", "iiii", ""),
    # Tobii flat exports
    "IsConnected": ("sh_Tobii_IsConnected", "", ""),
    "Start": ("sh_Tobii_Start", "i", ""),
    "Stop": ("sh_Tobii_Stop", "i", ""),
    "Update": ("sh_Tobii_Update", "i", ""),
    "UpdateInteraction": ("sh_Tobii_UpdateInteraction", "i", ""),
    "TimeSinceLastGazePacket": ("sh_Tobii_TimeSinceLastGazePacket", "i", ""),
    "GetUpdateRate": ("sh_Tobii_GetUpdateRate", "i", ""),
    "GetUserPresence": ("sh_Tobii_GetUserPresence", "ii", ""),
    "SetWindow": ("sh_Tobii_SetWindow", "ii", ""),
    "GetNewGazePoints": ("sh_Tobii_GetNewGazePoints", "ii", ""),
    "GetInfiniteScreenAngles": ("sh_Tobii_GetInfiniteScreenAngles", "ii", ""),
    "UpdateInfiniteScreenSettings": ("sh_Tobii_UpdateInfiniteScreenSettings", "i", ""),
    "GetNewHeadPoses": ("sh_Tobii_GetNewHeadPoses", "ii", ""),
}

DATA_IMPORTS = {
    "_iob": "acshim::ac_data_iob",
    "__pioinfo": "acshim::ac_data_pioinfo",
    "__badioinfo": "acshim::ac_data_badpioinfo",
    "__mb_cur_max": "acshim::ac_data_mb_cur_max",
}

def fmt_pattern(pat):
    p = (pat + "iiii")[:4]
    return p

missing = []
lines = []
seen_handlers = set()

for imp in imports:
    idx = int(imp["index"])
    sym = imp["symbol"]
    mod = imp["module"]
    if sym in EXACT:
        handler, pat, ret = EXACT[sym]
    elif sym in DATA_IMPORTS:
        handler, pat, ret = "sh_missing_data", "", ""
    elif re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", sym) and sym in known:
        handler, pat, ret = "sh_" + sym, "", ""
    else:
        handler, pat, ret = None, "", ""

    lines.append("// acimp_%04d  %s!%s" % (idx, mod, sym))
    lines.append("void acimp_%04d(CPUContext& c) {" % idx)
    lines.append("    uint64_t a[8];")
    p4 = fmt_pattern(pat)
    for k in range(4):
        if p4[k] == "d":
            lines.append("    a[%d] = c.xmm[%d].u64[0];" % (k, k))
        elif p4[k] == "s":
            lines.append("    a[%d] = c.xmm[%d].u32[0];" % (k, k))
        else:
            reg = ("rcx", "rdx", "r8", "r9")[k]
            lines.append("    a[%d] = c.%s;" % (k, reg))
    for k in range(4, 8):
        lines.append("    a[%d] = l64(c.rsp + 0x%Xull);" % (k, 0x28 + (k - 4) * 8))
    if handler:
        seen_handlers.add(handler)
        lines.append("    uint64_t r = %s(c, a);" % handler)
    else:
        missing.append((idx, mod, sym))
        esc = ("%s!%s" % (mod, sym)).replace("\\", "\\\\").replace('"', '\\"')
        lines.append('    uint64_t r = acshim::missing_import(c, %d, "%s");' % (idx, esc))
    lines.append("    c.rax = r;")
    kind = {"": 0, "s": 1, "d": 2}[ret]
    lines.append("    acshim::finish_import(c, r, %d);" % kind)
    lines.append("}")
    lines.append("")

out = []
out.append("// Auto-generated by scripts/gen_import_shims.py. Do not edit.")
out.append('#include "ac_runtime.hpp"')
out.append('#include "ac_shims.hpp"')
out.append("using namespace ac;")
out.append("")
for h in sorted(seen_handlers):
    out.append('extern "C" uint64_t %s(CPUContext&, uint64_t*);' % h)
out.append('extern "C" uint64_t sh_missing_data(CPUContext&, uint64_t*);')
out.append("")
out.extend(lines)

os.makedirs(os.path.join(P2, "src", "generated_shims"), exist_ok=True)
gen_path = os.path.join(P2, "src", "generated_shims", "import_shims.cpp")
open(gen_path, "w", encoding="ascii").write("\n".join(out))
print("import_shims.cpp bytes=%d wrappers=%d handlers=%d missing=%d" %
      (os.path.getsize(gen_path), len(imports), len(seen_handlers), len(missing)))

# Data-import fixups consumed by the runtime image init.
data_lines = []
for imp in imports:
    sym = imp["symbol"]
    if sym in DATA_IMPORTS:
        data_lines.append("    { 0x%Xu, (uint64_t)&%s }," % (int(imp["iat_rva"]), DATA_IMPORTS[sym]))
open(os.path.join(P2, "src", "runtime", "data_imports.inc"), "w", encoding="ascii").write(
    "\n".join(data_lines) + "\n")

with open(os.path.join(P2, "logs", "import_shims_unsupported.txt"), "w", encoding="ascii") as f:
    for idx, mod, sym in missing:
        f.write("%04d %s!%s\n" % (idx, mod, sym))
print("data_imports=%d unsupported_list=%d" % (len(data_lines), len(missing)))
