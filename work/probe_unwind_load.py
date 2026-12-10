import ctypes, json, os, sys, time
from ctypes import wintypes

class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t),
                ("PrivateUsage", ctypes.c_size_t)]

def mem():
    pmc = PROCESS_MEMORY_COUNTERS_EX(); pmc.cb = ctypes.sizeof(pmc)
    ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.windll.kernel32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb)
    return pmc.WorkingSetSize/2**20, pmc.PeakWorkingSetSize/2**20

t0=time.time()
d = json.load(open(r"F:\AC-ORIGIN\phase1\output\unwind_tables.json"))
print("load s:", round(time.time()-t0,1), "mem MB:", [round(x) for x in mem()])
print("top keys:", list(d.keys()))
fns = d["functions"]
print("functions:", len(fns))
print("sample:", json.dumps(fns[0], indent=1))
kinds = {}
for f in fns: kinds[f.get("entry_kind")] = kinds.get(f.get("entry_kind"),0)+1
print("kinds:", kinds)
normal=[f for f in fns if f.get("entry_kind")=="normal"]
print("sample normal:", json.dumps(normal[0], indent=1))
print("normal min/max end:", min(f["begin_rva"] for f in normal), max(f["end_rva"] for f in normal))
print("beyond .text:", sum(1 for f in normal if f["begin_rva"]<0x1000 or f["end_rva"]>0x3492000))
del d, fns, normal
import gc; gc.collect()
print("after free mem MB:", [round(x) for x in mem()])
