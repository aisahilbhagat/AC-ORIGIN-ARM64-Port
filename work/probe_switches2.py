import json, sys, time
sys.path.insert(0, r"F:\AC-ORIGIN\phase1\scripts")
import cfg_scan, common
pe = common.PEFile(cfg_scan.TARGET_EXE)
unwind = json.load(open(r"F:\AC-ORIGIN\phase1\output\unwind_tables.json"))
fns = [f for f in unwind["functions"] if f.get("entry_kind")=="normal"]
del unwind
fns.sort(key=lambda f: f["end_rva"]-f["begin_rva"], reverse=True)
big = fns[:300]
imports_doc = json.load(open(r"F:\AC-ORIGIN\phase1\output\iat_classification.json"))
rtti = json.load(open(r"F:\AC-ORIGIN\phase1\output\rtti_classes.json"))
sc = cfg_scan.CfgScanner(pe, big, imports_doc["imports"], rtti)
t0=time.time(); res=[]
for f in big:
    r = sc.scan_function(f)
    emb=[]
    for sw in r["switch_tables"]:
        span = sw["entry_count"]*(8 if sw["kind"]=="absolute_qword" else 4)
        if r["begin_rva"] <= sw["table_rva"] < r["end_rva"]:
            emb.append((sw["table_rva"], min(sw["table_rva"]+span, r["end_rva"])))
    if emb:
        r = sc.scan_function(f, cfg_scan.merge_ranges(emb))
    res.append(r)
print("t", round(time.time()-t0,1), "switches", sum(len(r["switch_tables"]) for r in res), "funcs", sum(1 for r in res if r["switch_tables"]))
from collections import Counter
print("kinds", Counter(sw["kind"] for r in res for sw in r["switch_tables"]))
print("skipped bytes", sum(r["skipped_table_bytes"] for r in res), "invalid", sum(r["invalid_bytes"] for r in res), "insns", sum(r["insn_count"] for r in res))
shown=0
for r in res:
    for sw in r["switch_tables"]:
        if shown<8:
            print(hex(r["begin_rva"]), "->", {k:sw[k] for k in ("insn_rva","table_rva","kind","entry_count")}, "first", [hex(x) for x in sw["entries_sample"][:3]])
            shown+=1
print("no-switch but calls:")
for r in res[:6]:
    print(hex(r["begin_rva"]), "insns", r["insn_count"], "calls", len(r["calls"]), "sw", len(r["switch_tables"]), "skip", r["skipped_table_bytes"])
