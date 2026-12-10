import json, sys
sys.path.insert(0, r"F:\AC-ORIGIN\phase1\scripts")
import cfg_scan, common
pe = common.PEFile(cfg_scan.TARGET_EXE)
unwind = json.load(open(r"F:\AC-ORIGIN\phase1\output\unwind_tables.json"))
by = {f["begin_rva"]: f for f in unwind["functions"] if f.get("entry_kind")=="normal"}
del unwind
imports_doc = json.load(open(r"F:\AC-ORIGIN\phase1\output\iat_classification.json"))
rtti = json.load(open(r"F:\AC-ORIGIN\phase1\output\rtti_classes.json"))
sc = cfg_scan.CfgScanner(pe, list(by.values()), imports_doc["imports"], rtti)
for begin in (0x7ef850, 0x1707d50, 0x2f0b657, 0x13d14e0):
    f = by[begin]
    r1 = sc.scan_function(f)
    emb=[]
    for sw in r1["switch_tables"]:
        span = sw["entry_count"]*(8 if sw["kind"]=="absolute_qword" else 4)
        if r1["begin_rva"] <= sw["table_rva"] < r1["end_rva"]:
            emb.append((sw["table_rva"], min(sw["table_rva"]+span, r1["end_rva"])))
    r = sc.scan_function(f, cfg_scan.merge_ranges(emb)) if emb else r1
    print(hex(begin), "size", hex(r["size"]), "insns", r["insn_count"], "bytes", r["insn_bytes"], "skipped", r["skipped_table_bytes"], "switches", [(hex(s["table_rva"]),s["kind"],s["entry_count"]) for s in r["switch_tables"]], "invalid", r["invalid_bytes"], "calls", len(r["calls"]))
    if begin == 0x7ef850:
        print("  code end implied:", hex(begin + r["insn_bytes"]))
