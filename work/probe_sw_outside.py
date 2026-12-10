import json, os, sys
sys.path.insert(0, r"F:\AC-ORIGIN\phase1\scripts")
import common
pe=common.PEFile(r"E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe")
B=r"F:\AC-ORIGIN\phase1\output\batches"
shown=0
for fn in os.listdir(B):
    if not fn.startswith("batch_"): continue
    d=json.load(open(os.path.join(B,fn)))
    for f in d["functions"]:
        for sw in f["switch_tables"]:
            if not (0x1000 <= sw["table_rva"] < 0x3492000):
                s=pe.section_for_rva(sw["table_rva"])
                ok=all(0x1000 <= e < 0x3492000 for e in sw["entries_sample"])
                print(fn, hex(f["begin_rva"]), hex(sw["insn_rva"]), hex(sw["table_rva"]), sw["kind"], sw["entry_count"], s["name"] if s else None, "sample_ok", ok, "sample", [hex(x) for x in sw["entries_sample"][:3]])
                shown+=1
print("outside-text switches:", shown)
