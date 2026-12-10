import json, os, re, sys
OUT=r"F:\AC-ORIGIN\phase1\output"
B=os.path.join(OUT,"batches")
man=json.load(open(os.path.join(B,"batch_manifest.json")))
unwind=json.load(open(os.path.join(OUT,"unwind_tables.json")))
normal={f["begin_rva"] for f in unwind["functions"] if f.get("entry_kind")=="normal"}
del unwind
allb={}; errors=[]; totals={"functions":0,"insns":0,"insn_bytes":0,"calls":0,"switches":0,"simd":0,"avx":0,"x87":0,"atomics":0}
for mb in man["batches"]:
    bid=mb["batch_id"]; path=os.path.join(B,mb["file"])
    d=json.load(open(path))
    fns=d["functions"]
    if d["batch_id"]!=bid: errors.append(f"{bid}: batch_id mismatch")
    if d["function_count"]!=len(fns): errors.append(f"{bid}: count mismatch {d['function_count']} vs {len(fns)}")
    if len(fns)!=mb["function_count"]: errors.append(f"{bid}: manifest count mismatch")
    prev=None
    for i,f in enumerate(fns):
        if f["batch"]!=bid: errors.append(f"{bid}: function {f['begin_rva']} batch field {f['batch']}")
        if f["lift_order"]!=i: errors.append(f"{bid}: lift_order {f['lift_order']} != {i}")
        key=(f["scc_rank"],f["begin_rva"])
        if prev is not None and key<prev: errors.append(f"{bid}: order violation at {i}")
        prev=key
        for k in ("begin_rva","end_rva","unwind_info_rva","size","insn_count","insn_bytes"):
            if not isinstance(f.get(k),int): errors.append(f"{bid}: {f['begin_rva']} bad {k}")
        if f["begin_rva"] in allb: errors.append(f"duplicate begin {f['begin_rva']}")
        allb[f["begin_rva"]]=bid
        totals["functions"]+=1; totals["insns"]+=f["insn_count"]; totals["insn_bytes"]+=f["insn_bytes"]
        totals["calls"]+=len(f["calls"]); totals["switches"]+=len(f["switch_tables"])
        totals["simd"]+=f["simd_insn_count"]; totals["avx"]+=f["avx_insn_count"]; totals["x87"]+=f["x87_insn_count"]; totals["atomics"]+=f["atomic_insn_count"]
        for sw in f["switch_tables"]:
            if sw["entry_count"]<3: errors.append(f"{bid}: tiny switch {sw}")
            if sw["kind"]=="relative_image_i32":
                if not (0x1000 <= sw["table_rva"] < 0x3492000): errors.append(f"{bid}: relative table outside text {sw['table_rva']:#x}")
            elif sw["kind"]=="absolute_qword":
                if not (0x1000 <= sw["table_rva"] < 0x5761000): errors.append(f"{bid}: absolute table outside image {sw['table_rva']:#x}")
                bad=[t for t in sw["entries_sample"] if not (0x1000 <= t < 0x3492000)]
                if bad: errors.append(f"{bid}: absolute table targets outside text {[hex(t) for t in bad]}")
            else:
                errors.append(f"{bid}: unknown switch kind {sw['kind']}")
print("errors:", len(errors))
for e in errors[:20]: print(" ",e)
print("totals:", totals)
print("normal set:", len(normal), "batch set:", len(allb), "missing:", len(normal-set(allb)), "extra:", len(set(allb)-normal))
if normal-set(allb): print("missing sample:", [hex(x) for x in list(normal-set(allb))[:10]])
if set(allb)-normal: print("extra sample:", [hex(x) for x in list(set(allb)-normal)[:10]])
print("manifest stats:", man["stats"]["instructions_total"], man["stats"]["calls_total"], man["stats"]["switch_tables_total"])
# sample a known switch function
for target in (0x7ef850, 0x1707d50, 0x2f0b657):
    print(hex(target), "->", allb.get(target))
