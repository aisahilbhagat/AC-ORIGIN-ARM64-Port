import json
m=json.load(open(r"F:\AC-ORIGIN\phase1\output\batches\batch_manifest.json"))
print(json.dumps({k:m[k] for k in ("stats","scc","batch_counts","cross_batch_edges")}, indent=1)[:4000])
print("batches:")
for b in m["batches"]:
    print(" ", b["batch_id"], b["function_count"], b["bytes"], "switches", b["switch_tables"], "simd", b["simd_functions"], "avx", b["avx_functions"])
