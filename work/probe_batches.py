import json, collections
d=json.load(open(r"F:\AC-ORIGIN\work\cfg_validate\batch_03_engine_core.json"))
fns=d["functions"]
print("b3", len(fns), "with imports", sum(1 for f in fns if f["imports"]), "with strings", sum(1 for f in fns if f["strings"]), "with rtti", sum(1 for f in fns if f["rtti_refs"]), "with switches", sum(1 for f in fns if f["switch_tables"]))
ev=collections.Counter()
for f in fns:
    for e in f["classification_evidence"]:
        ev[e.split(":")[0]] += 1
print(ev.most_common(10))
scores=collections.Counter(f["classification_score"] for f in fns)
print("scores", scores.most_common(8))
d1=json.load(open(r"F:\AC-ORIGIN\work\cfg_validate\batch_01_math_simd.json"))
print("b1 sample evidence:", [(f["insn_count"], f["simd_insn_count"], f["classification_score"], f["classification_evidence"][:3]) for f in d1["functions"][:5]])
