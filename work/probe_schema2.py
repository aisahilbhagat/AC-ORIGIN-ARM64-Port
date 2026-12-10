import json
p = r"F:\AC-ORIGIN\phase1\output\rtti_classes.json"
d = json.load(open(p))
print("top keys:", list(d.keys()))
c = d["classes"][0]
print(json.dumps({k: c[k] for k in c if k != "methods"}, indent=1)[:900])
print("class count:", len(d["classes"]))
print("has vtable_rva:", sum(1 for c in d["classes"] for v in c.get("vtables", []) if "vtable_rva" in v))
u = r"F:\AC-ORIGIN\phase1\output\unwind_tables.json"
import os
print("unwind size:", os.path.getsize(u))
