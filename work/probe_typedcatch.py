import json
d=json.load(open(r"F:\AC-ORIGIN\phase1\output\rtti_classes.json"))
for c in d["classes"]:
    if "ValueTypeMismatch" in c["class_name"]:
        print(json.dumps({k:c[k] for k in ("class_name","type_descriptor_rva","vtables")}, indent=1)[:1600])
        break
for c in d["classes"]:
    if "hknp" in c["class_name"].lower() and c.get("vtables"):
        v=c["vtables"][0]
        print("havok sample:", c["class_name"][:80], json.dumps(v)[:300])
        break
