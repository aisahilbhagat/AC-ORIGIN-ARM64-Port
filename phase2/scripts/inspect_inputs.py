import json, os, sys
sys.dont_write_bytecode = True

P1 = r"F:\AC-ORIGIN\phase1\output"
unwind = json.load(open(os.path.join(P1, "unwind_tables.json"), encoding="utf-8"))
print("unwind keys", list(unwind.keys()))
print("functions", len(unwind["functions"]))
print("function keys", list(unwind["functions"][0].keys()))
print("entry kinds", {k: sum(1 for f in unwind["functions"] if f.get("entry_kind") == k) for k in {f.get("entry_kind") for f in unwind["functions"]}})
print("invalid sample fields", [f for f in unwind["functions"] if f.get("entry_kind") != "normal"][:2])
print("stats handlers", unwind["stats"]["handler_rvas"])
print("funcinfo count", len(unwind["funcinfos"]))
if unwind["funcinfos"]:
    print("funcinfo keys", list(unwind["funcinfos"][0].keys()))
rtti = json.load(open(os.path.join(P1, "rtti_classes.json"), encoding="utf-8"))
c = rtti["classes"][0]
print("class keys", list(c.keys()))
print("vtable keys", list(c["vtables"][0].keys()))
print("method keys", list(c["vtables"][0]["methods"][0].keys()))
print("classes/vtables/slots", len(rtti["classes"]), rtti["stats"]["vtables"], rtti["stats"]["methods_total"])
batches = {}
for name in os.listdir(os.path.join(P1, "batches")):
    if name.startswith("batch_0") and name.endswith(".json"):
        d = json.load(open(os.path.join(P1, "batches", name), encoding="utf-8"))
        batches[name] = d["functions"]
print("batch files", len(batches), "functions", sum(len(v) for v in batches.values()))
f = next(iter(batches.values()))[0]
print("batch function keys", list(f.keys()))
print("invalid byte functions", sum(1 for v in batches.values() for x in v if x.get("invalid_bytes", 0) > 0))
print("poisoned unwind refs", sum(1 for v in batches.values() for x in v if x.get("unwind_info_rva") in {0x3A270C8, 0x3B63CF8, 0x3B6BE1C, 0x3B816DC, 0x3B9E90C}))
