import json, os, sys
sys.dont_write_bytecode = True

ROOT = r"F:\AC-ORIGIN"
P1 = os.path.join(ROOT, "phase1", "output")
P2 = os.path.join(ROOT, "phase2")
DATA = os.path.join(P2, "data")
INC = os.path.join(P2, "include")
SRC = os.path.join(P2, "src")
os.makedirs(INC, exist_ok=True)

batch_files = sorted(f for f in os.listdir(os.path.join(P1, "batches"))
                     if f.startswith("batch_0") and f.endswith(".json"))
funcs = []
for bf in batch_files:
    d = json.load(open(os.path.join(P1, "batches", bf), encoding="utf-8"))
    for fn in d["functions"]:
        funcs.append({"rva": fn["begin_rva"], "end": fn["end_rva"],
                      "batch": d["batch_id"], "lift_order": fn.get("lift_order", 0)})
funcs.sort(key=lambda x: x["rva"])
rvas = [f["rva"] for f in funcs]
assert len(rvas) == len(set(rvas)), "duplicate function RVAs"

quar = json.load(open(os.path.join(DATA, "quarantine.json"), encoding="utf-8"))
qset = {r["rva"] for r in quar["records"]}
th = json.load(open(os.path.join(DATA, "vtable_thunks.json"), encoding="utf-8"))
tlist = [x["rva"] for x in th["thunks"]]
imports = json.load(open(os.path.join(DATA, "imports.json"), encoding="utf-8"))
eh = json.load(open(os.path.join(DATA, "eh_tables.json"), encoding="utf-8"))
eh_handlers = set()
for e in eh["entries"]:
    for tb in e.get("try_blocks") or []:
        for h in tb.get("handlers") or []:
            if h.get("handler_rva_in_text"):
                eh_handlers.add(int(h["handler_rva"]))
json.dump({"count": len(eh_handlers), "handlers": sorted(eh_handlers)},
          open(os.path.join(DATA, "eh_handlers.json"), "w"), indent=0)

all_rvas = sorted(set(rvas) | set(tlist) | set(int(x) for x in qset) | eh_handlers)
print("symbols", len(all_rvas), "functions", len(rvas), "thunks", len(tlist),
      "quarantine", len(qset), "imports", len(imports))

hpp = os.path.join(INC, "global_symbols.hpp")
with open(hpp, "w", encoding="ascii") as f:
    f.write("// Auto-generated Phase 2 global forward declarations. Do not edit.\n")
    f.write("#pragma once\n#include \"ac_runtime.hpp\"\nusing namespace ac;\n\n")
    f.write("// %d lifted function/thunk/quarantine entry points.\n" % len(all_rvas))
    for r in all_rvas:
        f.write("void sub_%08X(CPUContext&);\n" % r)
    f.write("\n// %d IAT import shims.\n" % len(imports))
    for imp in imports:
        f.write("void acimp_%04d(CPUContext&);\n" % imp["index"])
    f.write("\n// dispatch/registry helpers\n")
    f.write("struct AcFuncEntry { uint32_t rva; void (*fn)(CPUContext&); };\n")
    f.write("extern const AcFuncEntry g_ac_function_table[];\n")
    f.write("extern const uint32_t g_ac_function_count;\n")
print("header_bytes", os.path.getsize(hpp))

# function table: all real lifted functions + thunks + in-image EH handlers
table_rvas = sorted(set(rvas) | set(tlist) | eh_handlers)
tpath = os.path.join(SRC, "runtime", "function_table.inc")
with open(tpath, "w", encoding="ascii") as f:
    for r in table_rvas:
        f.write("  {0x%08Xu, &sub_%08X},\n" % (r, r))
print("function_table_entries", len(table_rvas), "bytes", os.path.getsize(tpath))

ipath = os.path.join(SRC, "runtime", "import_table.inc")
with open(ipath, "w", encoding="ascii") as f:
    for imp in imports:
        f.write("  &acimp_%04d,\n" % imp["index"])
print("import_table_entries", len(imports))

iatinc = os.path.join(SRC, "runtime", "import_iat.inc")
with open(iatinc, "w", encoding="ascii") as f:
    for imp in imports:
        f.write("  {0x%08Xu, %uu},\n" % (imp["iat_rva"], imp["index"]))
print("iat_entries", len(imports))

# EH table: first in-image catch handler per function; out-of-image owners trap.
eh_rows = {}
for e in eh["entries"]:
    frva = int(e["function_rva"])
    chosen = None
    for tb in e.get("try_blocks") or []:
        for h in tb.get("handlers") or []:
            if h.get("handler_rva_in_text"):
                chosen = int(h["handler_rva"]); break
        if chosen:
            break
    if frva not in eh_rows or (chosen and not eh_rows[frva][1]):
        eh_rows[frva] = (chosen or 0, 1 if chosen else 0)
ehinc = os.path.join(SRC, "runtime", "eh_table.inc")
with open(ehinc, "w", encoding="ascii") as f:
    for frva in sorted(eh_rows):
        h, ok = eh_rows[frva]
        f.write("  {0x%08Xu, 0x%08Xu, %uu},\n" % (frva, h, ok))
print("eh_table_entries", len(eh_rows), "eh_handler_rvas", len(eh_handlers))

# quarantine trap unit
qpath = os.path.join(SRC, "quarantine", "quarantined_stubs.cpp")
os.makedirs(os.path.dirname(qpath), exist_ok=True)
with open(qpath, "w", encoding="ascii") as f:
    f.write("// Auto-generated quarantine traps. Any call fails loudly with the RVA.\n")
    f.write("#include \"global_symbols.hpp\"\n#include \"ac_runtime.hpp\"\n\n")
    for rec in sorted(quar["records"], key=lambda x: x["rva"]):
        r = rec["rva"]
        reason = rec["reason"].replace("\\", "/").replace('"', "'")
        f.write('void sub_%08X(CPUContext& c) { ac::quarantine_trap(c, 0x%08Xu, "%s"); }\n'
                % (r, r, reason))
print("quarantine_unit_bytes", os.path.getsize(qpath))
