import json, os, struct, sys, hashlib, collections
sys.dont_write_bytecode = True
import pefile

ROOT = r"F:\AC-ORIGIN"
P1 = os.path.join(ROOT, "phase1", "output")
P2 = os.path.join(ROOT, "phase2")
DATA = os.path.join(P2, "data")
LOGS = os.path.join(P2, "logs")
os.makedirs(DATA, exist_ok=True)
os.makedirs(LOGS, exist_ok=True)
EXE = r"E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe"

IMAGE_BASE = 0x140000000
SIZE_OF_IMAGE = 0x5761000
TEXT_RVA = 0x1000
TEXT_END = 0x3492000

pe = pefile.PE(EXE, fast_load=True)
sections = []
for s in pe.sections:
    sections.append({
        "name": s.Name.decode(errors="replace").rstrip("\x00"),
        "rva": s.VirtualAddress,
        "vsize": s.Misc_VirtualSize,
        "raw_ptr": s.PointerToRawData,
        "raw_size": s.SizeOfRawData,
        "characteristics": s.Characteristics,
        "writable": bool(s.Characteristics & 0x80000000),
    })
print("sections", [(s["name"], hex(s["rva"]), hex(s["vsize"])) for s in sections])

# ---- exact-RVA PE blob -------------------------------------------------
blob = bytearray(SIZE_OF_IMAGE)
with open(EXE, "rb") as f:
    raw = f.read()
hdr = min(pe.OPTIONAL_HEADER.SizeOfHeaders, len(raw))
blob[0:hdr] = raw[0:hdr]
for s in sections:
    n = min(s["raw_size"], s["vsize"], len(raw) - s["raw_ptr"])
    if n > 0 and s["raw_ptr"]:
        blob[s["rva"]:s["rva"] + n] = raw[s["raw_ptr"]:s["raw_ptr"] + n]
blob_path = os.path.join(DATA, "pe_image_blob.bin")
with open(blob_path, "wb") as f:
    f.write(blob)
print("blob_bytes", len(blob), "sha256", hashlib.sha256(blob).hexdigest()[:16])

# ---- batches -----------------------------------------------------------
batch_files = sorted(f for f in os.listdir(os.path.join(P1, "batches"))
                     if f.startswith("batch_0") and f.endswith(".json"))
batches = {}
invalid_rvas = set()
all_funcs = {}
for bf in batch_files:
    d = json.load(open(os.path.join(P1, "batches", bf), encoding="utf-8"))
    batches[d["batch_id"]] = d
    for fn in d["functions"]:
        all_funcs[fn["begin_rva"]] = fn
        if fn.get("invalid_bytes", 0) > 0:
            invalid_rvas.add(fn["begin_rva"])
print("batch_functions", len(all_funcs), "invalid_byte_functions", len(invalid_rvas))

# ---- unwind / quarantine ----------------------------------------------
unwind = json.load(open(os.path.join(P1, "unwind_tables.json"), encoding="utf-8"))
POISONED = {0x3A270C8, 0x3B63CF8, 0x3B6BE1C, 0x3B816DC, 0x3B9E90C}
quarantine = {}

def q(rva, reason, detail=""):
    if rva is None:
        return
    rec = quarantine.setdefault(int(rva), {"rva": int(rva), "reasons": []})
    rec["reasons"].append({"reason": reason, "detail": str(detail)[:300]})

zero_corrupt = 0
for fn in unwind["functions"]:
    kind = fn.get("entry_kind")
    if kind != "normal":
        q(fn["begin_rva"], "pdata_" + str(kind), fn.get("unwind_info_rva"))
        zero_corrupt += 1
    if fn.get("unwind_info_rva") in POISONED:
        q(fn["begin_rva"], "poisoned_unwind_info", hex(fn["unwind_info_rva"]))
for rva in sorted(invalid_rvas):
    q(rva, "invalid_bytes", "phase1 invalid_bytes>0")
print("zero_or_corrupt", zero_corrupt, "quarantine_unique", len(quarantine))

# ---- vtable thunks -----------------------------------------------------
rtti = json.load(open(os.path.join(P1, "rtti_classes.json"), encoding="utf-8"))
slot_records = []
thunks = {}
for cls in rtti["classes"]:
    for vt in cls["vtables"]:
        for m in vt["methods"]:
            prva = m.get("pdata_function_rva")
            if not prva:
                rva = int(m["rva"])
                slot_records.append({"slot": int(m["slot"]), "rva": rva,
                                     "vtable_rva": int(vt["vtable_rva"]),
                                     "class": cls.get("class_name")})
                thunks.setdefault(rva, {"rva": rva, "slots": []})["slots"].append(
                    {"slot": int(m["slot"]), "vtable_rva": int(vt["vtable_rva"]),
                     "class": cls.get("class_name")})
print("unmapped_slots", len(slot_records), "distinct_thunks", len(thunks))
bad = [r for r in thunks if not (TEXT_RVA <= r < TEXT_END)]
print("thunks_outside_text", len(bad))
json.dump({"slot_count": len(slot_records), "distinct_count": len(thunks),
           "thunks": sorted(thunks.values(), key=lambda x: x["rva"]),
           "slots": slot_records},
          open(os.path.join(DATA, "vtable_thunks.json"), "w"), indent=0)

# ---- imports -----------------------------------------------------------
iat = json.load(open(os.path.join(P1, "iat_classification.json"), encoding="utf-8"))
imports = []
for i, r in enumerate(iat["imports"]):
    sym = r.get("symbol") or r.get("display_symbol") or ("ord_%s" % r.get("ordinal"))
    imports.append({
        "index": i, "module": r["module"], "symbol": sym,
        "iat_rva": int(r["iat_rva"]), "bucket": r["bucket"],
        "subcategory": r.get("subcategory"),
        "delay_load": bool(r.get("delay_load")),
    })
print("imports", len(imports), "modules", len({x["module"] for x in imports}))
json.dump(imports, open(os.path.join(DATA, "imports.json"), "w"), indent=0)

# ---- EH metadata -------------------------------------------------------
ui_to_funcs = collections.defaultdict(list)
for fn in unwind["functions"]:
    if fn.get("entry_kind") == "normal":
        ui_to_funcs[fn["unwind_info_rva"]].append(fn["begin_rva"])
funcinfos = {x["funcinfo_rva"]: x for x in unwind["funcinfos"]}
eh_entries = []
stale_ip = 0
stale_handlers = 0
stale_ip_records = []
stale_handler_records = []
seen_fi = set()
for fi in unwind["funcinfos"]:
    if fi["ip_to_state_out_of_image_count"]:
        stale_ip_records.append({"funcinfo_rva": fi["funcinfo_rva"],
                                 "count": fi["ip_to_state_out_of_image_count"],
                                 "entries": [x for x in fi["ip_to_state_map"] if not x.get("ip_in_text")]})
    if fi["out_of_image_handler_count"]:
        hs = []
        for tb in fi["try_blocks"]:
            for h in tb.get("handlers") or []:
                if not h.get("handler_rva_in_text"):
                    hs.append({"handler_rva": h.get("handler_rva"),
                               "type_name": h.get("type_name")})
        stale_handler_records.append({"funcinfo_rva": fi["funcinfo_rva"],
                                      "handlers": hs})
stale_ip = sum(f["ip_to_state_out_of_image_count"] for f in unwind["funcinfos"])
stale_handlers = sum(f["out_of_image_handler_count"] for f in unwind["funcinfos"])
for ui in unwind["unwind_infos"]:
    h = ui.get("handler")
    if not h or h.get("handler_kind") != "cxx_fh3":
        continue
    frva = h.get("funcinfo_rva")
    fi = funcinfos.get(frva)
    if not fi:
        continue
    owners = ui_to_funcs.get(ui["unwind_info_rva"], [])
    if frva not in seen_fi:
        seen_fi.add(frva)
    for owner in owners:
        eh_entries.append({
            "function_rva": owner, "funcinfo_rva": frva, "max_state": fi["max_state"],
            "try_blocks": fi["try_blocks"], "ip_to_state": fi["ip_to_state_map"],
            "out_of_image_handler_count": fi["out_of_image_handler_count"],
            "ip_to_state_out_of_image_count": fi["ip_to_state_out_of_image_count"],
            "typed_catch_count": fi["typed_catch_count"],
            "catch_handler_count": fi["catch_handler_count"],
        })
print("eh_functions", len(eh_entries), "stale_ip", stale_ip, "stale_handlers", stale_handlers)
json.dump({"entries": eh_entries, "stale_ip_entries": stale_ip,
           "stale_out_of_image_handlers": stale_handlers,
           "stale_ip_records": stale_ip_records,
           "stale_handler_records": stale_handler_records},
          open(os.path.join(DATA, "eh_tables.json"), "w"), indent=0)

# ---- quarantine + sections json ---------------------------------------
qlist = []
for rva in sorted(quarantine):
    rec = quarantine[rva]
    rec["reason"] = ";".join(sorted({r["reason"] for r in rec["reasons"]}))
    qlist.append(rec)
json.dump({"count": len(qlist), "records": qlist},
          open(os.path.join(DATA, "quarantine.json"), "w"), indent=0)
json.dump({"image_base": IMAGE_BASE, "size_of_image": SIZE_OF_IMAGE,
           "sections": sections, "blob": blob_path,
           "blob_sha256": hashlib.sha256(blob).hexdigest()},
          open(os.path.join(DATA, "pe_sections.json"), "w"), indent=1)

# ---- assembly blob unit ------------------------------------------------
asm_path = os.path.join(P2, "src", "runtime", "pe_image_data.S")
os.makedirs(os.path.dirname(asm_path), exist_ok=True)
incbin = blob_path.replace("\\", "/")
with open(asm_path, "w", encoding="ascii") as f:
    f.write('.section .data,"aw"\n.balign 64\n.globl g_image_blob\n.hidden g_image_blob\n'
            'g_image_blob:\n.incbin "%s"\n.globl g_image_blob_end\n.hidden g_image_blob_end\n'
            'g_image_blob_end:\n.section .note.GNU-stack,"",%%progbits\n' % incbin)

summary = {
    "functions": len(all_funcs),
    "invalid_byte_functions": len(invalid_rvas),
    "pdata_zero_or_corrupt": zero_corrupt,
    "quarantine_unique": len(qlist),
    "unmapped_slots": len(slot_records),
    "distinct_thunks": len(thunks),
    "imports": len(imports),
    "eh_functions": len(eh_entries),
    "stale_ip_entries": stale_ip,
    "stale_out_of_image_handlers": stale_handlers,
    "blob_bytes": len(blob),
}
json.dump(summary, open(os.path.join(LOGS, "manifest_build.json"), "w"), indent=1)
print("MANIFEST", json.dumps(summary))
