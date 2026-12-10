import hashlib, json, os

ROOT = r"F:\AC-ORIGIN\phase1"
INV = os.path.join(ROOT, "artifact_inventory.json")
d = json.load(open(INV, encoding="utf-8"))

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

bad = []
for f in d["files"]:
    path = os.path.join(ROOT, f["path"].replace("/", "\\"))
    if not os.path.exists(path):
        bad.append((f["path"], "missing"))
        continue
    size = os.path.getsize(path)
    if size != f["bytes"]:
        bad.append((f["path"], f"size {size} != {f['bytes']}"))
        continue
    digest = sha256(path)
    if digest != f["sha256"]:
        bad.append((f["path"], f"sha {digest} != {f['sha256']}"))

print("inventory files:", len(d["files"]))
print("inventory bytes:", d["total_bytes"])
print("mismatches:", len(bad))
for item in bad:
    print(" ", item)

for extra in (r"F:\AC-ORIGIN\phase1\PHASE1_EVIDENCE_REPORT.md", r"F:\AC-ORIGIN\STATE_CHECKPOINT.json"):
    print("extra:", extra, os.path.getsize(extra), sha256(extra))

print("RESULT:", "PASS" if not bad else "FAIL")
