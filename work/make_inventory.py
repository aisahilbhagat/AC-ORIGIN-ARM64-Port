import hashlib, json, os, datetime

ROOT = r"F:\AC-ORIGIN\phase1"
OUT = os.path.join(ROOT, "artifact_inventory.json")

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

files = []
for base in ("output", "stubs", "scripts"):
    top = os.path.join(ROOT, base)
    for dirpath, dirnames, filenames in os.walk(top):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for name in sorted(filenames):
            if name.endswith((".pyc", ".pyo")):
                continue
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, ROOT).replace("\\", "/")
            files.append({
                "path": rel,
                "bytes": os.path.getsize(path),
                "sha256": sha256(path),
            })

doc = {
    "schema": "ac-origins-phase1-artifact-inventory-v1",
    "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "root": ROOT,
    "file_count": len(files),
    "total_bytes": sum(f["bytes"] for f in files),
    "files": files,
}
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    json.dump(doc, f, indent=1)
    f.write("\n")
print(OUT, doc["file_count"], doc["total_bytes"])
for f in files:
    print(f["sha256"][:16], f["bytes"], f["path"])
