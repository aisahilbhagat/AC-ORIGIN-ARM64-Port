import json
p = r"F:\AC-ORIGIN\phase1\output\iat_classification.json"
d = json.load(open(p))
print("top keys:", list(d.keys()))
imps = d["imports"]
print("import count:", len(imps))
for i in imps[:3]:
    print(json.dumps(i, indent=1)[:800])
print("with iat_rva:", sum(1 for i in imps if i.get("iat_rva")))
