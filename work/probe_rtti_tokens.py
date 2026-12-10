import json, collections, re
d=json.load(open(r"F:\AC-ORIGIN\phase1\output\rtti_classes.json"))
names=[c["class_name"].lower() for c in d["classes"]]
print("classes", len(names))
for tok in ["cak","wwise","ak::","soundengine","audio","xaudio","bink","scaleform","gfx","flash","d3d","dxgi","d3d11","render","shader","texture","havok","hknp","hkp","hcl","hka","type_info","std::","crypto","steam","uplay","tobii"]:
    n=sum(1 for x in names if tok in x)
    print(f"{tok:12s} {n}")
pref=collections.Counter()
for x in names:
    m=re.match(r"\.\?av([a-z_]+)", x)
    if m: pref[m.group(1)]+=1
print("top prefixes:", pref.most_common(25))
