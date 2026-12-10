import json
d=json.load(open(r"F:\AC-ORIGIN\phase1\output\iat_classification.json"))
ms=d["module_summaries"]
print(type(ms), len(ms))
if isinstance(ms, dict):
    for k,v in list(ms.items())[:15]: print(k, v if not isinstance(v,dict) else {kk:v[kk] for kk in v if kk!='symbols'})
else:
    print(json.dumps(ms[0], indent=1)[:800])
