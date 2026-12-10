import json
d=json.load(open(r"F:\AC-ORIGIN\phase1\output\iat_classification.json"))
for m in d["module_summaries"]:
    print(json.dumps({k:m.get(k) for k in ("module","imports","import_count","bucket","bucket_counts","delay_load") if k in m}))
print("keys:", list(d["module_summaries"][0].keys()))
