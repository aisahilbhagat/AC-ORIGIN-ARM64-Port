import json
d=json.load(open(r"F:\AC-ORIGIN\phase1\output\iat_classification.json"))
for m in d["module_summaries"]:
    print(m.get("module"), m.get("import_count"), m.get("bucket"))
