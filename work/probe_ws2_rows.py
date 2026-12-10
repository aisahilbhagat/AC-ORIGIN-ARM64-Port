import json, collections
iat=json.load(open(r"F:\AC-ORIGIN\phase1\output\iat_classification.json"))
rows=[i for i in iat["imports"] if i.get("stub_required") and i["module"]=="WS2_32.dll"]
print("rows:", len(rows))
for i in rows:
    print(i["symbol"], "ord", i["ordinal"], "hint", i["hint"], "delay", i["delay_load"], "sub", i.get("subcategory"), "conf", i.get("confidence"))
