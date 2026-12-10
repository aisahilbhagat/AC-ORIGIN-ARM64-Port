import json, collections
iat=json.load(open(r"F:\AC-ORIGIN\phase1\output\iat_classification.json"))
rows=[i for i in iat["imports"] if i.get("stub_required")]
by=collections.Counter(i["file_name"] for i in rows)
for k,v in sorted(by.items()): print(k, v)
print("total", len(rows), "unique file+module+symbol", len({(i["file_name"],i["module"],i["display_symbol"]) for i in rows}))
print("unique module+symbol", len({(i["module"],i["display_symbol"]) for i in rows}))
exe=[i for i in rows if i["file_name"]=="ACOrigins.exe"]
print("exe rows", len(exe), "unique", len({(i["module"],i["display_symbol"]) for i in exe}))
# which modules for non-exe
print(collections.Counter((i["file_name"],i["module"]) for i in rows if i["file_name"]!="ACOrigins.exe"))
