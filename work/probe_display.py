import json
iat=json.load(open(r"F:\AC-ORIGIN\phase1\output\iat_classification.json"))
rows=[i for i in iat["imports"] if i.get("stub_required") and i["module"]=="WS2_32.dll"]
from collections import Counter
c=Counter(i["display_symbol"] for i in rows)
print("display symbols:", len(c))
for s,n in c.most_common():
    if n>1 or s.startswith("WSA") and "Event" in s:
        print(repr(s), n, [ (i["symbol"], i["iat_rva"]) for i in rows if i["display_symbol"]==s ])
