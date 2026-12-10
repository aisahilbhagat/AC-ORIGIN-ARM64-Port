import json, collections, pefile, os, re
iat=json.load(open(r"F:\AC-ORIGIN\phase1\output\iat_classification.json"))
rows=[i for i in iat["imports"] if i.get("stub_required")]
print("stub_required rows:", len(rows))
by=collections.Counter((i["module"], i["bucket"]) for i in rows)
for k,v in sorted(by.items()): print(" ", k, v)
print("unique (module,symbol):", len({(i["module"], i["symbol"]) for i in rows}))
dllmap={
 "GFSDK_Aftermath_Lib.x64.dll": r"F:\AC-ORIGIN\work\stub_build\dist\GFSDK_Aftermath_Lib.x64.dll",
 "Tobii.GameIntegration.dll": r"F:\AC-ORIGIN\work\stub_build\dist\Tobii.GameIntegration.dll",
 "IPHLPAPI.DLL": r"F:\AC-ORIGIN\work\stub_build\dist\IPHLPAPI.dll",
 "WS2_32.dll": r"F:\AC-ORIGIN\work\stub_build\dist\WS2_32.dll",
 "steam_api64.dll": r"F:\AC-ORIGIN\work\stub_build\dist\steam_api64.dll",
 "uplay_r1_loader64.dll": r"F:\AC-ORIGIN\work\stub_build\dist\uplay_r1_loader64.dll",
}
missing_all=[]; extra_all=[]
for mod,path in dllmap.items():
    want={i["symbol"] for i in rows if i["module"]==mod}
    pe=pefile.PE(path, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
    got={ (e.name.decode() if e.name else f"ord{e.ordinal}") for e in pe.DIRECTORY_ENTRY_EXPORT.symbols }
    miss=want-got; extra=got-want
    missing_all += sorted((mod,s) for s in miss); extra_all += sorted((mod,s) for s in extra)
    print(f"{mod}: want {len(want)} got {len(got)} missing {len(miss)} extra {len(extra)}")
    if miss: print("  MISSING:", sorted(miss)[:10])
    if extra: print("  EXTRA:", sorted(extra)[:10])
print("TOTAL missing:", len(missing_all), "extra:", len(extra_all))
# constructor alias check
tobii=[i for i in rows if i["module"]=="Tobii.GameIntegration.dll"]
print("tobii symbols:", [i["symbol"] for i in tobii])
