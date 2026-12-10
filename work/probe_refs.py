import json, sys
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common

d = json.load(open(r'F:\AC-ORIGIN\phase1\output\unwind_tables.json'))
rf = common.parse_exception_directory(r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe')
rows_by_uw = {}
for i, e in enumerate(rf):
    rows_by_uw.setdefault(e['unwind_info_rva'], []).append(i)

for uw in (0x3a270c8, 0x3b63cf8, 0x3b6be1c, 0x3b816dc, 0x3b9e90c,
           0x3b81704, 0x3b9e934, 0x3b63d18, 0x3a270e0):
    print('uw', hex(uw), 'rows', rows_by_uw.get(uw, []))
    for i in rows_by_uw.get(uw, [])[:4]:
        e = rf[i]
        print('   ', i, hex(e['begin_rva']), hex(e['end_rva']))
    for i in rows_by_uw.get(uw, [])[:1]:
        for j in range(max(0, i - 2), min(len(rf), i + 3)):
            e = rf[j]
            print('      ctx', j, hex(e['begin_rva']), hex(e['end_rva']), hex(e['unwind_info_rva']))
