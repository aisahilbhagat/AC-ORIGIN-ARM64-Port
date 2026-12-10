import sys
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common
rf = common.parse_exception_directory(r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe')
for i in range(223420, 223445):
    e = rf[i]
    print(i, hex(e['begin_rva']), hex(e['end_rva']), hex(e['unwind_info_rva']),
          'len', e['end_rva'] - e['begin_rva'])
print('--- max end rows')
mx = sorted(range(len(rf)), key=lambda i: rf[i]['end_rva'], reverse=True)[:10]
for i in mx:
    e = rf[i]
    print(i, hex(e['begin_rva']), hex(e['end_rva']), hex(e['unwind_info_rva']))
print('--- rows with end > 0x3000000')
big = [i for i, e in enumerate(rf) if e['end_rva'] > 0x3000000]
print(len(big), big[:20])
