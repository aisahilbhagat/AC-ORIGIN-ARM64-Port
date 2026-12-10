import sys, os
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common

TARGET_DIR = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins'
targets = [0xac8fe80, 0xac90470, 0xac90860, 0xac911f0, 0xac91640, 0xac91a90, 0xac91c00, 0xac91ee0, 0xac92110, 0xaf43123, 0xad458b2]
for name in sorted(os.listdir(TARGET_DIR)):
    if not name.lower().endswith(('.dll', '.exe')):
        continue
    path = os.path.join(TARGET_DIR, name)
    try:
        pe = common.PEFile(path)
    except Exception as exc:
        print(name, 'ERR', exc); continue
    hits = []
    for s in pe.sections:
        lo, hi = s['virtual_address'], s['virtual_address'] + max(s['virtual_size'], s['raw_size'])
        for t in targets:
            if lo <= t < hi:
                hits.append((hex(t), s['name'], 'EXEC' if s['characteristics'] & 0x20000000 else ''))
    print(f"{name}: image={hex(pe.size_of_image)} file={pe.size if hasattr(pe,'size') else '?'} sections={[(s['name'],hex(s['virtual_address']),hex(s['virtual_size'])) for s in pe.sections]}")
    if hits:
        print('   HITS', hits)
