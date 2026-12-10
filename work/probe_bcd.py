import json, struct, sys
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common

d = json.load(open(r'F:\AC-ORIGIN\phase1\output\rtti_classes.json'))
pe = common.PEFile(r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe')

cls = next(c for c in d['classes'] if c['class_hierarchy']['num_base_classes'] > 1)
chd = cls['class_hierarchy']
print('class', cls['decorated_name'], 'chd', hex(chd['rva']), 'nbase', chd['num_base_classes'],
      'arr', hex(chd['base_class_array_rva']))
raw = pe.read_rva(chd['base_class_array_rva'], chd['num_base_classes'] * 48)
print('raw', raw.hex())
for stride in (36, 40):
    print('--- stride', stride)
    for i in range(chd['num_base_classes']):
        ptd = struct.unpack_from('<Q', raw, i * stride)[0]
        ncont, mdisp, pdisp, vdisp, attrs = struct.unpack_from('<IiiiI', raw, i * stride + 8)
        pchd = struct.unpack_from('<Q', raw, i * stride + 32)[0]
        nm = None
        try:
            nm = pe.read_cstr(ptd + 16, 200)
        except Exception:
            pass
        print(' ', i, 'ptd', hex(ptd), 'name', repr(nm), 'ncont', ncont,
              'pmd', mdisp, pdisp, vdisp, 'attrs', attrs, 'pchd', hex(pchd))
