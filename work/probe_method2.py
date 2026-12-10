import json, sys
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

d = json.load(open(r'F:\AC-ORIGIN\phase1\output\rtti_classes.json'))
pe = common.PEFile(r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe')
md = Cs(CS_ARCH_X86, CS_MODE_64)

target = 0x2d68480
cls = next(c for c in d['classes'] for v in c['vtables'] for m in v['methods'] if m['rva'] == target)
v = next(v for v in cls['vtables'] if any(m['rva'] == target for m in v['methods']))
print('class', cls['decorated_name'], 'vtable', hex(v['vtable_rva']), 'cols', len(cls['vtables']))
print('slots', [(m['slot'], hex(m['rva']), m['pdata_function_rva']) for m in v['methods']])
raw = pe.read_rva(v['vtable_rva'] - 8, 8 * (len(v['methods']) + 3))
print('raw vtable-8', raw.hex())
for r in (0x2d68480, 0x3457140, 0x2d893b0):
    print('--- disasm', hex(r))
    for ins in list(md.disasm(pe.read_rva(r, 48), pe.image_base + r))[:8]:
        print('   ', hex(ins.address), ins.mnemonic, ins.op_str)

# distinct duplicate method rvas and pdata coverage
from collections import Counter
m = [x for c in d['classes'] for vt in c['vtables'] for x in vt['methods']]
print('distinct method rvas', len(set(x['rva'] for x in m)))
c = Counter(x['rva'] for x in m)
print('top repeats', [(hex(k), n) for k, n in c.most_common(10)])
