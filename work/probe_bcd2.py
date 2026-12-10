import json, struct, sys
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common

d = json.load(open(r'F:\AC-ORIGIN\phase1\output\rtti_classes.json'))
pe = common.PEFile(r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe')

def name_at(rva):
    try:
        n = pe.read_cstr(rva + 16, 160)
        return n if n.startswith('.') else None
    except Exception:
        return None

def bcd_check(rva, stride=40):
    try:
        ptd = struct.unpack('<Q', pe.read_rva(rva, 8))[0]
        ncont, mdisp, pdisp, vdisp, attrs = struct.unpack('<IiiiI', pe.read_rva(rva + 8, 20))
        pchd = struct.unpack('<Q', pe.read_rva(rva + 32, 8))[0]
    except Exception:
        return None
    return (hex(ptd), name_at(ptd), ncont, mdisp, pdisp, vdisp, hex(attrs), hex(pchd))

for cls in d['classes'][:6]:
    chd = cls['class_hierarchy']
    n = chd['num_base_classes']
    arr = chd['base_class_array_rva']
    raw = pe.read_rva(arr, min(16 * n + 96, 512))
    print('=' * 70)
    print(cls['decorated_name'][:90], 'nbase', n, 'arr', hex(arr))
    print('  raw', raw[:160].hex())
    print('  first dwords', [hex(x) for x in struct.unpack_from('<%dI' % (len(raw)//4), raw)][:12])
    print('  first qwords', [hex(x) for x in struct.unpack_from('<%dQ' % (len(raw)//8), raw)][:6])
    for k in range(min(n, 4)):
        p = struct.unpack_from('<I', raw, k * 4)[0]
        print('   entry32[%d]' % k, hex(p), 'bcd@40', bcd_check(p), 'name', name_at(p))
    for k in range(min(n, 3)):
        p = struct.unpack_from('<Q', raw, k * 8)[0]
        print('   entry64[%d]' % k, hex(p), 'in_image', 0 < p < pe.size_of_image, 'name', name_at(p))
