import json, struct, sys
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common

d = json.load(open(r'F:\AC-ORIGIN\phase1\output\rtti_classes.json'))
pe = common.PEFile(r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe')

def name_at(rva):
    if not rva:
        return None
    try:
        n = pe.read_cstr(rva + 16, 160)
        return n if n.startswith('.') else None
    except Exception:
        return None

def dump(rva, label):
    raw = pe.read_rva(rva, 56)
    print(label, hex(rva), raw.hex())
    for off in range(0, 40):
        d4 = struct.unpack_from('<I', raw, off)[0]
        q8 = struct.unpack_from('<Q', raw, off)[0]
        nm4 = name_at(d4 - 0x140000000) or name_at(d4)
        nm8 = name_at(q8 - 0x140000000)
        if nm4 or nm8:
            print('   off', off, 'dword', hex(d4), 'name', (nm4 or '')[:70],
                  '| qword', hex(q8), 'name', (nm8 or '')[:70])

cls = next(c for c in d['classes'] if c['class_hierarchy']['num_base_classes'] == 1)
chd = cls['class_hierarchy']
print('simple class', cls['decorated_name'], 'chd', hex(chd['rva']), 'arr', hex(chd['base_class_array_rva']))
print('chd raw', pe.read_rva(chd['rva'], 32).hex())
print('arr raw', pe.read_rva(chd['base_class_array_rva'], 24).hex())
targets = [struct.unpack('<I', pe.read_rva(chd['base_class_array_rva'] + i * 4, 4))[0] for i in range(4)]
print('array dwords', [hex(t) for t in targets])
for t in targets[:2]:
    dump(t, 'target-4')
    dump(t - 4, 'target-4-4')
    dump(t + 4, 'target+4')

print('=== complex class entries')
cls = next(c for c in d['classes'] if c['class_hierarchy']['num_base_classes'] == 4)
chd = cls['class_hierarchy']
print('chd raw', pe.read_rva(chd['rva'], 24).hex(), 'arr', hex(chd['base_class_array_rva']))
for i in range(4):
    t = struct.unpack('<I', pe.read_rva(chd['base_class_array_rva'] + i * 4, 4))[0]
    dump(t, 'entry%d' % i)
