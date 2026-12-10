import sys, struct, collections
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common

EXE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = common.PEFile(EXE)
rf = common.parse_exception_directory(EXE)
want = {0x3249560:'CxxFrameHandler3',0x3244e10:'GSHandlerCheck',0x3248908:'C_specific_handler',0x3244e8c:'GSHandlerCheck_EH',0xac47510:'OOB'}
seen = {}
for e in rf:
    u = e['unwind_info_rva']
    if not u: continue
    try:
        hdr = pe.read_u32(u); flags = (hdr >> 3) & 0x1f; count = pe.read_u8(u+2)
        if not (flags & 3): continue
        aligned = (u + 4 + count*2 + 3) & ~3
        h = pe.read_u32(aligned)
    except Exception:
        continue
    if h in want and h not in seen:
        seen[h] = (e, u, flags, count, aligned)
for h, name in want.items():
    if h not in seen:
        print(name, hex(h), 'NOT FOUND'); continue
    e, u, flags, count, aligned = seen[h]
    data = aligned + 4
    print('===', name, hex(h), 'func', hex(e['begin_rva']), hex(e['end_rva']), 'uw', hex(u), 'flags', flags, 'codes', count)
    print('  data rva', hex(data), 'bytes', pe.read_rva(data, 96).hex())
    for off in range(0, 64, 4):
        print('   +%02x' % off, hex(struct.unpack('<I', pe.read_rva(data+off,4))[0]))
    print('  ipmap? first dword ->', hex(pe.read_u32(data)))
