import sys, struct, collections
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

EXE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = common.PEFile(EXE)
rf = common.parse_exception_directory(EXE)
by_begin = {e['begin_rva']: e for e in rf}

for target in (0x5db880, 0x5e2f00):
    e = by_begin.get(target)
    print('PDATA', hex(target), e)
    if not e:
        continue
    u = e['unwind_info_rva']
    hdr = pe.read_u32(u)
    version = hdr & 7
    flags = (hdr >> 3) & 0x1f
    prolog = pe.read_u8(u+1)
    count = pe.read_u8(u+2)
    print('  unwind', hex(u), 'version', version, 'flags', flags, 'prolog', prolog, 'codes', count)
    aligned = (u + 4 + count*2 + 3) & ~3
    handler = pe.read_u32(aligned)
    data = aligned + 4
    print('  handler_rva', hex(handler), 'handler_data', hex(data), 'first', hex(pe.read_u32(data)))
    print('  raw unwind', pe.read_rva(u, aligned-u+16).hex())
    # find nearby pdata entries after target
    idx = next(i for i,x in enumerate(rf) if x['begin_rva']==target)
    for x in rf[idx:idx+4]:
        print('   next', hex(x['begin_rva']), hex(x['end_rva']), 'size', x['end_rva']-x['begin_rva'])

# Functions whose unwind handler data points at a FuncInfo: validate.
md = Cs(CS_ARCH_X86, CS_MODE_64)
cxx_funcs = []
for e in rf:
    u = e['unwind_info_rva']
    if not u:
        continue
    try:
        hdr = pe.read_u32(u); flags = (hdr >> 3) & 0x1f; count = pe.read_u8(u+2)
        if not (flags & 3):
            continue
        aligned = (u + 4 + count*2 + 3) & ~3
        handler = pe.read_u32(aligned)
        data = aligned + 4
        if handler != 0x3249560:
            continue
        frva = pe.read_u32(data)
        if pe.read_u32(frva) not in (0x19930520,0x19930521,0x19930522):
            continue
        cxx_funcs.append((e, frva))
    except Exception:
        pass
print('real cxx handler funcs', len(cxx_funcs))

bad = []
good = 0
for e, frva in cxx_funcs:
    f = struct.unpack('<10I', pe.read_rva(frva, 40))
    max_state, ntry, trymap = f[1], f[3], f[4]
    if trymap == 0 or ntry == 0:
        continue
    for t in range(min(ntry, 32)):
        try:
            lo, hi, ch, nc, harr = struct.unpack('<4iI', pe.read_rva(trymap + t*20, 20))
        except Exception:
            break
        for c in range(min(nc, 16)):
            try:
                vals = struct.unpack('<5I', pe.read_rva(harr + c*20, 20))
            except Exception:
                break
            if vals[3] and not (0x1000 <= vals[3] < 0x3492000):
                bad.append((hex(e['begin_rva']), hex(frva), hex(trymap+t*20), [hex(v) for v in vals]))
            else:
                good += 1
print('reachable handler entries good', good, 'bad', len(bad))
for b in bad[:30]:
    print(' BAD', b)
