import sys, struct, collections
sys.path.insert(0, r'F:\AC-ORIGIN\phase1\scripts')
import common

EXE = r'E:\Assassins-Creed-Origin-SteamRIP.com\Assassins Creed Origins\ACOrigins.exe'
pe = common.PEFile(EXE)
print('size_of_image', hex(pe.size_of_image))

# find all FuncInfo magic hits
finfos = []
for s in pe.sections:
    if s['name'].lower() not in ('.rdata', '_rdata', '.data'):
        continue
    raw = pe.data[s['raw_pointer']:s['raw_pointer'] + s['raw_size']]
    for magic in (0x19930520, 0x19930521, 0x19930522):
        pat = struct.pack('<I', magic)
        start = 0
        while True:
            i = raw.find(pat, start)
            if i < 0:
                break
            finfos.append((s['virtual_address'] + i, magic))
            start = i + 1
print('funcinfo hits', len(finfos))

pos_stats = [collections.Counter() for _ in range(5)]
handler_ptr_stats = collections.Counter()
all_handlers = []
examples = []
for rva, magic in finfos:
    try:
        f = struct.unpack('<10I', pe.read_rva(rva, 40))
    except Exception:
        continue
    max_state, unw, ntry, trymap, nip, ipmap, uh, es, flags = f[1:]
    if max_state > 0x10000 or ntry > 0x1000 or nip > 0x10000:
        continue
    if not (0 < trymap < pe.size_of_image):
        handler_ptr_stats['trymap_oob'] += 1
        continue
    handler_ptr_stats['trymap_ok'] += 1
    for t in range(min(ntry, 64)):
        base = trymap + t * 20
        try:
            lo, hi, ch, nc, harr = struct.unpack('<4iI', pe.read_rva(base, 20))
        except Exception:
            handler_ptr_stats['tryent_read_error'] += 1
            break
        if not (0 < harr < pe.size_of_image):
            handler_ptr_stats['harr_oob'] += 1
            continue
        handler_ptr_stats['harr_ok'] += 1
        for c in range(min(nc, 32)):
            e = harr + c * 20
            try:
                vals = struct.unpack('<5I', pe.read_rva(e, 20))
            except Exception:
                handler_ptr_stats['hent_read_error'] += 1
                break
            for pi, v in enumerate(vals):
                if 0 < v < pe.size_of_image:
                    pos_stats[pi]['in_image'] += 1
                elif v == 0:
                    pos_stats[pi]['zero'] += 1
                elif 0x1000 <= v < 0x3492000:
                    pos_stats[pi]['in_text'] += 1
                else:
                    pos_stats[pi]['oob'] += 1
            all_handlers.append(vals)
            if len(examples) < 10:
                examples.append((hex(rva), hex(base), lo, hi, ch, nc, hex(harr), [hex(v) for v in vals]))

print('handler_ptr_stats', dict(handler_ptr_stats))
for i in range(5):
    print('field', i, dict(pos_stats[i]))
print('examples:')
for e in examples:
    print(' ', e)
print('total handler entries', len(all_handlers))
# distribution of field 3 low dword cluster
if all_handlers:
    f3 = [h[3] for h in all_handlers]
    print('field3 min', hex(min(f3)), 'max', hex(max(f3)))
    print('field3 in text', sum(1 for v in f3 if 0x1000 <= v < 0x3492000))
    print('field4 min', hex(min(h[4] for h in all_handlers)), 'max', hex(max(h[4] for h in all_handlers)))
