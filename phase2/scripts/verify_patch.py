import re
f = r'F:\AC-ORIGIN\phase2\src\generated\batch_01_math_simd\part_007.cpp'
with open(f, 'r', encoding='ascii') as fp:
    content = fp.read()
    if 'ac::movshdup_ps' in content:
        print('Helper call found')
    if 'unsupported_insn' in content and 'movshdup' in content:
        print('WARNING: Still has unsupported_insn for movshdup')
    else:
        print('All movshdup traps replaced')
    if '#include "ac_sse42_helpers.hpp"' in content:
        print('Helper header included')
