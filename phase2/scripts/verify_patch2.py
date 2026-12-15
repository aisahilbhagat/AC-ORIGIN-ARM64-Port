import re
f = r'F:\AC-ORIGIN\phase2\src\generated\batch_01_math_simd\part_008.cpp'
with open(f, 'r', encoding='ascii') as fp:
    content = fp.read()
    if 'ac::pcmpistri' in content:
        print('pcmpistri helper call found')
    if 'unsupported_insn' in content and 'pcmpistri' in content:
        print('WARNING: Still has unsupported_insn for pcmpistri')
    else:
        print('All pcmpistri traps replaced')
    if '#include "ac_sse42_helpers.hpp"' in content:
        print('Helper header included')
