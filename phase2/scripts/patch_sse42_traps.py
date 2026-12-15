#!/usr/bin/env python3
# Phase 2.5 — Patch trapped SSE4.2 instructions (pcmpistri, movshdup)
# Scans phase2/src/generated/ for quarantine traps / unsupported insns and
# replaces them with calls to ac::pcmpistri / ac::movshdup_ps helpers.

import os, re, sys

GEN_ROOT = r"F:\AC-ORIGIN\phase2\src\generated"
HELPER_HEADER = r"F:\AC-ORIGIN\phase2\include\ac_sse42_helpers.hpp"

# Patterns to find in generated .cpp files (flexible whitespace)
# Note: hex numbers use "ull" suffix, so match "u" followed by optional "ll"
PCMPISTRI_TRAP = re.compile(
    r'unsupported_insn\s*\(\s*c\s*,\s*0x[0-9A-Fa-f]+ull?\s*,\s*"pcmpistri"\s*\)\s*;'
)
MOVSHDUP_TRAP = re.compile(
    r'unsupported_insn\s*\(\s*c\s*,\s*0x[0-9A-Fa-f]+ull?\s*,\s*"movshdup"\s*\)\s*;'
)

# Also match direct quarantine traps for these mnemonics
QUAR_PCMPISTRI = re.compile(
    r'quarantine_trap\s*\(\s*c\s*,\s*0x[0-9A-Fa-f]+ull?\s*,\s*"pcmpistri"\s*\)\s*;'
)
QUAR_MOVSHDUP = re.compile(
    r'quarantine_trap\s*\(\s*c\s*,\s*0x[0-9A-Fa-f]+ull?\s*,\s*"movshdup"\s*\)\s*;'
)

# Replacement templates
PCMPISTRI_REPL = '''// pcmpistri lowered via ac::pcmpistri helper
c.rcx = (uint64_t)ac::pcmpistri((const void*)(c.rsi), (const void*)(c.rdi), (int)(c.rcx & 0xFF));'''

MOVSHDUP_REPL = '''// movshdup lowered via ac::movshdup_ps helper
c.xmm[0].f = ac::movshdup_ps(c.xmm[0].f);'''

def patch_file(path):
    with open(path, 'r', encoding='ascii') as f:
        content = f.read()

    original = content
    changed = False

    # Replace unsupported_insn traps
    if PCMPISTRI_TRAP.search(content):
        content = PCMPISTRI_TRAP.sub(PCMPISTRI_REPL, content)
        changed = True
    if MOVSHDUP_TRAP.search(content):
        content = MOVSHDUP_TRAP.sub(MOVSHDUP_REPL, content)
        changed = True

    # Replace quarantine traps (same pattern)
    if QUAR_PCMPISTRI.search(content):
        content = QUAR_PCMPISTRI.sub(PCMPISTRI_REPL, content)
        changed = True
    if QUAR_MOVSHDUP.search(content):
        content = QUAR_MOVSHDUP.sub(MOVSHDUP_REPL, content)
        changed = True

    if changed:
        # Ensure helper header is included
        if '#include "ac_sse42_helpers.hpp"' not in content:
            # Insert after global_symbols.hpp include
            content = content.replace(
                '#include "global_symbols.hpp"',
                '#include "global_symbols.hpp"\n#include "ac_sse42_helpers.hpp"'
            )
        with open(path, 'w', encoding='ascii') as f:
            f.write(content)
        return True
    return False

def main():
    patched = 0
    scanned = 0
    for root, dirs, files in os.walk(GEN_ROOT):
        for f in files:
            if f.endswith('.cpp'):
                full = os.path.join(root, f)
                scanned += 1
                if patch_file(full):
                    patched += 1
                    print(f"Patched: {os.path.relpath(full, GEN_ROOT)}")
    print(f"Scanned {scanned} files, patched {patched}")

if __name__ == '__main__':
    main()
