import re
line = '  c.rip = 0x2C12310ull; unsupported_insn(c, 0x2C12310ull, "movshdup");'
print('Line:', repr(line))
# Try simpler pattern
pattern = re.compile(r'unsupported_insn')
print('Simple match:', bool(pattern.search(line)))
pattern2 = re.compile(r'movshdup')
print('movshdup match:', bool(pattern2.search(line)))
pattern3 = re.compile(r'unsupported_insn\(c')
print('unsupported_insn(c match:', bool(pattern3.search(line)))
