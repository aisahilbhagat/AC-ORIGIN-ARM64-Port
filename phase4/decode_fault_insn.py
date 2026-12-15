import capstone, struct

md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
md.detail = True

words = [0xb8e00020, 0xd65f03c0, 0x2a0003f0, 0x885ffc20]
print('--- fault instruction window (as read at pc) ---')
buf = b''.join(struct.pack('<I', w) for w in words)
for insn in md.disasm(buf, 0x2091e580):
    print('%08X  %s %s' % (insn.address, insn.mnemonic, insn.op_str))

# also try byte-order flipped just in case
print('\n--- byte-swapped interpretation ---')
for w in words:
    b = struct.pack('>I', w)
    for insn in md.disasm(b, 0):
        print('%08X  %s %s' % (w, insn.mnemonic, insn.op_str))
