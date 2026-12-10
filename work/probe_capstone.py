from capstone.x86 import X86_PREFIX_LOCK, X86_REG_RIP, X86_OP_MEM
print("prefix lock:", hex(X86_PREFIX_LOCK), "rip:", X86_REG_RIP, "op_mem:", X86_OP_MEM)
