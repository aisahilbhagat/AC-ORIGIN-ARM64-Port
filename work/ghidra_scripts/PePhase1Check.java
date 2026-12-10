// Phase 1 Ghidra cross-check: PE image, .pdata, MSVC RTTI, switch table bytes.
// Run with -noanalysis; the script only reads loaded memory and disassembles
// a handful of instructions at known RVAs.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

public class PePhase1Check extends GhidraScript {
    private long u32(Memory mem, Address a) throws Exception {
        byte[] b = new byte[4];
        mem.getBytes(a, b);
        return (b[0] & 0xffL) | ((b[1] & 0xffL) << 8)
             | ((b[2] & 0xffL) << 16) | ((b[3] & 0xffL) << 24);
    }

    private long u64(Memory mem, Address a) throws Exception {
        byte[] b = new byte[8];
        mem.getBytes(a, b);
        long v = 0;
        for (int i = 7; i >= 0; i--) {
            v = (v << 8) | (b[i] & 0xffL);
        }
        return v;
    }

    private void dumpInsn(Address a) throws Exception {
        disassemble(a);
        Instruction insn = getInstructionAt(a);
        if (insn == null) {
            println("INSN " + a + " = <none>");
        } else {
            println("INSN " + a + " = " + insn.toString());
        }
    }

    @Override
    public void run() throws Exception {
        Memory mem = currentProgram.getMemory();
        Address ib = currentProgram.getImageBase();
        println("PROGRAM=" + currentProgram.getName());
        println("BASE=" + ib);
        println("LANG=" + currentProgram.getLanguageID());
        println("BLOCKS=" + mem.getBlocks().length);
        for (MemoryBlock b : mem.getBlocks()) {
            println(String.format("BLOCK %-10s start=%s size=0x%x", b.getName(), b.getStart(), b.getSize()));
        }

        Address pdata = ib.add(0x52ab000L);
        long begin = u32(mem, pdata);
        long end = u32(mem, pdata.add(4));
        long unwind = u32(mem, pdata.add(8));
        println(String.format("PDATA0 begin=0x%x end=0x%x unwind=0x%x", begin, end, unwind));

        Address vt = ib.add(58581736L);
        long colPtr = u64(mem, vt.subtract(8));
        long method0 = u64(mem, vt);
        Address col = ib.add(59985432L);
        long colSelf = u32(mem, col.add(20));
        long colSig = u32(mem, col);
        long tdRva = u32(mem, col.add(12));
        println(String.format("VTTABLE rva=0x%x col_ptr=0x%x method0=0x%x", 58581736L, colPtr, method0));
        println(String.format("COL rva=0x%x self=0x%x signature=0x%x td_rva=0x%x", 59985432L, colSelf, colSig, tdRva));
        println(String.format("COL checks col_ptr_ok=%s self_ok=%s td_ok=%s",
            colPtr == ib.add(59985432L).getOffset(),
            colSelf == 59985432L,
            tdRva == 75025824L));

        Address table = ib.add(0x7f4f38L);
        println(String.format("SWITCH table=0x%x first_entry=0x%x", 0x7f4f38L, u32(mem, table)));
        Address fn = ib.add(0x7ef850L);
        createFunction(fn, "phase1_switch_check");
        dumpInsn(ib.add(0x7ef907L));
        dumpInsn(ib.add(0x7ef90fL));
        dumpInsn(ib.add(0x7ef912L));

        int externals = 0;
        SymbolIterator it = currentProgram.getSymbolTable().getSymbolIterator();
        while (it.hasNext()) {
            Symbol s = it.next();
            if (s.isExternal()) {
                externals++;
            }
        }
        println("EXTERNAL_SYMBOLS=" + externals);
    }
}
