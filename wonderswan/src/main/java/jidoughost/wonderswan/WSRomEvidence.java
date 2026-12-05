// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.wonderswan;

import java.math.BigInteger;
import java.util.*;
import java.util.function.Consumer;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;
import ghidra.program.model.util.IntPropertyMap;
import ghidra.util.task.TaskMonitor;

/** Physical ROM evidence stays distinct from observed CPU instruction starts. */
public final class WSRomEvidence {
    public static final String STARTS = "WS_EXECUTED_START", CODE = "WS_EXECUTED_ROM";
    private WSRomEvidence() { }

    static IntPropertyMap property(Program p, String name) throws Exception {
        var maps = p.getUsrPropertyManager();
        var map = maps.getIntPropertyMap(name);
        return map == null ? maps.createIntPropertyMap(name) : map;
    }

    static int flags(Program p, WSEvidence ev, Address a) {
        if (ev.romFlags.length == 0) return 0;
        var off = WSRom.offsetOf(p, a);
        return off.isPresent() && off.getAsLong() < ev.romFlags.length ? ev.romFlags[(int)off.getAsLong()] & 255 : 0;
    }

    static boolean code(Program p, WSEvidence ev, Address a, int length) {
        if (length <= 0) return false;
        for (int k = 0; k < length; k++) if ((flags(p, ev, a.add(k)) & 1) == 0) return false;
        return true;
    }

    public static boolean executed(Program p, WSEvidence ev, Address a) {
        if ((flags(p, ev, a) & 1) != 0) return true;
        if (a.getAddressSpace().isOverlaySpace()) {
            MemoryBlock b = p.getMemory().getBlock(a);
            Set<Integer> banks = ev.windowBanks.get(a.getOffset());
            if (b == null || banks == null) return false;
            for (int bank : banks) if (b.getName().equals(WSRomWindows.name(a.getOffset() < 0x30000 ? 0x2000 : 0x3000, bank))) return ev.executed(a.getOffset());
            return false;
        }
        return ev.executed(a.getOffset());
    }

    public static void prepare(Program p, WSEvidence ev, Consumer<String> emit, TaskMonitor monitor) throws Exception {
        var starts = property(p, STARTS);
        for (var e : ev.cs.entrySet()) {
            long lin = e.getKey();
            if (lin >= 0x20000 && lin < 0x40000) {
                Set<Integer> banks = ev.windowBanks.get(lin);
                if (banks != null) for (int bank : banks) {
                    MemoryBlock b = WSRomWindows.view(p, lin < 0x30000 ? 0x2000 : 0x3000, bank, true, monitor);
                    starts.add(b.getStart().add(lin & 65535), 3);
                }
            } else {
                Address a = ((SegmentedAddressSpace)p.getAddressFactory().getDefaultAddressSpace()).getAddress(e.getValue(), (int)(lin - ((long)e.getValue()<<4)) & 65535);
                if (p.getMemory().contains(a)) starts.add(a, 3);
            }
        }
        // Resolve known static bank selections before assigning a window to window-only bytes.
        for (Instruction i : p.getListing().getInstructions(true)) for (Address target : i.getFlows()) {
            if (target.getAddressSpace().isOverlaySpace() || target.getOffset() < 0x20000 || target.getOffset() >= 0x40000) continue;
            Integer bank = staticBank(p, i, target.getOffset());
            if (bank != null) WSRomWindows.view(p, target.getOffset() < 0x30000 ? 0x2000 : 0x3000, bank, true, monitor);
        }
        // CDL marks physical bytes, not C2 versus C3. Give otherwise unmapped executed banks a ROM0
        // analysis view, explicitly classified as unknown CPU placement; never synthesize a CPU visit.
        for (int off = 0; off < ev.romFlags.length; off++) {
            if ((ev.romFlags[off] & 1) == 0) continue;
            int bank = WSRomWindows.bank(off, ev.romFlags.length);
            long effective = off + WSHardware.padSize(ev.romFlags.length);
            long lin = effective & 0xfffff;
            long expected = WSHardware.fileOffset(WSHardware.linearToRom(lin, WSHardware.RESET_C0, WSHardware.effectiveSize(ev.romFlags.length)), ev.romFlags.length);
            if (lin >= 0x40000 && expected == off) continue;
            boolean imaged = false;
            for (int seg : new int[]{0x2000, 0x3000}) {
                MemoryBlock b = p.getMemory().getBlock(WSRomWindows.name(seg, bank));
                if (b != null && b.isExecute()) { imaged = true; break; }
            }
            if (!imaged) {
                MemoryBlock b = WSRomWindows.view(p, 0x2000, bank, true, monitor);
                p.getBookmarkManager().setBookmark(b.getStart(), BookmarkType.ANALYSIS, "WSBankEvidence", "Executed ROM bank; CPU window unknown in byte coverage. ROM0 is an analysis placement, not an observed C2 value.");
                emit.accept(String.format("{\"rule\":\"B2R\",\"bank\":\"%04x\",\"view\":\"%s\",\"placement\":\"CPU_WINDOW_UNKNOWN\"}", bank, b.getName()));
            }
        }
    }

    public static void seedWindows(Program p, WSEvidence ev, Consumer<String> emit, TaskMonitor monitor) throws Exception {
        var starts = property(p, STARTS);
        var cs = p.getProgramContext().getRegister("csval");
        AddressSet seeds = new AddressSet();
        List<Address> entries = new ArrayList<>();
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            if (!b.isExecute() || !(b.getName().startsWith("ROM0_BANK_") || b.getName().startsWith("ROM1_BANK_"))) continue;
            for (int k = 0; k < b.getSize(); k++) {
                Address a = b.getStart().add(k);
                int f = flags(p, ev, a);
                if ((f & 1) == 0 || (f & 12) == 0) continue;
                starts.add(a, 2);
                if ((f & 8) != 0) entries.add(a);
                if (p.getListing().getInstructionContaining(a) == null) {
                    if (cs != null) p.getProgramContext().setValue(cs, a, a, BigInteger.valueOf(a.getOffset() < 0x30000 ? 0x2000 : 0x3000));
                    seeds.add(a);
                }
            }
        }
        WSDecodeRepair.align(p, ev, emit, monitor);
        if (!seeds.isEmpty()) new DisassembleCommand(seeds, null, true).applyTo(p, monitor);
        int created = 0;
        for (Address a : entries) {
            if (p.getListing().getInstructionAt(a) != null && p.getFunctionManager().getFunctionAt(a) == null && new CreateFunctionCmd(a).applyTo(p, monitor)) created++;
        }
        emit.accept(String.format("{\"rule\":\"B2R\",\"starts\":%d,\"functions\":%d}", seeds.getNumAddresses(), created));
    }

    private static final String[] REG8 = { "AL", "CL", "DL", "BL", "AH", "CH", "DH", "BH" };
    private static final String[] REG16 = { "AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI" };

    private record BankSetter(int port, boolean wide16, String reg, Integer constantVal) { }

    /** Track constant 8-bit/16-bit general register values across a join-free slice. */
    private static final class ConstRegs {
        final Map<String, Integer> r8 = new HashMap<>();
        final Map<String, Integer> r16 = new HashMap<>();

        Integer get8(String name) { return r8.get(name); }

        Integer get16(String name) {
            return switch (name) {
                case "AX" -> combine(r8.get("AL"), r8.get("AH"));
                case "BX" -> combine(r8.get("BL"), r8.get("BH"));
                case "CX" -> combine(r8.get("CL"), r8.get("CH"));
                case "DX" -> combine(r8.get("DL"), r8.get("DH"));
                default -> r16.get(name);
            };
        }

        private static Integer combine(Integer lo, Integer hi) {
            return lo == null || hi == null ? null : (lo & 0xFF) | ((hi & 0xFF) << 8);
        }

        void set8(String name, Integer val) {
            if (val == null) r8.remove(name);
            else r8.put(name, val & 0xFF);
        }

        void set16(String name, Integer val) {
            if ("SP".equals(name)) return;
            switch (name) {
                case "AX" -> { set8("AL", val == null ? null : val & 0xFF); set8("AH", val == null ? null : (val >>> 8) & 0xFF); }
                case "BX" -> { set8("BL", val == null ? null : val & 0xFF); set8("BH", val == null ? null : (val >>> 8) & 0xFF); }
                case "CX" -> { set8("CL", val == null ? null : val & 0xFF); set8("CH", val == null ? null : (val >>> 8) & 0xFF); }
                case "DX" -> { set8("DL", val == null ? null : val & 0xFF); set8("DH", val == null ? null : (val >>> 8) & 0xFF); }
                default -> { if (val == null) r16.remove(name); else r16.put(name, val & 0xFFFF); }
            }
        }

        void invalidate(String name) {
            switch (name) {
                case "AX", "BX", "CX", "DX", "SI", "DI", "BP" -> set16(name, null);
                case "AL", "AH", "BL", "BH", "CL", "CH", "DL", "DH" -> set8(name, null);
                default -> { }
            }
        }

        void clear() { r8.clear(); r16.clear(); }

        /** Apply constant immediate moves, self-zero XOR/SUB, and reg-to-reg MOV. Returns true if handled. */
        boolean applyConstOp(byte[] bytes) {
            if (bytes == null || bytes.length == 0) return false;
            int op = bytes[0] & 0xFF;
            if (op >= 0xB0 && op <= 0xB7 && bytes.length == 2) {
                set8(REG8[op - 0xB0], bytes[1] & 0xFF);
                return true;
            }
            if (op >= 0xB8 && op <= 0xBF && bytes.length == 3) {
                set16(REG16[op - 0xB8], (bytes[1] & 0xFF) | ((bytes[2] & 0xFF) << 8));
                return true;
            }
            if (op == 0xC6 && bytes.length == 3 && ((bytes[1] & 0xF8) == 0xC0)) {
                set8(REG8[bytes[1] & 7], bytes[2] & 0xFF);
                return true;
            }
            if (op == 0xC7 && bytes.length == 4 && ((bytes[1] & 0xF8) == 0xC0)) {
                set16(REG16[bytes[1] & 7], (bytes[2] & 0xFF) | ((bytes[3] & 0xFF) << 8));
                return true;
            }
            if (bytes.length == 2 && (bytes[1] & 0xC0) == 0xC0) {
                int reg = (bytes[1] >>> 3) & 7, rm = bytes[1] & 7;
                if ((op == 0x30 || op == 0x32 || op == 0x28 || op == 0x2A) && reg == rm) {
                    set8(REG8[rm], 0);
                    return true;
                }
                if ((op == 0x31 || op == 0x33 || op == 0x29 || op == 0x2B) && reg == rm) {
                    set16(REG16[rm], 0);
                    return true;
                }
                if (op == 0x88) { set8(REG8[rm], get8(REG8[reg])); return true; }
                if (op == 0x8A) { set8(REG8[reg], get8(REG8[rm])); return true; }
                if (op == 0x89) { set16(REG16[rm], get16(REG16[reg])); return true; }
                if (op == 0x8B) { set16(REG16[reg], get16(REG16[rm])); return true; }
            }
            return false;
        }
    }

    /** Constant bank writes in an uninterrupted predecessor chain. Joins/unproven calls invalidate the proof. */
    public static Integer staticBank(Program p, Instruction site, long target) throws Exception {
        return staticBank(p, site, target, WSRom.size(p));
    }

    static Integer staticBank(Program p, Instruction site, long target, long romSize) throws Exception {
        List<Instruction> chain = new ArrayList<>();
        Instruction i = site;
        for (int n = 0; n < 64; n++) {
            chain.add(i);
            boolean join = false;
            for (Reference r : p.getReferenceManager().getReferencesTo(i.getAddress())) if (r.getReferenceType().isFlow() && !r.getReferenceType().isFallthrough()) { join = true; break; }
            if (join) break;
            Instruction prev = p.getListing().getInstructionBefore(i.getAddress());
            if (prev == null || !i.getAddress().equals(prev.getFallThrough())) break;
            if (prev.getFlowType().isCall()
                    && !preservesBank(p, prev, target, new HashSet<>())
                    && bankSetterHelper(p, prev, target) == null) break;
            i = prev;
        }
        Collections.reverse(chain);
        ConstRegs regs = new ConstRegs();
        Integer low = null, high = romSize > 0x1000000 ? null : 0;
        int port = target < 0x30000 ? 0xc2 : 0xc3, wide = target < 0x30000 ? 0xd2 : 0xd4;
        for (Instruction ins : chain) {
            byte[] bytes = ins.getBytes();
            int op = bytes.length > 0 ? (bytes[0] & 255) : -1;
            if (regs.applyConstOp(bytes)) {
                continue;
            }
            if (op == 0xe6 || op == 0xe7 || op == 0xee || op == 0xef) {
                Integer out = op == 0xe6 || op == 0xe7 ? Integer.valueOf(bytes[1] & 255) : regs.get16("DX");
                if (out == null) {
                    // An unknown port can change either bank register; later known writes
                    // may establish a new proof, but the old bank is no longer justified.
                    low = null;
                    high = romSize > 0x1000000 ? null : 0;
                } else {
                    out &= 255;
                    boolean wide16 = (op == 0xe7 || op == 0xef);
                    if (out == port || out == wide) low = regs.get8("AL");
                    if (wide16 && (((out + 1) & 255) == port || ((out + 1) & 255) == wide)) low = regs.get8("AH");
                    if (out == wide && wide16) high = regs.get8("AH");
                    if (out == wide + 1) high = regs.get8("AL");
                }
            } else if (ins.getFlowType().isCall()) {
                BankSetter setter = bankSetterHelper(p, ins, target);
                if (setter != null) {
                    Integer val = setter.constantVal() != null ? setter.constantVal()
                        : setter.wide16() ? regs.get16(setter.reg()) : regs.get8(setter.reg());
                    if (setter.port() == port || setter.port() == wide) {
                        low = val == null ? null : (val & 0xFF);
                    }
                    if (setter.port() == wide && setter.wide16()) {
                        high = val == null ? null : ((val >>> 8) & 0xFF);
                    }
                }
                regs.clear();
            } else {
                for (Object result : ins.getResultObjects()) if (result instanceof Register r) {
                    regs.invalidate(r.getName().toUpperCase(Locale.ROOT));
                }
            }
        }
        if (low == null || high == null) return null;
        int raw = low | (high << 8);
        long file = WSHardware.fileOffset(WSHardware.bankToRom(raw, WSHardware.effectiveSize(romSize)), romSize);
        return file < 0 ? null : WSRomWindows.bank(file, romSize);
    }

    /** B3h: prove a small single-block leaf bank-setter helper (<= 64 B, plain RET/RETF, zero memory
     *  stores, exactly one constant-port OUT to 0xC2/0xC3/0xD2/0xD4 driven by an unmodified entry register). */
    private static BankSetter bankSetterHelper(Program p, Instruction call, long target) throws Exception {
        if (call.getFlowType().isComputed() || call.getFlows().length != 1) return null;
        Function f = p.getFunctionManager().getFunctionAt(call.getFlows()[0]);
        if (f == null || f.isExternal() || f.isThunk() || f.getBody().getNumAddresses() > 64) return null;
        int port = target < 0x30000 ? 0xc2 : 0xc3, wide = target < 0x30000 ? 0xd2 : 0xd4;
        AddressSet undecoded = new AddressSet(f.getBody());
        Address expected = f.getEntryPoint();
        ConstRegs consts = new ConstRegs();
        Map<String, String> sym8 = new HashMap<>();
        Map<String, String> sym16 = new HashMap<>();
        for (String r : REG8) sym8.put(r, r);
        for (String r : REG16) if (!"SP".equals(r)) sym16.put(r, r);
        BankSetter found = null;
        boolean sawRet = false;
        for (Instruction ins : p.getListing().getInstructions(f.getBody(), true)) {
            if (sawRet || expected == null || !ins.getAddress().equals(expected)) return null;
            undecoded.delete(ins.getMinAddress(), ins.getMaxAddress());
            if (ins.getFlowType().isJump() || ins.getFlowType().isConditional() || ins.getFlowType().isCall()) return null;
            String mn = ins.getMnemonicString().toUpperCase(Locale.ROOT);
            if (mn.startsWith("INT") || mn.equals("HLT") || mn.startsWith("PUSH") || mn.startsWith("POP")
                    || mn.startsWith("STOS") || mn.startsWith("MOVS")) return null;
            byte[] bytes = ins.getBytes();
            int op = bytes.length > 0 ? (bytes[0] & 0xFF) : -1;
            if (mn.equals("RET") || mn.equals("RETF")) {
                if (ins.getNumOperands() != 0 || bytes.length != 1 || (op != 0xC3 && op != 0xCB)) return null;
                sawRet = true;
                expected = null;
                continue;
            }
            if (ins.getFlowType().isTerminal()) return null;
            // Zero memory stores guardrail
            ghidra.program.model.pcode.PcodeOp[] pcode = ins.getPcode();
            if (pcode != null) {
                for (ghidra.program.model.pcode.PcodeOp po : pcode) {
                    if (po.getOpcode() == ghidra.program.model.pcode.PcodeOp.STORE) {
                        var io = p.getAddressFactory().getAddressSpace("io");
                        if (io == null || !po.getInput(0).isConstant() || (int) po.getInput(0).getOffset() != io.getSpaceID()) {
                            return null;
                        }
                    }
                }
            }
            if (op == 0xe6 || op == 0xe7 || op == 0xee || op == 0xef) {
                if (found != null) return null;
                Integer out = (op == 0xe6 || op == 0xe7) ? Integer.valueOf(bytes[1] & 0xFF) : consts.get16("DX");
                if (out == null) return null;
                out &= 0xFF;
                boolean wide16 = (op == 0xe7 || op == 0xef);
                if (wide16) {
                    if (out == wide) {
                        Integer cval = consts.get16("AX");
                        String sval = sym16.get("AX");
                        if (cval == null && sval == null) return null;
                        found = new BankSetter(out, true, sval, cval);
                    } else if (out == port) {
                        Integer cval = consts.get8("AL");
                        String sval = sym8.get("AL");
                        if (cval == null && sval == null) return null;
                        found = new BankSetter(port, false, sval, cval);
                    } else if (((out + 1) & 0xFF) == port || ((out + 1) & 0xFF) == wide) {
                        Integer cval = consts.get8("AH");
                        String sval = sym8.get("AH");
                        if (cval == null && sval == null) return null;
                        found = new BankSetter((out + 1) & 0xFF, false, sval, cval);
                    } else {
                        return null;
                    }
                } else {
                    if (out != port && out != wide) return null;
                    Integer cval = consts.get8("AL");
                    String sval = sym8.get("AL");
                    if (cval == null && sval == null) return null;
                    found = new BankSetter(out, false, sval, cval);
                }
            } else if (bytes.length == 2 && (bytes[1] & 0xC0) == 0xC0 && (op == 0x88 || op == 0x8A || op == 0x89 || op == 0x8B)) {
                int reg = (bytes[1] >>> 3) & 7, rm = bytes[1] & 7;
                if (op == 0x88 || op == 0x8A) {
                    String dst = op == 0x88 ? REG8[rm] : REG8[reg];
                    String src = op == 0x88 ? REG8[reg] : REG8[rm];
                    consts.set8(dst, consts.get8(src));
                    String sv = sym8.get(src);
                    if (sv == null) sym8.remove(dst); else sym8.put(dst, sv);
                    invalidateSym16For8(sym16, dst);
                } else {
                    String dst = op == 0x89 ? REG16[rm] : REG16[reg];
                    String src = op == 0x89 ? REG16[reg] : REG16[rm];
                    if ("SP".equals(dst) || "SP".equals(src)) return null;
                    consts.set16(dst, consts.get16(src));
                    String sv = sym16.get(src);
                    if (sv == null) sym16.remove(dst); else sym16.put(dst, sv);
                    invalidateSym8For16(sym8, dst);
                }
            } else if (consts.applyConstOp(bytes)) {
                // Constant write overwrites any entry-register provenance of the written register
                if (op >= 0xB0 && op <= 0xB7) { sym8.remove(REG8[op - 0xB0]); invalidateSym16For8(sym16, REG8[op - 0xB0]); }
                else if (op >= 0xB8 && op <= 0xBF) { sym16.remove(REG16[op - 0xB8]); invalidateSym8For16(sym8, REG16[op - 0xB8]); }
                else if (op == 0xC6) { sym8.remove(REG8[bytes[1] & 7]); invalidateSym16For8(sym16, REG8[bytes[1] & 7]); }
                else if (op == 0xC7) { sym16.remove(REG16[bytes[1] & 7]); invalidateSym8For16(sym8, REG16[bytes[1] & 7]); }
                else if (op == 0x30 || op == 0x32 || op == 0x28 || op == 0x2A) { sym8.remove(REG8[bytes[1] & 7]); invalidateSym16For8(sym16, REG8[bytes[1] & 7]); }
                else if (op == 0x31 || op == 0x33 || op == 0x29 || op == 0x2B) { sym16.remove(REG16[bytes[1] & 7]); invalidateSym8For16(sym8, REG16[bytes[1] & 7]); }
            } else {
                // Reject memory destination operands when p-code is absent
                if (ins.getNumOperands() > 0 && ins.getDefaultOperandRepresentation(0).contains("[")
                        && !mn.equals("CMP") && !mn.equals("TEST")) return null;
                for (Object result : ins.getResultObjects()) if (result instanceof Register r) {
                    String rn = r.getName().toUpperCase(Locale.ROOT);
                    consts.invalidate(rn);
                    sym8.remove(rn);
                    sym16.remove(rn);
                    invalidateSym16For8(sym16, rn);
                    invalidateSym8For16(sym8, rn);
                }
            }
            expected = ins.getFallThrough();
        }
        return sawRet && undecoded.isEmpty() ? found : null;
    }

    private static void invalidateSym16For8(Map<String, String> sym16, String r8) {
        if (r8.length() == 2 && (r8.charAt(1) == 'L' || r8.charAt(1) == 'H')) {
            sym16.remove(r8.charAt(0) + "X");
        }
    }

    private static void invalidateSym8For16(Map<String, String> sym8, String r16) {
        if (r16.length() == 2 && r16.charAt(1) == 'X') {
            sym8.remove(r16.charAt(0) + "L");
            sym8.remove(r16.charAt(0) + "H");
        }
    }

    /** An automatic function in an uninitialized CPU window has no instruction image. Preserve
     * its provenance and navigation candidates; physical sub-entries live in their own banks. */
    public static int classifyUnmappedWindows(Program p, WSEvidence ev, Consumer<String> emit) throws Exception {
        List<Function> placeholders = new ArrayList<>();
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            Address a = f.getEntryPoint(); MemoryBlock b = p.getMemory().getBlock(a);
            if (b != null && !b.isOverlay() && !b.isInitialized() && a.getOffset() >= 0x20000 && a.getOffset() < 0x40000
                && f.getSymbol().getSource() == SourceType.DEFAULT) placeholders.add(f);
        }
        for (Function f : placeholders) {
            Address a = f.getEntryPoint(); List<Address> candidates = new ArrayList<>();
            for (Function mapped : p.getFunctionManager().getFunctions(true)) {
                Address t = mapped.getEntryPoint();
                if ((t.getOffset() & 65535) == (a.getOffset() & 65535) && (flags(p, ev, t) & 8) != 0) candidates.add(t);
            }
            List<Reference> incoming = new ArrayList<>();
            for (Reference r : p.getReferenceManager().getReferencesTo(a)) incoming.add(r);
            for (Reference r : incoming) for (Address t : candidates)
                p.getReferenceManager().addMemoryReference(r.getFromAddress(), t, RefType.DATA, SourceType.ANALYSIS, Reference.MNEMONIC);
            p.getBookmarkManager().setBookmark(a, BookmarkType.ANALYSIS, "WSBankEvidence",
                "UNMAPPED_WINDOW: automatic placeholder has no bytes or instructions. Bank remains unresolved; physical sub-entry candidates " + candidates);
            emit.accept(String.format("{\"rule\":\"B2R\",\"old\":\"%s\",\"classification\":\"UNMAPPED_WINDOW_PLACEHOLDER\",\"candidates\":\"%s\",\"incoming_refs_retained\":%d}", a, candidates, incoming.size()));
            p.getFunctionManager().removeFunction(a);
        }
        return placeholders.size();
    }

    private static boolean preservesBank(Program p, Instruction call, long target, Set<Address> visited) throws Exception {
        if (call.getFlowType().isComputed() || call.getFlows().length != 1 || visited.size() >= 32) return false;
        Function f = p.getFunctionManager().getFunctionAt(call.getFlows()[0]);
        if (f == null || !visited.add(f.getEntryPoint()) || f.getBody().getNumAddresses() > 2048) return false;
        int port = target < 0x30000 ? 0xc2 : 0xc3, wide = target < 0x30000 ? 0xd2 : 0xd4;
        AddressSet undecoded = new AddressSet(f.getBody());
        for (Instruction ins : p.getListing().getInstructions(f.getBody(), true)) {
            undecoded.delete(ins.getMinAddress(), ins.getMaxAddress());
            if (ins.getFlowType().isJump()) {
                if (ins.getFlowType().isComputed()) return false;
                for (Address flow : ins.getFlows()) if (!f.getBody().contains(flow)) return false;
            }
            String mnemonic = ins.getMnemonicString();
            if (mnemonic.startsWith("OUT")) {
                byte[] raw = ins.getBytes();
                if (raw.length != 2 || ((raw[0] & 255) != 0xe6 && (raw[0] & 255) != 0xe7)) return false;
                int out = raw[1] & 255;
                boolean wide16 = (raw[0] & 255) == 0xe7;
                if (out == port || out == wide || out == wide + 1) return false;
                if (wide16 && (((out + 1) & 255) == port || ((out + 1) & 255) == wide)) return false;
            }
            if (ins.getFlowType().isCall() && !preservesBank(p, ins, target, visited)) return false;
        }
        visited.remove(f.getEntryPoint());
        return undecoded.isEmpty();
    }

    /** Classify the original view before removing automatic code; explicit/user functions are retained. */
    public static void relocateWindowStub(Program p, Address old, Address correct, WSEvidence ev,
                                          Consumer<String> emit, TaskMonitor monitor) throws Exception {
        Function f = p.getFunctionManager().getFunctionAt(old);
        if (f == null || old.equals(correct)) return;
        MemoryBlock b = p.getMemory().getBlock(old);
        boolean unresolved = b != null && !b.isInitialized();
        boolean executed = executed(p, ev, old);
        for (Instruction ins : p.getListing().getInstructions(f.getBody(), true)) if (executed(p, ev, ins.getAddress())) { executed = true; break; }
        p.getBookmarkManager().setBookmark(old, BookmarkType.ANALYSIS, "WSBankEvidence",
            (unresolved ? "UNMAPPED_WINDOW" : executed ? "EXECUTED_VIEW_RETAINED" : "WRONG_BANK_UNEXECUTED") + "; correct target " + correct);
        if ((unresolved || !executed) && f.getSymbol().getSource() == SourceType.DEFAULT) {
            AddressSet body = new AddressSet(f.getBody());
            p.getFunctionManager().removeFunction(old);
            for (AddressRange range : body) p.getListing().clearCodeUnits(range.getMinAddress(), range.getMaxAddress(), false);
        }
        emit.accept(String.format("{\"rule\":\"B2R\",\"old\":\"%s\",\"correct\":\"%s\",\"classification\":\"%s\"}", old, correct,
            unresolved ? "UNMAPPED_WINDOW" : executed ? "EXECUTED_VIEW_RETAINED" : "WRONG_BANK_UNEXECUTED"));
    }
}
