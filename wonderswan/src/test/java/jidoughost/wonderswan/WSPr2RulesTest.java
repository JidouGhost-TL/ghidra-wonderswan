// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.wonderswan;

import static org.junit.Assert.*;

import java.lang.reflect.Proxy;
import java.util.*;

import org.junit.Test;

import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.*;
import ghidra.util.task.TaskMonitor;

/** Focused pure-Java unit tests for PR 2 rules: B3-STATIC+/B3h, __lsic86_far/WSReturns WINDOW, and IO-EQUATE. */
public class WSPr2RulesTest {

    static final class MockProg {
        final SegmentedAddressSpace space = new SegmentedAddressSpace("ram", 0);
        final TreeMap<Address, Instruction> insns = new TreeMap<>();
        final Map<Address, List<Reference>> refsTo = new HashMap<>();
        final Map<Address, Function> funcs = new HashMap<>();
        final Map<String, Long> equatesByName = new LinkedHashMap<>();
        final Map<String, List<String>> equatesAtOp = new LinkedHashMap<>();
        final Program program;

        MockProg() {
            AddressFactory af = (AddressFactory) Proxy.newProxyInstance(
                AddressFactory.class.getClassLoader(), new Class<?>[] { AddressFactory.class },
                (p, m, a) -> switch (m.getName()) {
                    case "getDefaultAddressSpace" -> space;
                    case "getAddressSpace" -> "io".equals(a[0]) ? null : space;
                    default -> throw new UnsupportedOperationException(m.getName());
                });
            Listing listing = (Listing) Proxy.newProxyInstance(
                Listing.class.getClassLoader(), new Class<?>[] { Listing.class },
                (p, m, a) -> switch (m.getName()) {
                    case "getInstructionAt" -> insns.get(a[0]);
                    case "getInstructionBefore" -> {
                        var e = insns.lowerEntry((Address) a[0]);
                        yield e == null ? null : e.getValue();
                    }
                    case "getInstructions" -> {
                        List<Instruction> list = new ArrayList<>();
                        if (a.length == 1) {
                            list.addAll(insns.values());
                        } else if (a[0] instanceof AddressSetView asv) {
                            for (Instruction ins : insns.values()) {
                                if (asv.contains(ins.getAddress())) list.add(ins);
                            }
                        }
                        Iterator<Instruction> it = list.iterator();
                        yield (InstructionIterator) Proxy.newProxyInstance(
                            InstructionIterator.class.getClassLoader(), new Class<?>[] { InstructionIterator.class },
                            (ip, im, ia) -> switch (im.getName()) {
                                case "hasNext" -> it.hasNext();
                                case "next" -> it.next();
                                case "iterator" -> it;
                                default -> throw new UnsupportedOperationException(im.getName());
                            });
                    }
                    default -> throw new UnsupportedOperationException(m.getName());
                });
            ReferenceManager rm = (ReferenceManager) Proxy.newProxyInstance(
                ReferenceManager.class.getClassLoader(), new Class<?>[] { ReferenceManager.class },
                (p, m, a) -> switch (m.getName()) {
                    case "getReferencesTo" -> new ReferenceIterator() {
                        final Iterator<Reference> it = refsTo.getOrDefault(a[0], List.of()).iterator();
                        @Override public boolean hasNext() { return it.hasNext(); }
                        @Override public Reference next() { return it.next(); }
                        @Override public Iterator<Reference> iterator() { return this; }
                    };
                    default -> throw new UnsupportedOperationException(m.getName());
                });
            FunctionManager fm = (FunctionManager) Proxy.newProxyInstance(
                FunctionManager.class.getClassLoader(), new Class<?>[] { FunctionManager.class },
                (p, m, a) -> switch (m.getName()) {
                    case "getFunctionAt" -> funcs.get(a[0]);
                    default -> throw new UnsupportedOperationException(m.getName());
                });
            EquateTable eqTable = (EquateTable) Proxy.newProxyInstance(
                EquateTable.class.getClassLoader(), new Class<?>[] { EquateTable.class },
                (p, m, a) -> switch (m.getName()) {
                    case "getEquates" -> {
                        String key = a[0] + "#" + a[1];
                        List<String> names = equatesAtOp.getOrDefault(key, List.of());
                        List<Equate> out = new ArrayList<>();
                        for (String n : names) out.add(makeEquate(n, equatesByName.get(n)));
                        yield out;
                    }
                    case "getEquate" -> {
                        String n = (String) a[0];
                        yield equatesByName.containsKey(n) ? makeEquate(n, equatesByName.get(n)) : null;
                    }
                    case "createEquate" -> {
                        String n = (String) a[0];
                        long v = (Long) a[1];
                        equatesByName.put(n, v);
                        yield makeEquate(n, v);
                    }
                    default -> throw new UnsupportedOperationException(m.getName());
                });
            program = (Program) Proxy.newProxyInstance(
                Program.class.getClassLoader(), new Class<?>[] { Program.class },
                (p, m, a) -> switch (m.getName()) {
                    case "getAddressFactory" -> af;
                    case "getListing" -> listing;
                    case "getReferenceManager" -> rm;
                    case "getFunctionManager" -> fm;
                    case "getEquateTable" -> eqTable;
                    default -> throw new UnsupportedOperationException(m.getName());
                });
        }

        Equate makeEquate(String name, long val) {
            return (Equate) Proxy.newProxyInstance(
                Equate.class.getClassLoader(), new Class<?>[] { Equate.class },
                (p, m, a) -> switch (m.getName()) {
                    case "getName" -> name;
                    case "getValue" -> val;
                    case "addReference" -> {
                        String key = a[0] + "#" + a[1];
                        equatesAtOp.computeIfAbsent(key, k -> new ArrayList<>()).add(name);
                        yield null;
                    }
                    default -> throw new UnsupportedOperationException(m.getName());
                });
        }

        Address at(int seg, int off) { return space.getAddress(seg, off); }

        void addFlowRef(Address from, Address to, RefType type) {
            Reference r = (Reference) Proxy.newProxyInstance(
                Reference.class.getClassLoader(), new Class<?>[] { Reference.class },
                (p, m, a) -> switch (m.getName()) {
                    case "getFromAddress" -> from;
                    case "getToAddress" -> to;
                    case "getReferenceType" -> type;
                    default -> throw new UnsupportedOperationException(m.getName());
                });
            refsTo.computeIfAbsent(to, k -> new ArrayList<>()).add(r);
        }

        Function addFunc(Address entry, Address end) {
            AddressSet body = new AddressSet(entry, end);
            Function f = (Function) Proxy.newProxyInstance(
                Function.class.getClassLoader(), new Class<?>[] { Function.class },
                (p, m, a) -> switch (m.getName()) {
                    case "getEntryPoint" -> entry;
                    case "getBody" -> body;
                    case "isExternal", "isThunk", "isInline" -> false;
                    default -> throw new UnsupportedOperationException(m.getName());
                });
            funcs.put(entry, f);
            return f;
        }

        Instruction addInsn(int seg, int off, String text, byte[] bytes, Address fallFrom, Address fallThrough, Address[] flows) {
            Address addr = at(seg, off);
            int len = bytes != null ? bytes.length : 1;
            Address max = at(seg, off + len - 1);
            String mn = text.contains(" ") ? text.substring(0, text.indexOf(' ')) : text;
            String mnUp = mn.toUpperCase(Locale.ROOT);
            String opsStr = text.contains(" ") ? text.substring(text.indexOf(' ') + 1).trim() : "";
            String[] ops = opsStr.isEmpty() ? new String[0] : opsStr.split(",");
            FlowType ft;
            if (mnUp.equals("CALL") || mnUp.equals("CALLF")) ft = RefType.UNCONDITIONAL_CALL;
            else if (mnUp.equals("RET") || mnUp.equals("RETF") || mnUp.equals("IRET")) ft = RefType.TERMINATOR;
            else if (mnUp.equals("JMP") || mnUp.equals("JMPF")) ft = RefType.UNCONDITIONAL_JUMP;
            else ft = RefType.FALL_THROUGH;
            Address[] effFlows = flows != null ? flows : new Address[0];
            Instruction ins = (Instruction) Proxy.newProxyInstance(
                Instruction.class.getClassLoader(), new Class<?>[] { Instruction.class },
                (p, m, a) -> switch (m.getName()) {
                    case "getAddress", "getMinAddress" -> addr;
                    case "getMaxAddress" -> max;
                    case "getLength" -> len;
                    case "getBytes" -> bytes != null ? bytes : new byte[0];
                    case "getMnemonicString" -> mn;
                    case "getNumOperands" -> ops.length;
                    case "getDefaultOperandRepresentation" -> ops[(Integer) a[0]].trim();
                    case "getRegister" -> null;
                    case "getScalar" -> {
                        int idx = (Integer) a[0];
                        if (idx >= ops.length) yield null;
                        String s = ops[idx].trim().toUpperCase(Locale.ROOT);
                        if (s.startsWith("0X")) yield new Scalar(16, Long.parseLong(s.substring(2), 16));
                        yield null;
                    }
                    case "getFlowType" -> ft;
                    case "getFlows" -> effFlows;
                    case "getFallFrom" -> fallFrom;
                    case "getFallThrough" -> fallThrough;
                    case "getResultObjects" -> new Object[0];
                    case "getPcode" -> new PcodeOp[0];
                    case "toString" -> text;
                    default -> throw new UnsupportedOperationException(m.getName());
                });
            insns.put(addr, ins);
            return ins;
        }
    }

    // --- P2-1: B3-STATIC+ & B3h leaf bank-setter helper tests ---

    @Test
    public void staticBankHandlesXorZeroSubZeroRegCopyAndLeafHelper() throws Exception {
        long romSize = 0x100000; // 1 MiB (16 banks, 0..15)
        long rom0Target = 0x21000;

        // 1. XOR AL, AL; OUT 0xC2, AL; CALLF 2000:1000 -> bank 0 (canonical 0xF0 in 1 MiB ROM)
        MockProg p1 = new MockProg();
        Instruction i1 = p1.addInsn(0x4000, 0x100, "XOR AL,AL", new byte[] { 0x30, (byte) 0xC0 }, null, p1.at(0x4000, 0x102), null);
        Instruction i2 = p1.addInsn(0x4000, 0x102, "OUT 0xC2,AL", new byte[] { (byte) 0xE6, (byte) 0xC2 }, i1.getAddress(), p1.at(0x4000, 0x104), null);
        Instruction i3 = p1.addInsn(0x4000, 0x104, "CALLF 2000:1000", new byte[] { (byte) 0x9A, 0x00, 0x10, 0x00, 0x20 }, i2.getAddress(), p1.at(0x4000, 0x109), new Address[] { p1.at(0x2000, 0x1000) });
        assertEquals(Integer.valueOf(0xF0), WSRomEvidence.staticBank(p1.program, i3, rom0Target, romSize));

        // 2. SUB AX, AX; OUT 0xC2, AL; CALLF 2000:1000 -> bank 0 (canonical 0xF0)
        MockProg p2 = new MockProg();
        Instruction s1 = p2.addInsn(0x4000, 0x100, "SUB AX,AX", new byte[] { 0x29, (byte) 0xC0 }, null, p2.at(0x4000, 0x102), null);
        Instruction s2 = p2.addInsn(0x4000, 0x102, "OUT 0xC2,AL", new byte[] { (byte) 0xE6, (byte) 0xC2 }, s1.getAddress(), p2.at(0x4000, 0x104), null);
        Instruction s3 = p2.addInsn(0x4000, 0x104, "CALLF 2000:1000", new byte[] { (byte) 0x9A, 0x00, 0x10, 0x00, 0x20 }, s2.getAddress(), p2.at(0x4000, 0x109), new Address[] { p2.at(0x2000, 0x1000) });
        assertEquals(Integer.valueOf(0xF0), WSRomEvidence.staticBank(p2.program, s3, rom0Target, romSize));

        // 3. MOV CL, 0x05; MOV AL, CL; OUT 0xC2, AL; CALLF 2000:1000 -> bank 5 (canonical 0xF5)
        MockProg p3 = new MockProg();
        Instruction c1 = p3.addInsn(0x4000, 0x100, "MOV CL,0x5", new byte[] { (byte) 0xB1, 0x05 }, null, p3.at(0x4000, 0x102), null);
        Instruction c2 = p3.addInsn(0x4000, 0x102, "MOV AL,CL", new byte[] { (byte) 0x8A, (byte) 0xC1 }, c1.getAddress(), p3.at(0x4000, 0x104), null);
        Instruction c3 = p3.addInsn(0x4000, 0x104, "OUT 0xC2,AL", new byte[] { (byte) 0xE6, (byte) 0xC2 }, c2.getAddress(), p3.at(0x4000, 0x106), null);
        Instruction c4 = p3.addInsn(0x4000, 0x106, "CALLF 2000:1000", new byte[] { (byte) 0x9A, 0x00, 0x10, 0x00, 0x20 }, c3.getAddress(), p3.at(0x4000, 0x10B), new Address[] { p3.at(0x2000, 0x1000) });
        assertEquals(Integer.valueOf(0xF5), WSRomEvidence.staticBank(p3.program, c4, rom0Target, romSize));

        // 4. B3h leaf helper: MOV BL, 0x07; CALL set_rom0_bl; CALLF 2000:1000 -> bank 7 (canonical 0xF7)
        MockProg p4 = new MockProg();
        Address helper = p4.at(0x4000, 0x500);
        p4.addInsn(0x4000, 0x500, "MOV AL,BL", new byte[] { (byte) 0x8A, (byte) 0xC3 }, null, p4.at(0x4000, 0x502), null);
        p4.addInsn(0x4000, 0x502, "OUT 0xC2,AL", new byte[] { (byte) 0xE6, (byte) 0xC2 }, p4.at(0x4000, 0x500), p4.at(0x4000, 0x504), null);
        p4.addInsn(0x4000, 0x504, "RET", new byte[] { (byte) 0xC3 }, p4.at(0x4000, 0x502), null, null);
        p4.addFunc(helper, p4.at(0x4000, 0x504));
        Instruction h1 = p4.addInsn(0x4000, 0x100, "MOV BL,0x7", new byte[] { (byte) 0xB3, 0x07 }, null, p4.at(0x4000, 0x102), null);
        Instruction h2 = p4.addInsn(0x4000, 0x102, "CALL 0x0500", new byte[] { (byte) 0xE8, (byte) 0xFB, 0x03 }, h1.getAddress(), p4.at(0x4000, 0x105), new Address[] { helper });
        Instruction h3 = p4.addInsn(0x4000, 0x105, "CALLF 2000:1000", new byte[] { (byte) 0x9A, 0x00, 0x10, 0x00, 0x20 }, h2.getAddress(), p4.at(0x4000, 0x10A), new Address[] { p4.at(0x2000, 0x1000) });
        assertEquals(Integer.valueOf(0xF7), WSRomEvidence.staticBank(p4.program, h3, rom0Target, romSize));

        // 5. Negative: B3h helper with memory store is rejected
        MockProg p5 = new MockProg();
        Address badHelper = p5.at(0x4000, 0x500);
        p5.addInsn(0x4000, 0x500, "MOV [0x0100],AL", new byte[] { (byte) 0xA2, 0x00, 0x01 }, null, p5.at(0x4000, 0x503), null);
        p5.addInsn(0x4000, 0x503, "OUT 0xC2,AL", new byte[] { (byte) 0xE6, (byte) 0xC2 }, p5.at(0x4000, 0x500), p5.at(0x4000, 0x505), null);
        p5.addInsn(0x4000, 0x505, "RET", new byte[] { (byte) 0xC3 }, p5.at(0x4000, 0x503), null, null);
        p5.addFunc(badHelper, p5.at(0x4000, 0x505));
        Instruction b1 = p5.addInsn(0x4000, 0x100, "MOV AL,0x7", new byte[] { (byte) 0xB0, 0x07 }, null, p5.at(0x4000, 0x102), null);
        Instruction b2 = p5.addInsn(0x4000, 0x102, "CALL 0x0500", new byte[] { (byte) 0xE8, (byte) 0xFB, 0x03 }, b1.getAddress(), p5.at(0x4000, 0x105), new Address[] { badHelper });
        Instruction b3 = p5.addInsn(0x4000, 0x105, "CALLF 2000:1000", new byte[] { (byte) 0x9A, 0x00, 0x10, 0x00, 0x20 }, b2.getAddress(), p5.at(0x4000, 0x10A), new Address[] { p5.at(0x2000, 0x1000) });
        assertNull("helper with memory store must be rejected", WSRomEvidence.staticBank(p5.program, b3, rom0Target, romSize));

        // 6. Negative: flow join before CALLF invalidates static bank
        p1.addFlowRef(p1.at(0x4000, 0x050), i3.getAddress(), RefType.UNCONDITIONAL_JUMP);
        assertNull("flow join before CALLF must invalidate staticBank", WSRomEvidence.staticBank(p1.program, i3, rom0Target, romSize));
    }

    @Test
    public void staticBankHandles16BitOut0xC2AxForBothRom0AndRom1() throws Exception {
        long romSize = 0x100000; // 1 MiB (16 banks, canonical 0xF0..0xFF)
        long rom0Target = 0x21000;
        long rom1Target = 0x31000;

        // 1. Immediate OUT 0xC2, AX writes AL -> ROM0 (0xC2) and AH -> ROM1 (0xC3)
        MockProg p1 = new MockProg();
        Instruction a1 = p1.addInsn(0x4000, 0x100, "MOV AX,0x0705", new byte[] { (byte) 0xB8, 0x05, 0x07 }, null, p1.at(0x4000, 0x103), null);
        Instruction a2 = p1.addInsn(0x4000, 0x103, "OUT 0xC2,AX", new byte[] { (byte) 0xE7, (byte) 0xC2 }, a1.getAddress(), p1.at(0x4000, 0x105), null);
        Instruction callRom0 = p1.addInsn(0x4000, 0x105, "CALLF 2000:1000", new byte[] { (byte) 0x9A, 0x00, 0x10, 0x00, 0x20 }, a2.getAddress(), p1.at(0x4000, 0x10A), new Address[] { p1.at(0x2000, 0x1000) });
        assertEquals("OUT 0xC2, AX must resolve ROM0 from AL", Integer.valueOf(0xF5), WSRomEvidence.staticBank(p1.program, callRom0, rom0Target, romSize));
        assertEquals("OUT 0xC2, AX must resolve ROM1 from AH", Integer.valueOf(0xF7), WSRomEvidence.staticBank(p1.program, callRom0, rom1Target, romSize));

        // 2. Indirect DX form: MOV DX, 0xC2; MOV AX, 0x0903; OUT DX, AX
        MockProg p2 = new MockProg();
        Instruction d1 = p2.addInsn(0x4000, 0x100, "MOV DX,0x00C2", new byte[] { (byte) 0xBA, (byte) 0xC2, 0x00 }, null, p2.at(0x4000, 0x103), null);
        Instruction d2 = p2.addInsn(0x4000, 0x103, "MOV AX,0x0903", new byte[] { (byte) 0xB8, 0x03, 0x09 }, d1.getAddress(), p2.at(0x4000, 0x106), null);
        Instruction d3 = p2.addInsn(0x4000, 0x106, "OUT DX,AX", new byte[] { (byte) 0xEF }, d2.getAddress(), p2.at(0x4000, 0x107), null);
        Instruction callRom1 = p2.addInsn(0x4000, 0x107, "CALLF 3000:1000", new byte[] { (byte) 0x9A, 0x00, 0x10, 0x00, 0x30 }, d3.getAddress(), p2.at(0x4000, 0x10C), new Address[] { p2.at(0x3000, 0x1000) });
        assertEquals("OUT DX, AX (DX=0xC2) must resolve ROM0 from AL", Integer.valueOf(0xF3), WSRomEvidence.staticBank(p2.program, callRom1, rom0Target, romSize));
        assertEquals("OUT DX, AX (DX=0xC2) must resolve ROM1 from AH", Integer.valueOf(0xF9), WSRomEvidence.staticBank(p2.program, callRom1, rom1Target, romSize));

        // 3. B3h leaf helper executing OUT 0xC2, AX resolves both ROM0 and ROM1
        MockProg p3 = new MockProg();
        Address helper = p3.at(0x4000, 0x500);
        p3.addInsn(0x4000, 0x500, "OUT 0xC2,AX", new byte[] { (byte) 0xE7, (byte) 0xC2 }, null, p3.at(0x4000, 0x502), null);
        p3.addInsn(0x4000, 0x502, "RET", new byte[] { (byte) 0xC3 }, p3.at(0x4000, 0x500), null, null);
        p3.addFunc(helper, p3.at(0x4000, 0x502));
        Instruction h1 = p3.addInsn(0x4000, 0x100, "MOV AX,0x0604", new byte[] { (byte) 0xB8, 0x04, 0x06 }, null, p3.at(0x4000, 0x103), null);
        Instruction h2 = p3.addInsn(0x4000, 0x103, "CALL 0x0500", new byte[] { (byte) 0xE8, (byte) 0xFA, 0x03 }, h1.getAddress(), p3.at(0x4000, 0x106), new Address[] { helper });
        Instruction h3 = p3.addInsn(0x4000, 0x106, "CALLF 3000:1000", new byte[] { (byte) 0x9A, 0x00, 0x10, 0x00, 0x30 }, h2.getAddress(), p3.at(0x4000, 0x10B), new Address[] { p3.at(0x3000, 0x1000) });
        assertEquals("B3h OUT 0xC2, AX helper must resolve ROM0 from AL", Integer.valueOf(0xF4), WSRomEvidence.staticBank(p3.program, h3, rom0Target, romSize));
        assertEquals("B3h OUT 0xC2, AX helper must resolve ROM1 from AH", Integer.valueOf(0xF6), WSRomEvidence.staticBank(p3.program, h3, rom1Target, romSize));

        // 4. Negative: callee executing OUT 0xC2, AX does NOT preserve ROM1 (0xC3)
        MockProg p4 = new MockProg();
        Address clobber = p4.at(0x4000, 0x500);
        p4.addInsn(0x4000, 0x500, "IN AL,0xB5", new byte[] { (byte) 0xE4, (byte) 0xB5 }, null, p4.at(0x4000, 0x502), null);
        p4.addInsn(0x4000, 0x502, "OUT 0xC2,AX", new byte[] { (byte) 0xE7, (byte) 0xC2 }, p4.at(0x4000, 0x500), p4.at(0x4000, 0x504), null);
        p4.addInsn(0x4000, 0x504, "RET", new byte[] { (byte) 0xC3 }, p4.at(0x4000, 0x502), null, null);
        p4.addFunc(clobber, p4.at(0x4000, 0x504));
        Instruction c1 = p4.addInsn(0x4000, 0x100, "MOV AL,0x02", new byte[] { (byte) 0xB0, 0x02 }, null, p4.at(0x4000, 0x102), null);
        Instruction c2 = p4.addInsn(0x4000, 0x102, "OUT 0xC3,AL", new byte[] { (byte) 0xE6, (byte) 0xC3 }, c1.getAddress(), p4.at(0x4000, 0x104), null);
        Instruction c3 = p4.addInsn(0x4000, 0x104, "CALL 0x0500", new byte[] { (byte) 0xE8, (byte) 0xF9, 0x03 }, c2.getAddress(), p4.at(0x4000, 0x107), new Address[] { clobber });
        Instruction c4 = p4.addInsn(0x4000, 0x107, "CALLF 3000:1000", new byte[] { (byte) 0x9A, 0x00, 0x10, 0x00, 0x30 }, c3.getAddress(), p4.at(0x4000, 0x10C), new Address[] { p4.at(0x3000, 0x1000) });
        assertNull("callee executing OUT 0xC2, AX must not preserve ROM1", WSRomEvidence.staticBank(p4.program, c4, rom1Target, romSize));
    }

    // --- P2-3: __lsic86_far selection & WSReturns WINDOW tests ---

    @Test
    public void pureFarLsiFunctionSelectionAndReturnsWindow() {
        assertEquals(32, WSReturns.WINDOW);

        // Positive: pure RETF with CALLF caller
        MockProg p = new MockProg();
        p.addInsn(0x4000, 0x100, "PUSH BP", new byte[] { 0x55 }, null, p.at(0x4000, 0x101), null);
        p.addInsn(0x4000, 0x101, "RETF", new byte[] { (byte) 0xCB }, p.at(0x4000, 0x100), null, null);
        Function fFar = p.addFunc(p.at(0x4000, 0x100), p.at(0x4000, 0x101));
        Instruction callf = p.addInsn(0x4000, 0x050, "CALLF 4000:0100", new byte[] { (byte) 0x9A, 0x00, 0x01, 0x00, 0x40 }, null, p.at(0x4000, 0x055), new Address[] { fFar.getEntryPoint() });
        p.addFlowRef(callf.getAddress(), fFar.getEntryPoint(), RefType.UNCONDITIONAL_CALL);
        assertTrue(WSCompilerRules.isPureFarLsiFunction(p.program, fFar));

        // Negative 1: incoming near CALL rejects __lsic86_far
        Instruction nearCall = p.addInsn(0x4000, 0x060, "CALL 0x0100", new byte[] { (byte) 0xE8, (byte) 0x9D, 0x00 }, null, p.at(0x4000, 0x063), new Address[] { fFar.getEntryPoint() });
        p.addFlowRef(nearCall.getAddress(), fFar.getEntryPoint(), RefType.UNCONDITIONAL_CALL);
        assertFalse("near caller must keep __lsic86", WSCompilerRules.isPureFarLsiFunction(p.program, fFar));

        // Negative 2: mixed RET + RETF rejects __lsic86_far
        p.addInsn(0x4000, 0x200, "RET", new byte[] { (byte) 0xC3 }, null, null, null);
        p.addInsn(0x4000, 0x201, "RETF", new byte[] { (byte) 0xCB }, null, null, null);
        Function fMixed = p.addFunc(p.at(0x4000, 0x200), p.at(0x4000, 0x201));
        assertFalse("mixed RET/RETF must keep __lsic86", WSCompilerRules.isPureFarLsiFunction(p.program, fMixed));

        // Negative 3: RETF imm (callee-pops) rejects __lsic86_far (extrapop=4)
        p.addInsn(0x4000, 0x300, "RETF 0x4", new byte[] { (byte) 0xCA, 0x04, 0x00 }, null, null, null);
        Function fRetfImm = p.addFunc(p.at(0x4000, 0x300), p.at(0x4000, 0x302));
        assertFalse("RETF imm must keep __lsic86", WSCompilerRules.isPureFarLsiFunction(p.program, fRetfImm));
    }

    // --- P2-4: IO-EQUATE tests ---

    @Test
    public void portEquatesAttachNamedHardwarePortsAndRespectGuardrails() throws Exception {
        MockProg p = new MockProg();

        // Positive 1: MOV DX, 0xC2; OUT DX, AL -> BANK_ROM0
        Instruction m1 = p.addInsn(0x4000, 0x100, "MOV DX,0xC2", new byte[] { (byte) 0xBA, (byte) 0xC2, 0x00 }, null, p.at(0x4000, 0x103), null);
        p.addInsn(0x4000, 0x103, "OUT DX,AL", new byte[] { (byte) 0xEE }, m1.getAddress(), p.at(0x4000, 0x104), null);

        // Positive 2: MOV DX, 0xB5; MOV AL, 0x10; IN AL, DX -> KEYPAD
        Instruction m2 = p.addInsn(0x4000, 0x200, "MOV DX,0xB5", new byte[] { (byte) 0xBA, (byte) 0xB5, 0x00 }, null, p.at(0x4000, 0x203), null);
        Instruction m2mid = p.addInsn(0x4000, 0x203, "MOV AL,0x10", new byte[] { (byte) 0xB0, 0x10 }, m2.getAddress(), p.at(0x4000, 0x205), null);
        p.addInsn(0x4000, 0x205, "IN AL,DX", new byte[] { (byte) 0xEC }, m2mid.getAddress(), p.at(0x4000, 0x206), null);

        // Negative 1: DX modified (INC DX) before OUT DX, AL -> no equate
        Instruction m3 = p.addInsn(0x4000, 0x300, "MOV DX,0xC3", new byte[] { (byte) 0xBA, (byte) 0xC3, 0x00 }, null, p.at(0x4000, 0x303), null);
        Instruction m3inc = p.addInsn(0x4000, 0x303, "INC DX", new byte[] { 0x42 }, m3.getAddress(), p.at(0x4000, 0x304), null);
        p.addInsn(0x4000, 0x304, "OUT DX,AL", new byte[] { (byte) 0xEE }, m3inc.getAddress(), p.at(0x4000, 0x305), null);

        // Negative 2: CALL between MOV DX and OUT DX, AL -> no equate
        Instruction m4 = p.addInsn(0x4000, 0x400, "MOV DX,0xC0", new byte[] { (byte) 0xBA, (byte) 0xC0, 0x00 }, null, p.at(0x4000, 0x403), null);
        Instruction m4call = p.addInsn(0x4000, 0x403, "CALL 0x0900", new byte[] { (byte) 0xE8, 0x00, 0x05 }, m4.getAddress(), p.at(0x4000, 0x406), null);
        p.addInsn(0x4000, 0x406, "OUT DX,AL", new byte[] { (byte) 0xEE }, m4call.getAddress(), p.at(0x4000, 0x407), null);

        // Negative 3: flow join before OUT DX, AL -> no equate
        Instruction m5 = p.addInsn(0x4000, 0x500, "MOV DX,0x48", new byte[] { (byte) 0xBA, 0x48, 0x00 }, null, p.at(0x4000, 0x503), null);
        Instruction m5out = p.addInsn(0x4000, 0x503, "OUT DX,AL", new byte[] { (byte) 0xEE }, m5.getAddress(), p.at(0x4000, 0x504), null);
        p.addFlowRef(p.at(0x4000, 0x010), m5out.getAddress(), RefType.UNCONDITIONAL_JUMP);

        // Negative 4: pre-existing equate on operand -> skipped, preserved
        Instruction m6 = p.addInsn(0x4000, 0x600, "MOV DX,0xA0", new byte[] { (byte) 0xBA, (byte) 0xA0, 0x00 }, null, p.at(0x4000, 0x603), null);
        p.addInsn(0x4000, 0x603, "OUT DX,AL", new byte[] { (byte) 0xEE }, m6.getAddress(), p.at(0x4000, 0x604), null);
        p.equatesByName.put("CUSTOM_PORT", 0xA0L);
        p.equatesAtOp.put(m6.getAddress() + "#1", new ArrayList<>(List.of("CUSTOM_PORT")));

        List<String> events = new ArrayList<>();
        String summary = WSPortAccess.applyPortEquates(p.program, events::add, TaskMonitor.DUMMY);
        assertEquals("IO-EQUATE port equates applied 2", summary);
        assertEquals(List.of("BANK_ROM0"), p.equatesAtOp.get(m1.getAddress() + "#1"));
        assertEquals(List.of("KEYPAD"), p.equatesAtOp.get(m2.getAddress() + "#1"));
        assertNull("clobbered DX must not get equate", p.equatesAtOp.get(m3.getAddress() + "#1"));
        assertNull("CALL between MOV DX and OUT must not get equate", p.equatesAtOp.get(m4.getAddress() + "#1"));
        assertNull("flow join before OUT must not get equate", p.equatesAtOp.get(m5.getAddress() + "#1"));
        assertEquals(List.of("CUSTOM_PORT"), p.equatesAtOp.get(m6.getAddress() + "#1"));
    }
}
