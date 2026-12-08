// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.wonderswan;

import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Equate;
import ghidra.program.model.symbol.EquateTable;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.TaskMonitor;

/** Classify instruction p-code I/O across direct-space and named port encodings. */
public final class WSPortAccess {
    public record Access(boolean write, int bytes, boolean indexed) {}

    private WSPortAccess() {}

    public static Access of(Language language, PcodeOp op) {
        var io = language.getAddressFactory().getAddressSpace("io");
        if (io == null) return null;
        int opcode = op.getOpcode();
        if ((opcode == PcodeOp.LOAD || opcode == PcodeOp.STORE) && op.getInput(0).isConstant()
                && (int)op.getInput(0).getOffset() == io.getSpaceID()) {
            boolean write = opcode == PcodeOp.STORE;
            return new Access(write, (write ? op.getInput(2) : op.getOutput()).getSize(), true);
        }
        if (opcode == PcodeOp.COPY) {
            var from = op.getInput(0);
            var to = op.getOutput();
            if (from.getAddress().getAddressSpace().equals(io)) return new Access(false, from.getSize(), false);
            if (to.getAddress().getAddressSpace().equals(io)) return new Access(true, to.getSize(), false);
        }
        if (opcode != PcodeOp.CALLOTHER || !op.getInput(0).isConstant()
                || !"V30MZ".equals(language.getProcessor().toString())) return null;
        long selector = op.getInput(0).getOffset();
        if (selector < 0 || selector >= language.getNumberOfUserDefinedOpNames()) return null;
        String name = language.getUserDefinedOpName((int)selector);
        boolean write;
        int size;
        switch (name) {
            case "port_in8" -> { write = false; size = 1; }
            case "port_in16" -> { write = false; size = 2; }
            case "port_out8" -> { write = true; size = 1; }
            case "port_out16" -> { write = true; size = 2; }
            default -> { return null; }
        }
        if (op.getNumInputs() != (write ? 3 : 2) || op.getInput(1).getSize() != 2) return null;
        if (write ? op.getOutput() != null || op.getInput(2).getSize() != size
                : op.getOutput() == null || op.getOutput().getSize() != size) return null;
        return new Access(write, size, true);
    }

    /** Historical raw-p-code mnemonic for callers maintaining legacy fingerprints. */
    public static int legacyOpcode(Language language, PcodeOp op) {
        if (op.getOpcode() != PcodeOp.CALLOTHER) return op.getOpcode();
        Access access = of(language, op);
        if (access == null) return op.getOpcode();
        return access.write() ? PcodeOp.STORE : PcodeOp.LOAD;
    }

    /**
     * IO-EQUATE: attach {@link WSHardware#PORTS} named equates to constant {@code MOV DX, imm}
     * instructions feeding DX-port {@code IN}/{@code OUT} along a join/call-free fall-through chain.
     * Display-only metadata; skips operands that already carry an equate.
     */
    public static String applyPortEquates(Program program, Consumer<String> emit, TaskMonitor monitor) throws Exception {
        Listing listing = program.getListing();
        EquateTable eqTable = program.getEquateTable();
        int applied = 0, skipped = 0;
        for (Instruction ins : listing.getInstructions(true)) {
            monitor.checkCancelled();
            if (!isDxPortIo(ins)) continue;
            Instruction mov = findConstMovDx(program, listing, ins);
            if (mov == null) continue;
            Scalar sc = mov.getScalar(1);
            if (sc == null) continue;
            long val = sc.getUnsignedValue();
            if (val < 0 || val > 0xFFFF) continue;
            String portName = WSHardware.PORTS.get((int) val);
            if (portName == null) continue;
            List<Equate> existing = eqTable.getEquates(mov.getAddress(), 1);
            if (existing != null && !existing.isEmpty()) {
                skipped++;
                continue;
            }
            Equate eq = eqTable.getEquate(portName);
            if (eq == null) {
                eq = eqTable.createEquate(portName, val);
            } else if (eq.getValue() != val) {
                skipped++;
                continue;
            }
            eq.addReference(mov.getAddress(), 1);
            applied++;
        }
        emit.accept(String.format("{\"rule\":\"IO-EQUATE\",\"applied\":%d,\"skipped\":%d}", applied, skipped));
        return "IO-EQUATE port equates applied " + applied;
    }

    static boolean isDxPortIo(Instruction ins) {
        String mn = ins.getMnemonicString().toUpperCase(Locale.ROOT);
        if (mn.equals("INSB") || mn.equals("INSW") || mn.equals("OUTSB") || mn.equals("OUTSW")) return true;
        if (!mn.equals("IN") && !mn.equals("OUT")) return false;
        for (int op = 0; op < ins.getNumOperands(); op++) {
            Register r = ins.getRegister(op);
            if (r != null && "DX".equalsIgnoreCase(r.getName())) return true;
        }
        String t = ins.toString().toUpperCase(Locale.ROOT).replace(" ", "");
        return t.equals("INAL,DX") || t.equals("INAX,DX") || t.equals("OUTDX,AL") || t.equals("OUTDX,AX");
    }

    static Instruction findConstMovDx(Program program, Listing listing, Instruction ioInsn) {
        Instruction cur = ioInsn;
        for (int step = 0; step < 16; step++) {
            for (Reference ref : program.getReferenceManager().getReferencesTo(cur.getAddress())) {
                if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isFallthrough()) return null;
            }
            Address ff = cur.getFallFrom();
            if (ff == null) return null;
            Instruction prev = listing.getInstructionAt(ff);
            if (prev == null || !cur.getAddress().equals(prev.getFallThrough())) return null;
            String mn = prev.getMnemonicString().toUpperCase(Locale.ROOT);
            if (prev.getFlowType().isCall() || prev.getFlowType().isJump() || prev.getFlowType().isConditional()
                    || prev.getFlowType().isTerminal() || mn.startsWith("INT")) return null;
            if (mn.equals("MOV") && prev.getNumOperands() == 2) {
                Register r0 = prev.getRegister(0);
                boolean isDx = (r0 != null && "DX".equalsIgnoreCase(r0.getName()))
                    || prev.toString().toUpperCase(Locale.ROOT).replace(" ", "").startsWith("MOVDX,");
                if (isDx) {
                    return prev.getScalar(1) != null ? prev : null;
                }
            }
            if (modifiesDx(prev)) return null;
            cur = prev;
        }
        return null;
    }

    private static boolean modifiesDx(Instruction ins) {
        Object[] results = ins.getResultObjects();
        if (results != null) {
            for (Object o : results) {
                if (o instanceof Register r) {
                    String n = r.getName().toUpperCase(Locale.ROOT);
                    if (n.equals("DX") || n.equals("DL") || n.equals("DH")) return true;
                }
            }
        }
        String mn = ins.getMnemonicString().toUpperCase(Locale.ROOT);
        if (mn.equals("MUL") || mn.equals("IMUL") || mn.equals("DIV") || mn.equals("IDIV")
                || mn.equals("CWD") || mn.equals("POPA")) return true;
        if (ins.getNumOperands() > 0 && !mn.equals("CMP") && !mn.equals("TEST") && !mn.equals("PUSH") && !mn.equals("OUT")) {
            Register r0 = ins.getRegister(0);
            if (r0 != null) {
                String n = r0.getName().toUpperCase(Locale.ROOT);
                if (n.equals("DX") || n.equals("DL") || n.equals("DH")) return true;
            }
            String op0 = ins.getDefaultOperandRepresentation(0).toUpperCase(Locale.ROOT).trim();
            if (op0.equals("DX") || op0.equals("DL") || op0.equals("DH")) return true;
        }
        return false;
    }
}
