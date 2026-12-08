// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.wonderswan;

import java.math.BigInteger;
import java.util.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;

/**
 * Title-wide rules decided from the program's own code and execution evidence (no compiler library bytes):
 *
 *   K1  compiler family for the calling convention (rule C1). LSI C-86 passes arguments in AX, BX, CX, DX and
 *       its frames save CX/DX after "PUSH BP; MOV BP,SP [; SUB SP,n]" (callee-saved argument registers),
 *       while stack-argument C reads [BP+4..] in many functions. LSI when
 *         lsiSaveRatio  = functions with that save order / ROM functions >= 0.10   and
 *         stackArgRatio = functions reading [BP+4..0x3f] after a frame / ROM functions <= 0.20.
 *       Calibrated on the licensed library: 28 of 29 titles that link the LSI C-86 runtime, no false positives
 *       (the miss has 49 % stack-argument functions).
 *   D0  title DS/SS defaults: the loader's DS = SS = 0 default holds unless execution shows another
 *       value dominating: among executed addresses that ran with a single DS (SS), if one value v != 0
 *       covers >= 50 %, DS = v (SS = v) becomes the default context over the ROM (rule D1 still sets
 *       observed DS/SS at function entries). The loader only stamps LIN_* blocks, so D0 always applies
 *       the resolved defaults to the bank overlays too (they would otherwise keep UNSET context and
 *       decompile with unaffected DS/SS inputs).
 */
final class WSCompilerRules {
    static final double LSI_SAVE_MIN = 0.10, STACK_ARGS_MAX = 0.20, DS_DOMINANT_MIN = 0.50;

    int romFns, lsiSave, stackArgs;

    boolean lsi() {
        return romFns > 0 && (double) lsiSave / romFns >= LSI_SAVE_MIN && (double) stackArgs / romFns <= STACK_ARGS_MAX;
    }

    String evidence() {
        return String.format("rom_functions=%d lsi_save_order=%d (%.3f) stack_arg_functions=%d (%.3f)", romFns, lsiSave,
            romFns == 0 ? 0.0 : (double) lsiSave / romFns, stackArgs, romFns == 0 ? 0.0 : (double) stackArgs / romFns);
    }

    /** K1: measure prologue save order and stack-argument reads over ROM functions. */
    static WSCompilerRules measure(Program p) {
        WSCompilerRules r = new WSCompilerRules();
        Listing listing = p.getListing();
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            MemoryBlock b = p.getMemory().getBlock(f.getEntryPoint());
            if (b == null || !b.isInitialized() || b.getName().equals("RAM")) continue;
            if (WonderSwanLoader.isDataOverlay(b)) continue;
            r.romFns++;
            List<String> seq = new ArrayList<>();
            Instruction c = listing.getInstructionAt(f.getEntryPoint());
            for (int k = 0; k < 10 && c != null; k++) {
                seq.add(c.toString().toUpperCase());
                if (c.getFlowType().isTerminal() || c.getFlowType().isJump() || c.getFlowType().isCall()) break;
                c = c.getNext();
            }
            boolean frame = seq.size() > 1 && seq.get(0).equals("PUSH BP") && seq.get(1).equals("MOV BP,SP");
            if (frame) {
                int k = 2;
                if (k < seq.size() && (seq.get(k).startsWith("SUB SP,") || seq.get(k).startsWith("ADD SP,-"))) k++;
                List<String> after = new ArrayList<>();
                while (k < seq.size() && seq.get(k).matches("PUSH (CX|DX|SI|DI)")) after.add(seq.get(k++).substring(5));
                String al = String.join(",", after);
                boolean tc = al.equals("SI,DI") || al.equals("SI") || al.equals("DI");
                if (!tc && (after.contains("CX") || after.contains("DX")) && "CX,DX,SI,DI".contains(al)) r.lsiSave++;
                for (Instruction i : listing.getInstructions(f.getBody(), true)) {
                    java.util.regex.Matcher m = java.util.regex.Pattern.compile("\\[BP \\+ 0x([0-9a-f]+)\\]").matcher(i.toString());
                    if (m.find()) { long d = Long.parseLong(m.group(1), 16); if (d >= 4 && d < 0x40) { r.stackArgs++; break; } }
                }
            }
        }
        return r;
    }

    /** S1: true when a function returns exclusively via plain RETF (4-byte return address)
     *  and has zero incoming near CALL references. Mixed near/far functions keep __lsic86. */
    static boolean isPureFarLsiFunction(Program p, Function f) {
        if (f == null || f.isExternal() || f.isThunk() || f.isInline()) return false;
        Listing listing = p.getListing();
        int retfCount = 0;
        for (Instruction ins : listing.getInstructions(f.getBody(), true)) {
            String mn = ins.getMnemonicString().toUpperCase();
            if (mn.equals("RETF")) {
                if (ins.getNumOperands() != 0) return false;
                retfCount++;
            } else if (mn.equals("RET") || mn.equals("IRET")) {
                return false;
            }
        }
        if (retfCount == 0) return false;
        for (ghidra.program.model.symbol.Reference ref : p.getReferenceManager().getReferencesTo(f.getEntryPoint())) {
            if (!ref.getReferenceType().isCall()) continue;
            Instruction call = listing.getInstructionAt(ref.getFromAddress());
            if (call == null) continue;
            if (!call.getMnemonicString().equalsIgnoreCase("CALLF")) return false;
        }
        return true;
    }

    /** D0: the dominant single DS among executed addresses, or -1 when DS = 0 stays the default. */
    static int dominantDs(WSEvidence ev) {
        return dominant(ev.ds);
    }

    /** D0: the dominant single SS among executed addresses, or -1 when SS = 0 stays the default. */
    static int dominantSs(WSEvidence ev) {
        return dominant(ev.ss);
    }

    private static int dominant(Map<Long, Set<Integer>> values) {
        Map<Integer, Integer> n = new HashMap<>();
        int single = 0;
        for (Set<Integer> s : values.values()) {
            if (s.size() != 1) continue;
            single++;
            n.merge(s.iterator().next(), 1, Integer::sum);
        }
        if (single == 0) return -1;
        Map.Entry<Integer, Integer> top = Collections.max(n.entrySet(), Map.Entry.comparingByValue());
        return top.getKey() != 0 && (double) top.getValue() / single >= DS_DOMINANT_MIN ? top.getKey() : -1;
    }

    static double share(WSEvidence ev, int v) {
        return shareOf(ev.ds, v);
    }

    static double shareSs(WSEvidence ev, int v) {
        return shareOf(ev.ss, v);
    }

    private static double shareOf(Map<Long, Set<Integer>> values, int v) {
        int single = 0, hit = 0;
        for (Set<Integer> s : values.values()) if (s.size() == 1) { single++; if (s.contains(v)) hit++; }
        return single == 0 ? 0 : (double) hit / single;
    }

    /** D0: set DS = v over every initialized ROM block (linear window and bank overlays). Data overlays stay untouched. */
    static int applyDsDefault(Program p, int v) throws Exception {
        return applyDefault(p, "DS", v);
    }

    /** D0: set SS = v over every initialized ROM block (linear window and bank overlays). Data overlays stay untouched. */
    static int applySsDefault(Program p, int v) throws Exception {
        return applyDefault(p, "SS", v);
    }

    private static int applyDefault(Program p, String register, int v) throws Exception {
        ProgramContext ctx = p.getProgramContext();
        Register r = ctx.getRegister(register);
        int blocks = 0;
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            if (!b.isInitialized() || !b.isExecute() || b.getName().equals("RAM")) continue;
            if (WonderSwanLoader.isDataOverlay(b)) continue;
            Address s = b.getStart(), e = b.getEnd();
            ctx.setValue(r, s, e, BigInteger.valueOf(v));
            blocks++;
        }
        return blocks;
    }

    /** D3: preserve regular CS context, including unknown symbolic inputs. Address-display
     *  segments do not establish architectural CS and cannot supply a register default.
     *  No CS propagation is performed here; the return shape retains the caller's counters. */
    static int[] applyCsDefault(Program p) {
        return new int[] { 0, 0 };
    }
}
