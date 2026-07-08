package swf.abc;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * A decoded AVM2 instruction: opcode, resolved operand values and the byte
 * range it occupies. Branch offsets are stored as absolute code-relative
 * targets (byte offset from the start of the method body's code).
 */
public final class Avm2Instruction {

    public final int codePos;
    public final int opcode;
    public final Avm2Ops.Op op;
    public final int[] operands;
    public final int length;
    /** For lookupswitch: default + case targets (code-relative); else null. */
    public final int[] switchTargets;

    private Avm2Instruction(int codePos, int opcode, Avm2Ops.Op op, int[] operands, int length,
            int[] switchTargets) {
        this.codePos = codePos;
        this.opcode = opcode;
        this.op = op;
        this.operands = operands;
        this.length = length;
        this.switchTargets = switchTargets;
    }

    public String name() {
        return op != null ? op.name : String.format("op_%02x", opcode);
    }

    /** True for any conditional or unconditional branch. */
    public boolean isBranch() {
        return op != null && op.operands.indexOf('o') >= 0;
    }

    public boolean isUnconditionalJump() {
        return opcode == 0x10;
    }

    public boolean isReturn() {
        return opcode == 0x47 || opcode == 0x48;
    }

    public boolean isThrow() {
        return opcode == 0x03;
    }

    /** Branch target as a code-relative offset (only meaningful if isBranch()). */
    public int branchTarget() {
        return operands.length > 0 ? operands[operands.length - 1] : -1;
    }

    /**
     * Decodes a whole method body's code (bytes at [codeStart, codeStart+len))
     * into instructions. Offsets in the returned instructions are relative to
     * codeStart.
     */
    public static List<Avm2Instruction> decode(byte[] image, long codeStart, int codeLen)
            throws IOException {
        List<Avm2Instruction> out = new ArrayList<>();
        long end = codeStart + codeLen;
        AbcReader r = new AbcReader(image, codeStart, end);
        while (r.getPosition() < end) {
            int pos = (int) (r.getPosition() - codeStart);
            int opcode = r.readU8();
            Avm2Ops.Op op = Avm2Ops.get(opcode);
            if (op == null) {
                out.add(new Avm2Instruction(pos, opcode, null, new int[0],
                    (int) (r.getPosition() - codeStart) - pos, null));
                continue;
            }
            List<Integer> ops = new ArrayList<>();
            int[] switchTargets = null;
            for (int i = 0; i < op.operands.length(); i++) {
                char k = op.operands.charAt(i);
                switch (k) {
                    case '8':
                        ops.add(r.readU8());
                        break;
                    case 'b':
                        ops.add((byte) r.readU8() & 0xff);
                        break;
                    case 'o': {
                        int rel = readS24(r);
                        // target is relative to the byte after this instruction.
                        int target = (int) (r.getPosition() - codeStart) + rel;
                        ops.add(target);
                        break;
                    }
                    case 'D':
                        r.readU8();
                        ops.add(r.readU30());
                        r.readU8();
                        r.readU30();
                        break;
                    case 'S': {
                        int base = pos;
                        int def = readS24(r) + base;
                        int count = r.readU30();
                        int[] targets = new int[count + 2];
                        targets[0] = def;
                        for (int c = 0; c <= count; c++) {
                            targets[c + 1] = readS24(r) + base;
                        }
                        switchTargets = targets;
                        ops.add(count);
                        break;
                    }
                    default: // all u30-family
                        ops.add(r.readU30());
                        break;
                }
            }
            int[] arr = new int[ops.size()];
            for (int i = 0; i < arr.length; i++) {
                arr[i] = ops.get(i);
            }
            int len = (int) (r.getPosition() - codeStart) - pos;
            out.add(new Avm2Instruction(pos, opcode, op, arr, len, switchTargets));
        }
        return out;
    }

    private static int readS24(AbcReader r) throws IOException {
        int b0 = r.readU8();
        int b1 = r.readU8();
        int b2 = r.readU8();
        int v = b0 | (b1 << 8) | (b2 << 16);
        if ((v & 0x800000) != 0) {
            v -= 0x1000000;
        }
        return v;
    }
}
