package swf.abc;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.util.List;

import org.junit.Test;

public class Avm2InstructionTest {

    private static byte[] bytes(int... v) {
        byte[] b = new byte[v.length];
        for (int i = 0; i < v.length; i++) {
            b[i] = (byte) v[i];
        }
        return b;
    }

    @Test
    public void decodesSimpleSequence() throws Exception {
        // getlocal0(0xd0), pushbyte 5(0x24 0x05), returnvoid(0x47)
        byte[] code = bytes(0xd0, 0x24, 0x05, 0x47);
        List<Avm2Instruction> ins = Avm2Instruction.decode(code, 0, code.length);
        assertEquals(3, ins.size());
        assertEquals("getlocal0", ins.get(0).name());
        assertEquals(1, ins.get(0).length);
        assertEquals("pushbyte", ins.get(1).name());
        assertEquals(2, ins.get(1).length);
        assertEquals(5, ins.get(1).operands[0]);
        assertEquals("returnvoid", ins.get(2).name());
    }

    @Test
    public void decodesForwardBranch() throws Exception {
        // jump(0x10) with s24 = +1 (little-endian 01 00 00), then nop(0x02)
        byte[] code = bytes(0x10, 0x01, 0x00, 0x00, 0x02);
        List<Avm2Instruction> ins = Avm2Instruction.decode(code, 0, code.length);
        assertEquals("jump", ins.get(0).name());
        assertTrue(ins.get(0).isBranch());
        // target is relative to the byte after the instruction (offset 4) + 1 = 5
        assertEquals(5, ins.get(0).branchTarget());
    }

    @Test
    public void decodesMultinameOperand() throws Exception {
        // callproperty(0x46) multiname=3 argc=2
        byte[] code = bytes(0x46, 0x03, 0x02);
        Avm2Instruction in = Avm2Instruction.decode(code, 0, code.length).get(0);
        assertEquals("callproperty", in.name());
        assertEquals(3, in.operands[0]);
        assertEquals(2, in.operands[1]);
    }
}
