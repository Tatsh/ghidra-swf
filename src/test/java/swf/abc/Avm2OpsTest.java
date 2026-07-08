package swf.abc;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import org.junit.Test;

public class Avm2OpsTest {

    @Test
    public void noOperandOps() {
        assertEquals("returnvoid", Avm2Ops.get(0x47).name);
        assertEquals("", Avm2Ops.get(0x47).operands);
        assertEquals("", Avm2Ops.get(0xd0).operands); // getlocal0
    }

    @Test
    public void multinameAndArgcOps() {
        Avm2Ops.Op callproperty = Avm2Ops.get(0x46);
        assertEquals("callproperty", callproperty.name);
        assertEquals("ma", callproperty.operands); // multiname + arg count
    }

    @Test
    public void branchAndImmediateOps() {
        assertEquals("o", Avm2Ops.get(0x10).operands); // jump: s24 offset
        assertEquals("b", Avm2Ops.get(0x24).operands); // pushbyte: s8
        assertEquals("S", Avm2Ops.get(0x1b).operands); // lookupswitch
    }

    @Test
    public void unknownOpcode() {
        assertNull(Avm2Ops.get(0xEE));
    }
}
