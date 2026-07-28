package swf.abc;

import java.util.HashMap;
import java.util.Map;

/**
 * AVM2 opcode metadata: mnemonic and operand descriptor for every opcode.
 *
 * The operand descriptor is a compact string, one character per operand:
 *
 * <pre>
 *   m multiname index (u30)   s string index (u30)   i int index (u30)
 *   U uint index (u30)        d double index (u30)   n namespace index (u30)
 *   c class index (u30)       M method index (u30)   e exception index (u30)
 *   a argument count (u30)    r local register (u30) l slot index (u30)
 *   p scope index (u30)       u generic u30          h short (u30)
 *   8 u8                      b s8                   o s24 branch offset
 *   D debug (u8,u30,u8,u30)   S lookupswitch (s24,u30 count,(count+1) s24)
 * </pre>
 *
 * All lowercase index kinds are LEB128 (variable length).
 */
public final class Avm2Ops {

    public static final class Op {
        public final String name;
        public final String operands;

        Op(String name, String operands) {
            this.name = name;
            this.operands = operands;
        }
    }

    private static final Map<Integer, Op> OPS = new HashMap<>();

    private static void op(int code, String name, String operands) {
        OPS.put(code, new Op(name, operands));
    }

    public static Op get(int code) {
        return OPS.get(code);
    }

    static {
        op(0x01, "bkpt", "");
        op(0x02, "nop", "");
        op(0x03, "throw", "");
        op(0x04, "getsuper", "m");
        op(0x05, "setsuper", "m");
        op(0x06, "dxns", "s");
        op(0x07, "dxnslate", "");
        op(0x08, "kill", "r");
        op(0x09, "label", "");
        op(0x0c, "ifnlt", "o");
        op(0x0d, "ifnle", "o");
        op(0x0e, "ifngt", "o");
        op(0x0f, "ifnge", "o");
        op(0x10, "jump", "o");
        op(0x11, "iftrue", "o");
        op(0x12, "iffalse", "o");
        op(0x13, "ifeq", "o");
        op(0x14, "ifne", "o");
        op(0x15, "iflt", "o");
        op(0x16, "ifle", "o");
        op(0x17, "ifgt", "o");
        op(0x18, "ifge", "o");
        op(0x19, "ifstricteq", "o");
        op(0x1a, "ifstrictne", "o");
        op(0x1b, "lookupswitch", "S");
        op(0x1c, "pushwith", "");
        op(0x1d, "popscope", "");
        op(0x1e, "nextname", "");
        op(0x1f, "hasnext", "");
        op(0x20, "pushnull", "");
        op(0x21, "pushundefined", "");
        op(0x22, "pushfloat", "u");
        op(0x23, "nextvalue", "");
        op(0x24, "pushbyte", "b");
        op(0x25, "pushshort", "h");
        op(0x26, "pushtrue", "");
        op(0x27, "pushfalse", "");
        op(0x28, "pushnan", "");
        op(0x29, "pop", "");
        op(0x2a, "dup", "");
        op(0x2b, "swap", "");
        op(0x2c, "pushstring", "s");
        op(0x2d, "pushint", "i");
        op(0x2e, "pushuint", "U");
        op(0x2f, "pushdouble", "d");
        op(0x30, "pushscope", "");
        op(0x31, "pushnamespace", "n");
        op(0x32, "hasnext2", "rr");
        op(0x35, "li8", "");
        op(0x36, "li16", "");
        op(0x37, "li32", "");
        op(0x38, "lf32", "");
        op(0x39, "lf64", "");
        op(0x3a, "si8", "");
        op(0x3b, "si16", "");
        op(0x3c, "si32", "");
        op(0x3d, "sf32", "");
        op(0x3e, "sf64", "");
        op(0x40, "newfunction", "M");
        op(0x41, "call", "a");
        op(0x42, "construct", "a");
        op(0x43, "callmethod", "ua");
        op(0x44, "callstatic", "Ma");
        op(0x45, "callsuper", "ma");
        op(0x46, "callproperty", "ma");
        op(0x47, "returnvoid", "");
        op(0x48, "returnvalue", "");
        op(0x49, "constructsuper", "a");
        op(0x4a, "constructprop", "ma");
        op(0x4c, "callproplex", "ma");
        op(0x4e, "callsupervoid", "ma");
        op(0x4f, "callpropvoid", "ma");
        op(0x50, "sxi1", "");
        op(0x51, "sxi8", "");
        op(0x52, "sxi16", "");
        op(0x53, "applytype", "a");
        op(0x54, "pushfloat4", "u");
        op(0x55, "newobject", "a");
        op(0x56, "newarray", "a");
        op(0x57, "newactivation", "");
        op(0x58, "newclass", "c");
        op(0x59, "getdescendants", "m");
        op(0x5a, "newcatch", "e");
        op(0x5d, "findpropstrict", "m");
        op(0x5e, "findproperty", "m");
        op(0x5f, "finddef", "m");
        op(0x60, "getlex", "m");
        op(0x61, "setproperty", "m");
        op(0x62, "getlocal", "r");
        op(0x63, "setlocal", "r");
        op(0x64, "getglobalscope", "");
        op(0x65, "getscopeobject", "8");
        op(0x66, "getproperty", "m");
        op(0x68, "initproperty", "m");
        op(0x6a, "deleteproperty", "m");
        op(0x6c, "getslot", "l");
        op(0x6d, "setslot", "l");
        op(0x6e, "getglobalslot", "l");
        op(0x6f, "setglobalslot", "l");
        op(0x70, "convert_s", "");
        op(0x71, "esc_xelem", "");
        op(0x72, "esc_xattr", "");
        op(0x73, "convert_i", "");
        op(0x74, "convert_u", "");
        op(0x75, "convert_d", "");
        op(0x76, "convert_b", "");
        op(0x77, "convert_o", "");
        op(0x78, "checkfilter", "");
        op(0x80, "coerce", "m");
        op(0x81, "coerce_b", "");
        op(0x82, "coerce_a", "");
        op(0x83, "coerce_i", "");
        op(0x84, "coerce_d", "");
        op(0x85, "coerce_s", "");
        op(0x86, "astype", "m");
        op(0x87, "astypelate", "");
        op(0x88, "coerce_u", "");
        op(0x89, "coerce_o", "");
        op(0x90, "negate", "");
        op(0x91, "increment", "");
        op(0x92, "inclocal", "r");
        op(0x93, "decrement", "");
        op(0x94, "declocal", "r");
        op(0x95, "typeof", "");
        op(0x96, "not", "");
        op(0x97, "bitnot", "");
        op(0xa0, "add", "");
        op(0xa1, "subtract", "");
        op(0xa2, "multiply", "");
        op(0xa3, "divide", "");
        op(0xa4, "modulo", "");
        op(0xa5, "lshift", "");
        op(0xa6, "rshift", "");
        op(0xa7, "urshift", "");
        op(0xa8, "bitand", "");
        op(0xa9, "bitor", "");
        op(0xaa, "bitxor", "");
        op(0xab, "equals", "");
        op(0xac, "strictequals", "");
        op(0xad, "lessthan", "");
        op(0xae, "lessequals", "");
        op(0xaf, "greaterthan", "");
        op(0xb0, "greaterequals", "");
        op(0xb1, "instanceof", "");
        op(0xb2, "istype", "m");
        op(0xb3, "istypelate", "");
        op(0xb4, "in", "");
        op(0xc0, "increment_i", "");
        op(0xc1, "decrement_i", "");
        op(0xc2, "inclocal_i", "r");
        op(0xc3, "declocal_i", "r");
        op(0xc4, "negate_i", "");
        op(0xc5, "add_i", "");
        op(0xc6, "subtract_i", "");
        op(0xc7, "multiply_i", "");
        op(0xd0, "getlocal0", "");
        op(0xd1, "getlocal1", "");
        op(0xd2, "getlocal2", "");
        op(0xd3, "getlocal3", "");
        op(0xd4, "setlocal0", "");
        op(0xd5, "setlocal1", "");
        op(0xd6, "setlocal2", "");
        op(0xd7, "setlocal3", "");
        op(0xef, "debug", "D");
        op(0xf0, "debugline", "u");
        op(0xf1, "debugfile", "s");
        op(0xf3, "timestamp", "");
    }
}
