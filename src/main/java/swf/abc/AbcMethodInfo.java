package swf.abc;

import java.io.IOException;

/**
 * A method_info record: signature and flags. The code lives separately in a
 * method_body_info that references this record by index.
 */
public final class AbcMethodInfo {

    public static final int NEED_ARGUMENTS = 0x01;
    public static final int NEED_ACTIVATION = 0x02;
    public static final int NEED_REST = 0x04;
    public static final int HAS_OPTIONAL = 0x08;
    public static final int SET_DXNS = 0x40;
    public static final int HAS_PARAM_NAMES = 0x80;

    public final int[] paramTypes;
    public final int returnTypeIndex;
    /** String index of the debug name (often "pkg/Class/method" or empty). */
    public final int nameIndex;
    public final int flags;
    public final int[] paramNameIndexes;

    private AbcMethodInfo(int[] paramTypes, int returnTypeIndex, int nameIndex, int flags,
            int[] paramNameIndexes) {
        this.paramTypes = paramTypes;
        this.returnTypeIndex = returnTypeIndex;
        this.nameIndex = nameIndex;
        this.flags = flags;
        this.paramNameIndexes = paramNameIndexes;
    }

    static AbcMethodInfo parse(AbcReader r) throws IOException {
        int paramCount = r.readU30();
        int returnType = r.readU30();
        int[] paramTypes = new int[paramCount];
        for (int i = 0; i < paramCount; i++) {
            paramTypes[i] = r.readU30();
        }
        int name = r.readU30();
        int flags = r.readU8();
        if ((flags & HAS_OPTIONAL) != 0) {
            int optionCount = r.readU30();
            for (int i = 0; i < optionCount; i++) {
                r.readU30(); // value index
                r.readU8(); // value kind
            }
        }
        int[] paramNames;
        if ((flags & HAS_PARAM_NAMES) != 0) {
            paramNames = new int[paramCount];
            for (int i = 0; i < paramCount; i++) {
                paramNames[i] = r.readU30();
            }
        }
        else {
            paramNames = new int[0];
        }
        return new AbcMethodInfo(paramTypes, returnType, name, flags, paramNames);
    }
}
