package swf.abc;

import java.io.IOException;

/**
 * The ABC constant pool: integers, uints, doubles, strings, namespaces,
 * namespace sets and multinames. Index 0 of every array is the implicit
 * "any"/empty entry per the AVM2 specification.
 */
public final class AbcConstantPool {

    // Namespace kinds
    public static final int NS_NAMESPACE = 0x08;
    public static final int NS_PACKAGE = 0x16;
    public static final int NS_PACKAGE_INTERNAL = 0x17;
    public static final int NS_PROTECTED = 0x18;
    public static final int NS_EXPLICIT = 0x19;
    public static final int NS_STATIC_PROTECTED = 0x1A;
    public static final int NS_PRIVATE = 0x05;

    // Multiname kinds
    public static final int MN_QNAME = 0x07;
    public static final int MN_QNAME_A = 0x0D;
    public static final int MN_RTQNAME = 0x0F;
    public static final int MN_RTQNAME_A = 0x10;
    public static final int MN_RTQNAME_L = 0x11;
    public static final int MN_RTQNAME_LA = 0x12;
    public static final int MN_MULTINAME = 0x09;
    public static final int MN_MULTINAME_A = 0x0E;
    public static final int MN_MULTINAME_L = 0x1B;
    public static final int MN_MULTINAME_LA = 0x1C;
    public static final int MN_TYPENAME = 0x1D;

    public static final class Namespace {
        public final int kind;
        public final int nameIndex;

        Namespace(int kind, int nameIndex) {
            this.kind = kind;
            this.nameIndex = nameIndex;
        }
    }

    public static final class Multiname {
        public final int kind;
        /** String index of the local name; 0 when late-bound or absent. */
        public final int nameIndex;
        /** Namespace index for QName kinds; 0 otherwise. */
        public final int namespaceIndex;
        /** Namespace set index for Multiname kinds; 0 otherwise. */
        public final int nsSetIndex;
        /** For TypeName: the base multiname and its type parameters. */
        public final int typeNameIndex;
        public final int[] typeParams;

        Multiname(int kind, int nameIndex, int namespaceIndex, int nsSetIndex, int typeNameIndex,
                int[] typeParams) {
            this.kind = kind;
            this.nameIndex = nameIndex;
            this.namespaceIndex = namespaceIndex;
            this.nsSetIndex = nsSetIndex;
            this.typeNameIndex = typeNameIndex;
            this.typeParams = typeParams;
        }
    }

    public int[] ints;
    public long[] uints;
    public double[] doubles;
    public String[] strings;
    public Namespace[] namespaces;
    public int[][] nsSets;
    public Multiname[] multinames;

    /** IEEE-754 single-precision constants (HARMAN/Tamarin float extension). */
    public float[] floats = new float[1];

    static AbcConstantPool parse(AbcReader r, int major, int minor) throws IOException {
        AbcConstantPool pool = new AbcConstantPool();

        int intCount = r.readU30();
        pool.ints = new int[Math.max(1, intCount)];
        for (int i = 1; i < intCount; i++) {
            pool.ints[i] = r.readS32();
        }

        int uintCount = r.readU30();
        pool.uints = new long[Math.max(1, uintCount)];
        for (int i = 1; i < uintCount; i++) {
            pool.uints[i] = r.readU32();
        }

        int doubleCount = r.readU30();
        pool.doubles = new double[Math.max(1, doubleCount)];
        for (int i = 1; i < doubleCount; i++) {
            pool.doubles[i] = r.readD64();
        }

        // ES4 decimal pool (minor >= 17) and float pool (>= 47.16) extensions.
        if (minor >= 17) {
            int decimalCount = r.readU30();
            for (int i = 1; i < decimalCount; i++) {
                r.skip(16); // IEEE-754-2008 decimal128
            }
        }
        if (major > 47 || (major == 47 && minor >= 16)) {
            int floatCount = r.readU30();
            pool.floats = new float[Math.max(1, floatCount)];
            for (int i = 1; i < floatCount; i++) {
                pool.floats[i] = r.readF32();
            }
        }

        int stringCount = r.readU30();
        pool.strings = new String[Math.max(1, stringCount)];
        pool.strings[0] = "";
        for (int i = 1; i < stringCount; i++) {
            pool.strings[i] = r.readString();
        }

        int nsCount = r.readU30();
        pool.namespaces = new Namespace[Math.max(1, nsCount)];
        pool.namespaces[0] = new Namespace(NS_NAMESPACE, 0);
        for (int i = 1; i < nsCount; i++) {
            pool.namespaces[i] = new Namespace(r.readU8(), r.readU30());
        }

        int nsSetCount = r.readU30();
        pool.nsSets = new int[Math.max(1, nsSetCount)][];
        pool.nsSets[0] = new int[0];
        for (int i = 1; i < nsSetCount; i++) {
            int count = r.readU30();
            int[] set = new int[count];
            for (int j = 0; j < count; j++) {
                set[j] = r.readU30();
            }
            pool.nsSets[i] = set;
        }

        int mnCount = r.readU30();
        pool.multinames = new Multiname[Math.max(1, mnCount)];
        pool.multinames[0] = new Multiname(MN_QNAME, 0, 0, 0, 0, new int[0]);
        for (int i = 1; i < mnCount; i++) {
            int kind = r.readU8();
            int name = 0;
            int ns = 0;
            int nsSet = 0;
            int typeName = 0;
            int[] params = new int[0];
            switch (kind) {
                case MN_QNAME:
                case MN_QNAME_A:
                    ns = r.readU30();
                    name = r.readU30();
                    break;
                case MN_RTQNAME:
                case MN_RTQNAME_A:
                    name = r.readU30();
                    break;
                case MN_RTQNAME_L:
                case MN_RTQNAME_LA:
                    break;
                case MN_MULTINAME:
                case MN_MULTINAME_A:
                    name = r.readU30();
                    nsSet = r.readU30();
                    break;
                case MN_MULTINAME_L:
                case MN_MULTINAME_LA:
                    nsSet = r.readU30();
                    break;
                case MN_TYPENAME:
                    typeName = r.readU30();
                    int paramCount = r.readU30();
                    params = new int[paramCount];
                    for (int j = 0; j < paramCount; j++) {
                        params[j] = r.readU30();
                    }
                    break;
                default:
                    throw new IOException("Unknown multiname kind 0x" + Integer.toHexString(kind));
            }
            pool.multinames[i] = new Multiname(kind, name, ns, nsSet, typeName, params);
        }

        return pool;
    }

    public String getString(int index) {
        if (index <= 0 || index >= strings.length || strings[index] == null) {
            return "";
        }
        return strings[index];
    }

    public String getNamespaceName(int index) {
        if (index <= 0 || index >= namespaces.length) {
            return "";
        }
        return getString(namespaces[index].nameIndex);
    }

    /**
     * Human-readable form of a multiname, e.g. {@code flash.display.Sprite}
     * or {@code Vector.<int>}.
     */
    public String multinameToString(int index) {
        if (index <= 0 || index >= multinames.length) {
            return "*";
        }
        Multiname mn = multinames[index];
        switch (mn.kind) {
            case MN_QNAME:
            case MN_QNAME_A: {
                String ns = getNamespaceName(mn.namespaceIndex);
                String name = mn.nameIndex == 0 ? "*" : getString(mn.nameIndex);
                return ns.isEmpty() ? name : ns + "." + name;
            }
            case MN_RTQNAME:
            case MN_RTQNAME_A:
                return "rt::" + getString(mn.nameIndex);
            case MN_RTQNAME_L:
            case MN_RTQNAME_LA:
                return "rt::[]";
            case MN_MULTINAME:
            case MN_MULTINAME_A:
                return mn.nameIndex == 0 ? "*" : getString(mn.nameIndex);
            case MN_MULTINAME_L:
            case MN_MULTINAME_LA:
                return "[]";
            case MN_TYPENAME: {
                StringBuilder sb = new StringBuilder(multinameToString(mn.typeNameIndex));
                sb.append(".<");
                for (int i = 0; i < mn.typeParams.length; i++) {
                    if (i > 0) {
                        sb.append(',');
                    }
                    sb.append(multinameToString(mn.typeParams[i]));
                }
                sb.append('>');
                return sb.toString();
            }
            default:
                return "*";
        }
    }

    /** Just the local name part of a multiname (no namespace). */
    public String multinameLocalName(int index) {
        if (index <= 0 || index >= multinames.length) {
            return "";
        }
        Multiname mn = multinames[index];
        return mn.nameIndex == 0 ? "" : getString(mn.nameIndex);
    }
}
