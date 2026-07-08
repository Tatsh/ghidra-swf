package swf.abc;

import java.io.IOException;

/** An instance_info record: the instance side of a class definition. */
public final class AbcInstanceInfo {

    public static final int FLAG_SEALED = 0x01;
    public static final int FLAG_FINAL = 0x02;
    public static final int FLAG_INTERFACE = 0x04;
    public static final int FLAG_PROTECTED_NS = 0x08;

    /** Multiname index of the class name (a QName). */
    public final int nameIndex;
    public final int superNameIndex;
    public final int flags;
    public final int protectedNsIndex;
    public final int[] interfaces;
    /** Method index of the instance initializer (constructor). */
    public final int initMethodIndex;
    public final AbcTrait[] traits;

    private AbcInstanceInfo(int nameIndex, int superNameIndex, int flags, int protectedNsIndex,
            int[] interfaces, int initMethodIndex, AbcTrait[] traits) {
        this.nameIndex = nameIndex;
        this.superNameIndex = superNameIndex;
        this.flags = flags;
        this.protectedNsIndex = protectedNsIndex;
        this.interfaces = interfaces;
        this.initMethodIndex = initMethodIndex;
        this.traits = traits;
    }

    static AbcInstanceInfo parse(AbcReader r) throws IOException {
        int name = r.readU30();
        int superName = r.readU30();
        int flags = r.readU8();
        int protectedNs = 0;
        if ((flags & FLAG_PROTECTED_NS) != 0) {
            protectedNs = r.readU30();
        }
        int interfaceCount = r.readU30();
        int[] interfaces = new int[interfaceCount];
        for (int i = 0; i < interfaceCount; i++) {
            interfaces[i] = r.readU30();
        }
        int init = r.readU30();
        AbcTrait[] traits = AbcTrait.parseTraits(r);
        return new AbcInstanceInfo(name, superName, flags, protectedNs, interfaces, init, traits);
    }
}
