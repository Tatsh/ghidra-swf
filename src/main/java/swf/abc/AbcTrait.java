package swf.abc;

import java.io.IOException;

/**
 * A traits_info record: a named member (slot, method, getter, setter, class, function or const)
 * belonging to an instance, class, script or activation.
 */
public final class AbcTrait {

    public static final int KIND_SLOT = 0;
    public static final int KIND_METHOD = 1;
    public static final int KIND_GETTER = 2;
    public static final int KIND_SETTER = 3;
    public static final int KIND_CLASS = 4;
    public static final int KIND_FUNCTION = 5;
    public static final int KIND_CONST = 6;

    public static final int ATTR_FINAL = 0x1;
    public static final int ATTR_OVERRIDE = 0x2;
    public static final int ATTR_METADATA = 0x4;

    /** Multiname index of the trait name (always a QName). */
    public final int nameIndex;
    public final int kind;
    public final int attributes;
    public final int slotId;
    /** Type multiname for slot/const; class index for class; method index for the rest. */
    public final int typeOrIndex;
    /** vindex for slot/const traits (0 = none). */
    public final int valueIndex;
    /** vkind for slot/const traits when valueIndex != 0. */
    public final int valueKind;
    public final int[] metadata;

    private AbcTrait(int nameIndex, int kind, int attributes, int slotId, int typeOrIndex,
            int valueIndex, int valueKind, int[] metadata) {
        this.nameIndex = nameIndex;
        this.kind = kind;
        this.attributes = attributes;
        this.slotId = slotId;
        this.typeOrIndex = typeOrIndex;
        this.valueIndex = valueIndex;
        this.valueKind = valueKind;
        this.metadata = metadata;
    }

    static AbcTrait parse(AbcReader r) throws IOException {
        int nameIndex = r.readU30();
        int kindByte = r.readU8();
        int kind = kindByte & 0x0f;
        int attributes = (kindByte >> 4) & 0x0f;
        int slotId = 0;
        int typeOrIndex = 0;
        int valueIndex = 0;
        int valueKind = 0;
        switch (kind) {
            case KIND_SLOT:
            case KIND_CONST:
                slotId = r.readU30();
                typeOrIndex = r.readU30();
                valueIndex = r.readU30();
                if (valueIndex != 0) {
                    valueKind = r.readU8();
                }
                break;
            case KIND_CLASS:
            case KIND_FUNCTION:
                slotId = r.readU30();
                typeOrIndex = r.readU30();
                break;
            case KIND_METHOD:
            case KIND_GETTER:
            case KIND_SETTER:
                slotId = r.readU30(); // disp_id
                typeOrIndex = r.readU30(); // method index
                break;
            default:
                throw new IOException("Unknown trait kind " + kind);
        }
        int[] metadata;
        if ((attributes & ATTR_METADATA) != 0) {
            int count = r.readU30();
            metadata = new int[count];
            for (int i = 0; i < count; i++) {
                metadata[i] = r.readU30();
            }
        } else {
            metadata = new int[0];
        }
        return new AbcTrait(nameIndex, kind, attributes, slotId, typeOrIndex, valueIndex, valueKind,
                metadata);
    }

    static AbcTrait[] parseTraits(AbcReader r) throws IOException {
        int count = r.readU30();
        AbcTrait[] traits = new AbcTrait[count];
        for (int i = 0; i < count; i++) {
            traits[i] = parse(r);
        }
        return traits;
    }

    public boolean isMethodKind() {
        return kind == KIND_METHOD || kind == KIND_GETTER || kind == KIND_SETTER
                || kind == KIND_FUNCTION;
    }
}
