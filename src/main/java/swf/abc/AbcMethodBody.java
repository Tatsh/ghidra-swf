package swf.abc;

import java.io.IOException;

/**
 * A method_body_info record. {@link #codeOffset} is the absolute offset of the bytecode within the
 * SWF image, i.e. the function entry point address.
 */
public final class AbcMethodBody {

    public static final class ExceptionInfo {
        public final long from;
        public final long to;
        public final long target;
        public final int typeIndex;
        public final int varNameIndex;

        ExceptionInfo(long from, long to, long target, int typeIndex, int varNameIndex) {
            this.from = from;
            this.to = to;
            this.target = target;
            this.typeIndex = typeIndex;
            this.varNameIndex = varNameIndex;
        }
    }

    public final int methodIndex;
    public final int maxStack;
    public final int localCount;
    public final int initScopeDepth;
    public final int maxScopeDepth;
    public final long codeOffset;
    public final int codeLength;
    public final ExceptionInfo[] exceptions;
    public final AbcTrait[] traits;

    private AbcMethodBody(int methodIndex, int maxStack, int localCount, int initScopeDepth,
            int maxScopeDepth, long codeOffset, int codeLength, ExceptionInfo[] exceptions,
            AbcTrait[] traits) {
        this.methodIndex = methodIndex;
        this.maxStack = maxStack;
        this.localCount = localCount;
        this.initScopeDepth = initScopeDepth;
        this.maxScopeDepth = maxScopeDepth;
        this.codeOffset = codeOffset;
        this.codeLength = codeLength;
        this.exceptions = exceptions;
        this.traits = traits;
    }

    static AbcMethodBody parse(AbcReader r) throws IOException {
        int method = r.readU30();
        int maxStack = r.readU30();
        int localCount = r.readU30();
        int initScopeDepth = r.readU30();
        int maxScopeDepth = r.readU30();
        int codeLength = r.readU30();
        long codeOffset = r.getPosition();
        r.skip(codeLength);
        int exceptionCount = r.readU30();
        ExceptionInfo[] exceptions = new ExceptionInfo[exceptionCount];
        for (int i = 0; i < exceptionCount; i++) {
            exceptions[i] = new ExceptionInfo(r.readU30(), r.readU30(), r.readU30(), r.readU30(),
                    r.readU30());
        }
        AbcTrait[] traits = AbcTrait.parseTraits(r);
        return new AbcMethodBody(method, maxStack, localCount, initScopeDepth, maxScopeDepth,
                codeOffset, codeLength, exceptions, traits);
    }
}
