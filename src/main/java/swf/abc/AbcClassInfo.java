package swf.abc;

import java.io.IOException;

/** A class_info record: the static side of a class definition. */
public final class AbcClassInfo {

    /** Method index of the class (static) initializer. */
    public final int initMethodIndex;
    public final AbcTrait[] traits;

    private AbcClassInfo(int initMethodIndex, AbcTrait[] traits) {
        this.initMethodIndex = initMethodIndex;
        this.traits = traits;
    }

    static AbcClassInfo parse(AbcReader r) throws IOException {
        int init = r.readU30();
        AbcTrait[] traits = AbcTrait.parseTraits(r);
        return new AbcClassInfo(init, traits);
    }
}
