package swf.abc;

import java.io.IOException;

/** A script_info record: a top-level script and its global traits. */
public final class AbcScriptInfo {

    /** Method index of the script initializer. */
    public final int initMethodIndex;
    public final AbcTrait[] traits;

    private AbcScriptInfo(int initMethodIndex, AbcTrait[] traits) {
        this.initMethodIndex = initMethodIndex;
        this.traits = traits;
    }

    static AbcScriptInfo parse(AbcReader r) throws IOException {
        int init = r.readU30();
        AbcTrait[] traits = AbcTrait.parseTraits(r);
        return new AbcScriptInfo(init, traits);
    }
}
