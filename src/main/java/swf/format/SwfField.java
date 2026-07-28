package swf.format;

/**
 * One decoded field within a tag payload: the byte range it occupies, how it should be typed in the
 * listing, and a human-readable name and note. Produced by {@link SwfStructure} and applied by the
 * loader.
 */
public final class SwfField {

    public enum Kind {
        U8, U16, U32, S16, RGB, RGBA, BYTES, STRINGZ, STRING
    }

    public final long offset;
    public final int length;
    public final Kind kind;
    public final String name;
    public final String note;

    public SwfField(long offset, int length, Kind kind, String name, String note) {
        this.offset = offset;
        this.length = length;
        this.kind = kind;
        this.name = name;
        this.note = note;
    }
}
