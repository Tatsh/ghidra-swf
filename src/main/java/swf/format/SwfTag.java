package swf.format;

import java.util.List;

/**
 * One tag record in the (uncompressed) SWF image. All offsets are absolute offsets into the
 * normalized uncompressed file image, so they map 1:1 onto memory addresses once the loader places
 * the image at offset 0.
 */
public final class SwfTag {

    private final int code;
    private final long headerOffset;
    private final int headerLength;
    private final long dataOffset;
    private final long dataLength;
    private final List<SwfTag> children;

    public SwfTag(int code, long headerOffset, int headerLength, long dataOffset, long dataLength,
            List<SwfTag> children) {
        this.code = code;
        this.headerOffset = headerOffset;
        this.headerLength = headerLength;
        this.dataOffset = dataOffset;
        this.dataLength = dataLength;
        this.children = children;
    }

    public int getCode() {
        return code;
    }

    public String getName() {
        return SwfTagTypes.getName(code);
    }

    /** Absolute offset of the 2- or 6-byte tag header. */
    public long getHeaderOffset() {
        return headerOffset;
    }

    /** 2 for a short tag header, 6 for a long one. */
    public int getHeaderLength() {
        return headerLength;
    }

    /** Absolute offset of the tag payload. */
    public long getDataOffset() {
        return dataOffset;
    }

    public long getDataLength() {
        return dataLength;
    }

    public long getEndOffset() {
        return dataOffset + dataLength;
    }

    /** Nested tags for DefineSprite; empty otherwise. */
    public List<SwfTag> getChildren() {
        return children;
    }

    @Override
    public String toString() {
        return String.format("%s (code %d) @ 0x%x len 0x%x", getName(), code, dataOffset,
                dataLength);
    }
}
