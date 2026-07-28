package swf.format;

/**
 * MSB-first bit reader over a byte range, with byte-aligned scalar reads. Used to walk the
 * bit-packed SWF records (RECT, MATRIX, and the like) while tracking exact byte boundaries so each
 * logical field can be typed or delineated.
 */
public final class SwfBitReader {

    private final byte[] data;
    private final int limit;
    private int byteOffset;
    private int bitOffset;

    public SwfBitReader(byte[] data, int offset, int limit) {
        this.data = data;
        this.limit = limit;
        this.byteOffset = offset;
    }

    public long readUnsigned(int bits) {
        long value = 0;
        for (int i = 0; i < bits; i++) {
            if (byteOffset >= limit) {
                throw new IllegalStateException("bit read past end of record");
            }
            value = (value << 1) | ((data[byteOffset] >> (7 - bitOffset)) & 1);
            if (++bitOffset == 8) {
                bitOffset = 0;
                byteOffset++;
            }
        }
        return value;
    }

    public long readSigned(int bits) {
        long value = readUnsigned(bits);
        if (bits > 0 && (value & (1L << (bits - 1))) != 0) {
            value -= 1L << bits;
        }
        return value;
    }

    /** Advances to the next whole byte if part-way through one. */
    public void align() {
        if (bitOffset != 0) {
            bitOffset = 0;
            byteOffset++;
        }
    }

    public int readU8() {
        align();
        require(1);
        return data[byteOffset++] & 0xff;
    }

    public int readU16() {
        align();
        require(2);
        int value = (data[byteOffset] & 0xff) | ((data[byteOffset + 1] & 0xff) << 8);
        byteOffset += 2;
        return value;
    }

    public long readU32() {
        align();
        require(4);
        long value = (data[byteOffset] & 0xffL) | ((data[byteOffset + 1] & 0xffL) << 8)
                | ((data[byteOffset + 2] & 0xffL) << 16) | ((data[byteOffset + 3] & 0xffL) << 24);
        byteOffset += 4;
        return value;
    }

    /** Reads a null-terminated string and returns its length including the terminator. */
    public int readStringZ() {
        align();
        int start = byteOffset;
        while (byteOffset < limit && data[byteOffset] != 0) {
            byteOffset++;
        }
        require(1); // the terminator
        byteOffset++;
        return byteOffset - start;
    }

    /** Reads a variable-length EncodedU32 (7 bits per byte, high bit continues). */
    public long readEncodedU32() {
        align();
        long result = 0;
        for (int i = 0; i < 5; i++) {
            require(1);
            int b = data[byteOffset++] & 0xff;
            result |= (long) (b & 0x7f) << (7 * i);
            if ((b & 0x80) == 0) {
                break;
            }
        }
        return result;
    }

    public void skip(int bytes) {
        align();
        require(bytes);
        byteOffset += bytes;
    }

    /** Current byte offset; only meaningful when byte-aligned. */
    public int offset() {
        align();
        return byteOffset;
    }

    private void require(int bytes) {
        if (byteOffset + bytes > limit) {
            throw new IllegalStateException("read past end of record");
        }
    }
}
