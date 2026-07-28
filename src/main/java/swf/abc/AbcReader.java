package swf.abc;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Cursor-based reader for ABC (ActionScript Byte Code) primitives over the full SWF image.
 * Positions are absolute image offsets so parsed structures can be mapped straight to program
 * addresses.
 */
public final class AbcReader {

    private final byte[] data;
    private final long end;
    private long pos;

    public AbcReader(byte[] data, long start, long end) {
        this.data = data;
        this.pos = start;
        this.end = end;
    }

    public long getPosition() {
        return pos;
    }

    public long getEnd() {
        return end;
    }

    public boolean hasMore() {
        return pos < end;
    }

    public void skip(long n) throws IOException {
        require(n);
        pos += n;
    }

    private void require(long n) throws IOException {
        if (pos + n > end) {
            throw new IOException(String
                    .format("ABC data truncated at 0x%x (need %d bytes, end 0x%x)", pos, n, end));
        }
    }

    public int readU8() throws IOException {
        require(1);
        return data[(int) pos++] & 0xff;
    }

    public int readU16() throws IOException {
        require(2);
        int v = (data[(int) pos] & 0xff) | ((data[(int) pos + 1] & 0xff) << 8);
        pos += 2;
        return v;
    }

    /**
     * Variable-length 30-bit unsigned integer: 1-5 bytes, 7 value bits per byte (little-endian
     * order), high bit is the continuation flag.
     */
    public int readU30() throws IOException {
        long v = readVariableLength();
        return (int) (v & 0x3fffffffL);
    }

    public long readU32() throws IOException {
        return readVariableLength() & 0xffffffffL;
    }

    public int readS32() throws IOException {
        return (int) readVariableLength();
    }

    private long readVariableLength() throws IOException {
        long result = 0;
        for (int shift = 0; shift < 35; shift += 7) {
            int b = readU8();
            result |= (long) (b & 0x7f) << shift;
            if ((b & 0x80) == 0) {
                break;
            }
        }
        return result;
    }

    public float readF32() throws IOException {
        require(4);
        int bits = 0;
        for (int i = 0; i < 4; i++) {
            bits |= (data[(int) pos + i] & 0xff) << (8 * i);
        }
        pos += 4;
        return Float.intBitsToFloat(bits);
    }

    public double readD64() throws IOException {
        require(8);
        long bits = 0;
        for (int i = 0; i < 8; i++) {
            bits |= (data[(int) pos + i] & 0xffL) << (8 * i);
        }
        pos += 8;
        return Double.longBitsToDouble(bits);
    }

    public String readString() throws IOException {
        int size = readU30();
        require(size);
        String s = new String(data, (int) pos, size, StandardCharsets.UTF_8);
        pos += size;
        return s;
    }
}
