package swf.format;

/**
 * A bit-packed RECT record (frame size etc.). Values are in twips
 * (1/20th of a pixel).
 */
public final class SwfRect {

    public final int xMin;
    public final int xMax;
    public final int yMin;
    public final int yMax;
    /** Total encoded size in bytes (always whole bytes, bit-padded). */
    public final int byteSize;

    private SwfRect(int xMin, int xMax, int yMin, int yMax, int byteSize) {
        this.xMin = xMin;
        this.xMax = xMax;
        this.yMin = yMin;
        this.yMax = yMax;
        this.byteSize = byteSize;
    }

    /** Parses a RECT starting at {@code offset} in {@code data}. */
    public static SwfRect parse(byte[] data, int offset) {
        BitReader br = new BitReader(data, offset);
        int nbits = (int) br.readUnsigned(5);
        int xMin = (int) br.readSigned(nbits);
        int xMax = (int) br.readSigned(nbits);
        int yMin = (int) br.readSigned(nbits);
        int yMax = (int) br.readSigned(nbits);
        return new SwfRect(xMin, xMax, yMin, yMax, br.bytesConsumed());
    }

    public int getWidthTwips() {
        return xMax - xMin;
    }

    public int getHeightTwips() {
        return yMax - yMin;
    }

    @Override
    public String toString() {
        return String.format("%dx%d px", getWidthTwips() / 20, getHeightTwips() / 20);
    }

    /** MSB-first bit reader as used by all bit-packed SWF records. */
    static final class BitReader {
        private final byte[] data;
        private final int startOffset;
        private int byteOffset;
        private int bitOffset;

        BitReader(byte[] data, int offset) {
            this.data = data;
            this.startOffset = offset;
            this.byteOffset = offset;
        }

        long readUnsigned(int bits) {
            long value = 0;
            for (int i = 0; i < bits; i++) {
                value <<= 1;
                value |= (data[byteOffset] >> (7 - bitOffset)) & 1;
                bitOffset++;
                if (bitOffset == 8) {
                    bitOffset = 0;
                    byteOffset++;
                }
            }
            return value;
        }

        long readSigned(int bits) {
            long value = readUnsigned(bits);
            if (bits > 0 && (value & (1L << (bits - 1))) != 0) {
                value -= 1L << bits;
            }
            return value;
        }

        int bytesConsumed() {
            return byteOffset - startOffset + (bitOffset > 0 ? 1 : 0);
        }
    }
}
