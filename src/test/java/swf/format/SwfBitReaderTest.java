package swf.format;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import org.junit.Test;

public class SwfBitReaderTest {

    @Test
    public void readsUnsignedAndSignedBitFields() {
        // 0x13 0x08 = 00010 01 10 ... : nbits=2, then 01, 10.
        SwfBitReader r = new SwfBitReader(new byte[] { 0x13, 0x08 }, 0, 2);
        assertEquals(2, r.readUnsigned(5));
        assertEquals(1, r.readSigned(2));
        assertEquals(-2, r.readSigned(2));
    }

    @Test
    public void alignAdvancesToByteBoundary() {
        SwfBitReader r = new SwfBitReader(new byte[] { 0x01, 0x42 }, 0, 2);
        r.readUnsigned(1);
        r.align();
        assertEquals(0x42, r.readU8());
    }

    @Test
    public void readsLittleEndianScalars() {
        SwfBitReader r = new SwfBitReader(new byte[] { 0x34, 0x12 }, 0, 2);
        assertEquals(0x1234, r.readU16());

        SwfBitReader r32 = new SwfBitReader(new byte[] { 0x78, 0x56, 0x34, 0x12 }, 0, 4);
        assertEquals(0x12345678L, r32.readU32());
    }

    @Test
    public void readStringZReturnsLengthIncludingTerminator() {
        SwfBitReader r = new SwfBitReader(new byte[] { 'a', 'b', 0, 'c' }, 0, 4);
        assertEquals(3, r.readStringZ());
        assertEquals('c', r.readU8());
    }

    @Test
    public void overrunThrows() {
        SwfBitReader r = new SwfBitReader(new byte[] { 0x00 }, 0, 1);
        assertThrows(IllegalStateException.class, () -> r.readU16());
    }
}
