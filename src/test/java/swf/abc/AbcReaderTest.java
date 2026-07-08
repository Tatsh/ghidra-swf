package swf.abc;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

public class AbcReaderTest {

    private static AbcReader reader(int... bytes) {
        byte[] b = new byte[bytes.length];
        for (int i = 0; i < bytes.length; i++) {
            b[i] = (byte) bytes[i];
        }
        return new AbcReader(b, 0, b.length);
    }

    @Test
    public void readsSingleByteU30() throws Exception {
        assertEquals(0x2c, reader(0x2c).readU30());
    }

    @Test
    public void readsMultiByteU30() throws Exception {
        // 300 = 0b1_0010_1100 -> LEB128 little-endian 7-bit groups: 0xAC, 0x02
        assertEquals(300, reader(0xAC, 0x02).readU30());
    }

    @Test
    public void readsThreeByteU30() throws Exception {
        // 100000 -> 0xA0 0x8D 0x06
        assertEquals(100000, reader(0xA0, 0x8D, 0x06).readU30());
    }

    @Test
    public void readsNegativeS32() throws Exception {
        // -1 encodes as five 0xFF.. bytes ending 0x0F
        assertEquals(-1, reader(0xFF, 0xFF, 0xFF, 0xFF, 0x0F).readS32());
    }

    @Test
    public void readsU16LittleEndian() throws Exception {
        assertEquals(0x0201, reader(0x01, 0x02).readU16());
    }

    @Test
    public void readsDoubleLittleEndian() throws Exception {
        // 1.0 = 0x3FF0000000000000, little-endian
        assertEquals(1.0,
            reader(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0x3F).readD64(), 0.0);
    }

    @Test
    public void readsFloatLittleEndian() throws Exception {
        // 1.0f = 0x3F800000, little-endian
        assertEquals(1.0f, reader(0x00, 0x00, 0x80, 0x3F).readF32(), 0.0f);
    }

    @Test
    public void readsUtf8String() throws Exception {
        assertEquals("Hi", reader(0x02, 'H', 'i').readString());
    }

    @Test
    public void tracksPosition() throws Exception {
        AbcReader r = reader(0x01, 0xAC, 0x02);
        r.readU8();
        r.readU30();
        assertEquals(3, r.getPosition());
    }
}
