package swf.format;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

public class SwfRectTest {

    @Test
    public void zeroWidthRectIsOneByte() {
        // nbits=0 (5 bits) then no value bits -> padded to 1 byte.
        SwfRect r = SwfRect.parse(new byte[] { 0x00, (byte) 0xFF }, 0);
        assertEquals(1, r.byteSize);
        assertEquals(0, r.xMin);
        assertEquals(0, r.xMax);
        assertEquals(0, r.getWidthTwips());
    }

    @Test
    public void readsFieldsWithNbits() {
        // nbits=2 (00010), then xMin=01,xMax=10,yMin=00,yMax=01 -> total 5+8=13 bits -> 2 bytes.
        // bit stream: 00010 01 10 00 01 000(pad) = 0x13 0x08
        SwfRect r = SwfRect.parse(new byte[] { 0x13, 0x08 }, 0);
        assertEquals(2, r.byteSize);
        assertEquals(1, r.xMin);
        assertEquals(-2, r.xMax); // 2-bit signed 10 = -2
        assertEquals(0, r.yMin);
        assertEquals(1, r.yMax);
    }
}
