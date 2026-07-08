package swf.format;

import static org.junit.Assert.assertEquals;

import java.util.List;

import org.junit.Test;

public class Avm1ActionTest {

    @Test
    public void parsesShortAndLongActions() {
        // Play(0x06), Push(0x96) len=2 payload[0xAA,0xBB], Stop(0x07), End(0x00)
        byte[] img = { 0x06, (byte) 0x96, 0x02, 0x00, (byte) 0xAA, (byte) 0xBB, 0x07, 0x00 };
        List<Avm1Action> a = Avm1Action.parse(img, 0, img.length);
        assertEquals(4, a.size());
        assertEquals(0x06, a.get(0).code);
        assertEquals(1, a.get(0).totalLength);
        assertEquals(0x96, a.get(1).code);
        assertEquals(2, a.get(1).payloadLength);
        assertEquals(5, a.get(1).totalLength); // 1 opcode + 2 length + 2 payload
        assertEquals(0x07, a.get(2).code);
        assertEquals(0x00, a.get(3).code); // End terminates
    }

    @Test
    public void stopsAtEnd() {
        byte[] img = { 0x06, 0x00, 0x07 }; // Play, End, (Stop after End ignored)
        List<Avm1Action> a = Avm1Action.parse(img, 0, img.length);
        assertEquals(2, a.size());
    }
}
