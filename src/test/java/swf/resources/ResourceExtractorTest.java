package swf.resources;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

import org.junit.Test;

public class ResourceExtractorTest {

    @Test
    public void fixJpegRemovesErroneousMarker() {
        byte[] in = { (byte) 0xFF, (byte) 0xD8, (byte) 0xFF, (byte) 0xD9, (byte) 0xFF,
            (byte) 0xD8, 0x2A };
        byte[] out = ResourceExtractor.fixJpeg(in);
        assertArrayEquals(new byte[] { (byte) 0xFF, (byte) 0xD8, 0x2A }, out);
    }

    @Test
    public void fixJpegLeavesCleanDataUntouched() {
        byte[] in = { (byte) 0xFF, (byte) 0xD8, 0x12, 0x34, (byte) 0xFF, (byte) 0xD9 };
        assertArrayEquals(in, ResourceExtractor.fixJpeg(in));
    }

    @Test
    public void wavHasRiffHeaderAndSizes() {
        byte[] pcm = { 1, 2, 3, 4 };
        byte[] wav = ResourceExtractor.wav(pcm, 44100, 2, 16);
        assertEquals(44 + pcm.length, wav.length);
        assertEquals('R', wav[0]);
        assertEquals('I', wav[1]);
        assertEquals('F', wav[2]);
        assertEquals('F', wav[3]);
        assertEquals('W', wav[8]);
        assertEquals('A', wav[9]);
        assertEquals('V', wav[10]);
        assertEquals('E', wav[11]);
        // data chunk size at offset 40 (little-endian).
        assertEquals(pcm.length, wav[40] & 0xff);
    }

    @Test
    public void sniffDetectsFormats() {
        assertEquals("png", ResourceExtractor.sniff(
            new byte[] { (byte) 0x89, 0x50, 0x4e, 0x47, 0, 0 })[1]);
        assertEquals("jpg", ResourceExtractor.sniff(
            new byte[] { (byte) 0xff, (byte) 0xd8, (byte) 0xff, 0, 0, 0 })[1]);
        assertEquals("swf", ResourceExtractor.sniff(new byte[] { 'C', 'W', 'S', 8, 0, 0 })[1]);
        assertEquals("bin", ResourceExtractor.sniff(new byte[] { 0, 1, 2, 3, 4, 5 })[1]);
    }
}
