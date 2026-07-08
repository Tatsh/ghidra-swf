package swf.format;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.List;
import java.util.zip.DeflaterOutputStream;

import org.junit.Test;

public class SwfFileTest {

    /** A minimal uncompressed movie: RECT(nbits=0), 24fps, 1 frame, ShowFrame, End. */
    private static byte[] fwsBody() {
        return new byte[] {
            0x00, // RECT nbits=0 -> all zero, 1 byte
            0x00, 0x18, // frame rate 0x1800 = 24.0
            0x01, 0x00, // frame count = 1
            0x40, 0x00, // ShowFrame (code 1, len 0)
            0x00, 0x00 // End (code 0, len 0)
        };
    }

    private static byte[] fws() {
        byte[] body = fwsBody();
        byte[] out = new byte[8 + body.length];
        out[0] = 'F';
        out[1] = 'W';
        out[2] = 'S';
        out[3] = 6;
        int len = out.length;
        out[4] = (byte) len;
        out[5] = (byte) (len >> 8);
        out[6] = (byte) (len >> 16);
        out[7] = (byte) (len >> 24);
        System.arraycopy(body, 0, out, 8, body.length);
        return out;
    }

    private static byte[] header(char c0, char c1, char c2, int version) {
        return new byte[] { (byte) c0, (byte) c1, (byte) c2, (byte) version, 0, 0, 0, 0 };
    }

    @Test
    public void probeRecognizesSignatures() {
        assertEquals(SwfFile.Compression.NONE, SwfFile.probe(header('F', 'W', 'S', 6)));
        assertEquals(SwfFile.Compression.ZLIB, SwfFile.probe(header('C', 'W', 'S', 6)));
        assertEquals(SwfFile.Compression.LZMA, SwfFile.probe(header('Z', 'W', 'S', 13)));
        assertNull(SwfFile.probe(header('M', 'Z', 'x', 0)));
        assertNull(SwfFile.probe(header('F', 'X', 'S', 6)));
    }

    @Test
    public void parsesUncompressedMovie() throws Exception {
        SwfFile swf = SwfFile.parse(fws());
        assertEquals(SwfFile.Compression.NONE, swf.getCompression());
        assertEquals(6, swf.getVersion());
        assertEquals(24.0, swf.getFrameRate(), 0.001);
        assertEquals(1, swf.getFrameCount());
        List<SwfTag> tags = swf.getTags();
        assertEquals(2, tags.size());
        assertEquals(SwfTagTypes.SHOW_FRAME, tags.get(0).getCode());
        assertEquals(SwfTagTypes.END, tags.get(1).getCode());
    }

    @Test
    public void decompressesZlibMovieToSameImage() throws Exception {
        byte[] fws = fws();
        ByteArrayOutputStream compressed = new ByteArrayOutputStream();
        try (DeflaterOutputStream z = new DeflaterOutputStream(compressed)) {
            z.write(fws, 8, fws.length - 8); // zlib-compress the post-header body
        }
        byte[] body = compressed.toByteArray();
        byte[] cws = new byte[8 + body.length];
        System.arraycopy(fws, 0, cws, 0, 8);
        cws[0] = 'C'; // mark as zlib-compressed; declared length stays the same
        System.arraycopy(body, 0, cws, 8, body.length);

        SwfFile swf = SwfFile.parse(cws);
        assertEquals(SwfFile.Compression.ZLIB, swf.getCompression());
        // The normalized image is the equivalent FWS.
        assertTrue(Arrays.equals(fws, swf.getImage()));
        assertEquals(2, swf.getTags().size());
    }

    @Test
    public void detectsNoActionScriptInBareMovie() throws Exception {
        SwfFile swf = SwfFile.parse(fws());
        assertEquals(false, swf.hasAvm2Code());
        assertEquals(false, swf.hasAvm1Code());
    }
}
