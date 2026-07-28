package swf.resources;

import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

import javax.imageio.ImageIO;

import swf.format.SwfFile;
import swf.format.SwfTag;
import swf.format.SwfTagTypes;

/**
 * Recovers embedded resources (sounds, images, binary data) from a SWF image
 * and repairs each into a self-contained, playable or viewable file: MP3s get
 * their SeekSamples prefix stripped (or their stream blocks concatenated), PCM
 * is wrapped in a WAV header, JPEGs get the shared JPEGTables merged and the
 * erroneous marker removed, lossless bitmaps are inflated into PNGs, and binary
 * data is sniffed by magic bytes. All logic is pure so it can be tested and run
 * without a Ghidra runtime.
 */
public final class ResourceExtractor {

    private ResourceExtractor() {
    }

    public static List<SwfResource> list(byte[] input) throws IOException {
        SwfFile swf = SwfFile.parse(input);
        // Tag offsets are relative to the decompressed image, not the raw input.
        byte[] image = swf.getImage();
        Map<Integer, String> names = collectNames(image, swf);
        List<SwfResource> out = new ArrayList<>();

        byte[] jpegTables = findJpegTables(image, swf);
        int streamFormat = -1;
        ByteArrayOutputStream streamData = null;
        long streamAddress = 0;
        int streamIndex = 0;

        for (SwfTag tag : swf.getTagsRecursive()) {
            int code = tag.getCode();
            long data = tag.getDataOffset();
            long end = tag.getEndOffset();

            if (code == SwfTagTypes.SOUND_STREAM_HEAD
                || code == SwfTagTypes.SOUND_STREAM_HEAD2) {
                flushStream(out, streamData, streamFormat, streamAddress, streamIndex);
                if (streamData != null) {
                    streamIndex++;
                }
                streamFormat = data + 2 <= end ? (image[(int) data + 1] >> 4) & 0x0f : -1;
                streamData = new ByteArrayOutputStream();
                streamAddress = tag.getHeaderOffset();
                continue;
            }
            if (code == SwfTagTypes.SOUND_STREAM_BLOCK && streamData != null) {
                int skip = streamFormat == 2 ? 4 : 0; // SampleCount + SeekSamples for MP3
                if (data + skip <= end) {
                    streamData.write(image, (int) data + skip, (int) (end - data - skip));
                }
                continue;
            }

            SwfResource r = tagResource(image, tag, code, data, end, names, jpegTables);
            if (r != null) {
                out.add(r);
            }
        }
        flushStream(out, streamData, streamFormat, streamAddress, streamIndex);
        return out;
    }

    private static SwfResource tagResource(byte[] image, SwfTag tag, int code, long data, long end,
            Map<Integer, String> names, byte[] jpegTables) {
        try {
            switch (code) {
                case SwfTagTypes.DEFINE_SOUND:
                    return sound(image, tag, data, end, names);
                case SwfTagTypes.DEFINE_BITS:
                    return jpegWithTables(image, tag, data, end, names, jpegTables);
                case SwfTagTypes.DEFINE_BITS_JPEG2:
                    return jpegImage(image, tag, (int) data + 2, (int) end, names);
                case SwfTagTypes.DEFINE_BITS_JPEG3:
                    return jpegImage(image, tag, (int) data + 6,
                        (int) data + 6 + (int) readU32(image, data + 2), names);
                case SwfTagTypes.DEFINE_BITS_JPEG4:
                    return jpegImage(image, tag, (int) data + 8,
                        (int) data + 8 + (int) readU32(image, data + 2), names);
                case SwfTagTypes.DEFINE_BITS_LOSSLESS:
                    return lossless(image, tag, data, end, names, false);
                case SwfTagTypes.DEFINE_BITS_LOSSLESS2:
                    return lossless(image, tag, data, end, names, true);
                case SwfTagTypes.DEFINE_BINARY_DATA:
                    return binary(image, tag, (int) data + 6, (int) end, names);
                default:
                    return null;
            }
        }
        catch (RuntimeException e) {
            // Fall back to a raw dump so the resource is still exportable.
            int charId = data + 2 <= end ? readU16(image, data) : -1;
            return new SwfResource(tag.getHeaderOffset(), charId,
                resourceName(names, charId, tag.getName(), tag.getHeaderOffset()),
                tag.getName() + " (raw)", "bin", slice(image, (int) data, (int) end));
        }
    }

    private static SwfResource sound(byte[] image, SwfTag tag, long data, long end,
            Map<Integer, String> names) {
        int soundId = readU16(image, data);
        int flags = image[(int) data + 2] & 0xff;
        int format = (flags >> 4) & 0x0f;
        int rate = rateHz((flags >> 2) & 0x03);
        int bits = ((flags >> 1) & 0x01) == 1 ? 16 : 8;
        int channels = (flags & 0x01) + 1;
        int body = (int) data + 7;
        String name = resourceName(names, soundId, "Sound", tag.getHeaderOffset());
        if (format == 2) {
            byte[] mp3 = slice(image, body + 2, (int) end); // drop SeekSamples
            return new SwfResource(tag.getHeaderOffset(), soundId, name, "MP3", "mp3", mp3);
        }
        if (format == 0 || format == 3) {
            byte[] pcm = slice(image, body, (int) end);
            return new SwfResource(tag.getHeaderOffset(), soundId, name, "PCM (WAV)", "wav",
                wav(pcm, rate, channels, bits));
        }
        String label = format == 1 ? "ADPCM" : format >= 4 && format <= 6 ? "Nellymoser" : "Speex";
        return new SwfResource(tag.getHeaderOffset(), soundId, name, label + " (raw)", "bin",
            slice(image, body, (int) end));
    }

    private static SwfResource jpegWithTables(byte[] image, SwfTag tag, long data, long end,
            Map<Integer, String> names, byte[] jpegTables) {
        int charId = readU16(image, data);
        byte[] img = slice(image, (int) data + 2, (int) end);
        byte[] merged = jpegTables == null ? img : concat(jpegTables, img);
        return new SwfResource(tag.getHeaderOffset(), charId,
            resourceName(names, charId, "Image", tag.getHeaderOffset()), "JPEG", "jpg",
            fixJpeg(merged));
    }

    private static SwfResource jpegImage(byte[] image, SwfTag tag, int from, int to,
            Map<Integer, String> names) {
        int charId = readU16(image, tag.getDataOffset());
        byte[] img = slice(image, from, Math.min(to, (int) tag.getEndOffset()));
        String[] sniff = sniff(img);
        byte[] payload = "jpg".equals(sniff[1]) ? fixJpeg(img) : img;
        return new SwfResource(tag.getHeaderOffset(), charId,
            resourceName(names, charId, "Image", tag.getHeaderOffset()), sniff[0], sniff[1],
            payload);
    }

    private static SwfResource lossless(byte[] image, SwfTag tag, long data, long end,
            Map<Integer, String> names, boolean v2) {
        int charId = readU16(image, data);
        int format = image[(int) data + 2] & 0xff;
        int width = readU16(image, data + 3);
        int height = readU16(image, data + 5);
        int p = (int) data + 7;
        int colorTableSize = 0;
        if (format == 3) {
            colorTableSize = (image[p] & 0xff) + 1;
            p++;
        }
        byte[] inflated = inflate(image, p, (int) end);
        BufferedImage bmp = losslessImage(inflated, format, width, height, colorTableSize, v2);
        byte[] png = png(bmp);
        String type = losslessName(format, v2);
        return new SwfResource(tag.getHeaderOffset(), charId,
            resourceName(names, charId, "Image", tag.getHeaderOffset()), type, "png", png);
    }

    private static SwfResource binary(byte[] image, SwfTag tag, int from, int to,
            Map<Integer, String> names) {
        int charId = readU16(image, tag.getDataOffset());
        byte[] payload = slice(image, from, Math.min(to, (int) tag.getEndOffset()));
        String[] sniff = sniff(payload);
        return new SwfResource(tag.getHeaderOffset(), charId,
            resourceName(names, charId, "BinaryData", tag.getHeaderOffset()),
            "BinaryData (" + sniff[0] + ")", sniff[1], payload);
    }

    private static void flushStream(List<SwfResource> out, ByteArrayOutputStream streamData,
            int format, long address, int index) {
        if (streamData == null || streamData.size() == 0) {
            return;
        }
        byte[] bytes = streamData.toByteArray();
        if (format == 2) {
            out.add(new SwfResource(address, -1, "stream" + index, "MP3 stream", "mp3", bytes));
        }
        else {
            out.add(new SwfResource(address, -1, "stream" + index, "audio stream (raw)", "bin",
                bytes));
        }
    }

    // Image reconstruction ------------------------------------------------------------------

    private static BufferedImage losslessImage(byte[] d, int format, int w, int h, int nColors,
            boolean v2) {
        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_ARGB);
        if (format == 3) {
            int entry = v2 ? 4 : 3;
            int[] palette = new int[nColors];
            for (int i = 0; i < nColors; i++) {
                int o = i * entry;
                int r = d[o] & 0xff;
                int g = d[o + 1] & 0xff;
                int b = d[o + 2] & 0xff;
                int a = v2 ? d[o + 3] & 0xff : 0xff;
                palette[i] = (a << 24) | (r << 16) | (g << 8) | b;
            }
            int stride = (w + 3) & ~3;
            int base = nColors * entry;
            for (int y = 0; y < h; y++) {
                for (int x = 0; x < w; x++) {
                    int idx = d[base + y * stride + x] & 0xff;
                    img.setRGB(x, y, idx < nColors ? palette[idx] : 0);
                }
            }
        }
        else if (format == 4) {
            int stride = (w * 2 + 3) & ~3;
            for (int y = 0; y < h; y++) {
                for (int x = 0; x < w; x++) {
                    int o = y * stride + x * 2;
                    int pix = ((d[o] & 0xff) << 8) | (d[o + 1] & 0xff);
                    int r = (pix >> 10) & 0x1f;
                    int g = (pix >> 5) & 0x1f;
                    int b = pix & 0x1f;
                    img.setRGB(x, y, 0xff000000 | (scale5(r) << 16) | (scale5(g) << 8) | scale5(b));
                }
            }
        }
        else { // format 5: 24-bit (v1) or 32-bit RGBA (v2), 4 bytes per pixel
            int stride = w * 4;
            for (int y = 0; y < h; y++) {
                for (int x = 0; x < w; x++) {
                    int o = y * stride + x * 4;
                    int a = v2 ? d[o] & 0xff : 0xff;
                    int r = d[o + 1] & 0xff;
                    int g = d[o + 2] & 0xff;
                    int b = d[o + 3] & 0xff;
                    img.setRGB(x, y, (a << 24) | (r << 16) | (g << 8) | b);
                }
            }
        }
        return img;
    }

    private static int scale5(int v) {
        return (v * 255) / 31;
    }

    private static byte[] png(BufferedImage img) {
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            ImageIO.write(img, "png", out);
            return out.toByteArray();
        }
        catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    // Repair helpers ------------------------------------------------------------------------

    /** Removes the erroneous {@code FF D9 FF D8} marker SWF places in some JPEG data. */
    static byte[] fixJpeg(byte[] jpeg) {
        for (int i = 0; i + 3 < jpeg.length; i++) {
            if ((jpeg[i] & 0xff) == 0xff && (jpeg[i + 1] & 0xff) == 0xd9
                && (jpeg[i + 2] & 0xff) == 0xff && (jpeg[i + 3] & 0xff) == 0xd8) {
                byte[] out = new byte[jpeg.length - 4];
                System.arraycopy(jpeg, 0, out, 0, i);
                System.arraycopy(jpeg, i + 4, out, i, jpeg.length - i - 4);
                return out;
            }
        }
        return jpeg;
    }

    static byte[] wav(byte[] pcm, int rate, int channels, int bits) {
        int blockAlign = channels * bits / 8;
        int byteRate = rate * blockAlign;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeAscii(out, "RIFF");
        writeLe32(out, 36 + pcm.length);
        writeAscii(out, "WAVE");
        writeAscii(out, "fmt ");
        writeLe32(out, 16);
        writeLe16(out, 1); // PCM
        writeLe16(out, channels);
        writeLe32(out, rate);
        writeLe32(out, byteRate);
        writeLe16(out, blockAlign);
        writeLe16(out, bits);
        writeAscii(out, "data");
        writeLe32(out, pcm.length);
        out.write(pcm, 0, pcm.length);
        return out.toByteArray();
    }

    /** Returns {type, extension} sniffed from leading magic bytes. */
    static String[] sniff(byte[] b) {
        if (starts(b, 0xff, 0xd8, 0xff)) {
            return new String[] { "JPEG", "jpg" };
        }
        if (starts(b, 0x89, 0x50, 0x4e, 0x47)) {
            return new String[] { "PNG", "png" };
        }
        if (starts(b, 0x47, 0x49, 0x46)) {
            return new String[] { "GIF", "gif" };
        }
        if (b.length >= 3 && (b[0] == 'F' || b[0] == 'C' || b[0] == 'Z') && b[1] == 'W'
            && b[2] == 'S') {
            return new String[] { "SWF", "swf" };
        }
        return new String[] { "binary", "bin" };
    }

    // SWF scanning helpers ------------------------------------------------------------------

    private static byte[] findJpegTables(byte[] image, SwfFile swf) {
        for (SwfTag tag : swf.getTagsRecursive()) {
            if (tag.getCode() == SwfTagTypes.JPEG_TABLES && tag.getDataLength() > 0) {
                return slice(image, (int) tag.getDataOffset(), (int) tag.getEndOffset());
            }
        }
        return null;
    }

    private static Map<Integer, String> collectNames(byte[] image, SwfFile swf) {
        Map<Integer, String> names = new HashMap<>();
        for (SwfTag tag : swf.getTagsRecursive()) {
            int code = tag.getCode();
            if (code != SwfTagTypes.EXPORT_ASSETS && code != SwfTagTypes.SYMBOL_CLASS) {
                continue;
            }
            long pos = tag.getDataOffset();
            long end = tag.getEndOffset();
            if (pos + 2 > end) {
                continue;
            }
            int count = readU16(image, pos);
            pos += 2;
            for (int i = 0; i < count && pos + 2 <= end; i++) {
                int id = readU16(image, pos);
                pos += 2;
                int startName = (int) pos;
                while (pos < end && image[(int) pos] != 0) {
                    pos++;
                }
                names.putIfAbsent(id,
                    new String(image, startName, (int) pos - startName, StandardCharsets.UTF_8));
                pos++;
            }
        }
        return names;
    }

    private static String resourceName(Map<Integer, String> names, int charId, String kind,
            long address) {
        String exported = names.get(charId);
        if (exported != null && !exported.isEmpty()) {
            return exported;
        }
        return charId >= 0 ? kind + "_" + charId : String.format("%s_%08X", kind, address);
    }

    private static String losslessName(int format, boolean v2) {
        switch (format) {
            case 3:
                return v2 ? "Lossless 8-bit RGBA" : "Lossless 8-bit";
            case 4:
                return "Lossless 15-bit";
            default:
                return v2 ? "Lossless 32-bit RGBA" : "Lossless 24-bit";
        }
    }

    private static int rateHz(int rate) {
        switch (rate) {
            case 0:
                return 5512;
            case 1:
                return 11025;
            case 2:
                return 22050;
            default:
                return 44100;
        }
    }

    private static byte[] inflate(byte[] image, int from, int to) {
        Inflater inflater = new Inflater();
        inflater.setInput(image, from, to - from);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        try {
            while (!inflater.finished()) {
                int n = inflater.inflate(buffer);
                if (n == 0) {
                    break;
                }
                out.write(buffer, 0, n);
            }
        }
        catch (DataFormatException e) {
            throw new RuntimeException(e);
        }
        finally {
            inflater.end();
        }
        return out.toByteArray();
    }

    // Byte utilities ------------------------------------------------------------------------

    private static int readU16(byte[] image, long offset) {
        int o = (int) offset;
        return (image[o] & 0xff) | ((image[o + 1] & 0xff) << 8);
    }

    private static long readU32(byte[] image, long offset) {
        int o = (int) offset;
        return (image[o] & 0xffL) | ((image[o + 1] & 0xffL) << 8) | ((image[o + 2] & 0xffL) << 16)
            | ((image[o + 3] & 0xffL) << 24);
    }

    private static byte[] slice(byte[] image, int from, int to) {
        byte[] out = new byte[Math.max(0, to - from)];
        System.arraycopy(image, from, out, 0, out.length);
        return out;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    private static boolean starts(byte[] b, int... magic) {
        if (b.length < magic.length) {
            return false;
        }
        for (int i = 0; i < magic.length; i++) {
            if ((b[i] & 0xff) != magic[i]) {
                return false;
            }
        }
        return true;
    }

    private static void writeAscii(ByteArrayOutputStream out, String s) {
        for (int i = 0; i < s.length(); i++) {
            out.write(s.charAt(i));
        }
    }

    private static void writeLe16(ByteArrayOutputStream out, int v) {
        out.write(v & 0xff);
        out.write((v >> 8) & 0xff);
    }

    private static void writeLe32(ByteArrayOutputStream out, int v) {
        out.write(v & 0xff);
        out.write((v >> 8) & 0xff);
        out.write((v >> 16) & 0xff);
        out.write((v >> 24) & 0xff);
    }
}
