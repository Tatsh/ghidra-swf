package swf.format;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.zip.InflaterInputStream;

import org.tukaani.xz.LZMAInputStream;

/**
 * A parsed SWF file. The compressed body (CWS/ZWS) is decompressed up front
 * and normalized into a flat "FWS" image whose offsets match the layout in
 * the Adobe SWF File Format Specification, so file offsets can be used
 * directly as memory addresses.
 */
public final class SwfFile {

    public enum Compression {
        NONE, ZLIB, LZMA
    }

    /** Sanity cap on the declared uncompressed size (decompression bomb guard). */
    private static final long MAX_FILE_LENGTH = 1L << 30;

    private final Compression compression;
    private final int version;
    private final long declaredFileLength;
    private final byte[] image;
    private final SwfRect frameSize;
    private final double frameRate;
    private final int frameCount;
    private final int firstTagOffset;
    private final List<SwfTag> tags;

    private SwfFile(Compression compression, int version, long declaredFileLength, byte[] image,
            SwfRect frameSize, double frameRate, int frameCount, int firstTagOffset,
            List<SwfTag> tags) {
        this.compression = compression;
        this.version = version;
        this.declaredFileLength = declaredFileLength;
        this.image = image;
        this.frameSize = frameSize;
        this.frameRate = frameRate;
        this.frameCount = frameCount;
        this.firstTagOffset = firstTagOffset;
        this.tags = tags;
    }

    /** Returns the compression indicated by the first 8 bytes, or null if not a SWF. */
    public static Compression probe(byte[] header) {
        if (header.length < 8) {
            return null;
        }
        if (header[1] != 'W' || header[2] != 'S') {
            return null;
        }
        int version = header[3] & 0xff;
        switch (header[0]) {
            case 'F':
                return Compression.NONE;
            case 'C':
                return version >= 6 ? Compression.ZLIB : null;
            case 'Z':
                return version >= 13 ? Compression.LZMA : null;
            default:
                return null;
        }
    }

    public static SwfFile parse(byte[] raw) throws IOException {
        if (raw.length < 8) {
            throw new IOException("SWF too short");
        }
        // Transparently decrypt HARMAN-encrypted SWFs (lowercase c/z/f signature).
        if (HarmanDecrypt.isEncrypted(raw)) {
            try {
                raw = HarmanDecrypt.decrypt(raw);
            }
            catch (Exception e) {
                throw new IOException("HARMAN SWF decryption failed: " + e.getMessage());
            }
        }
        Compression compression = probe(raw);
        if (compression == null) {
            throw new IOException("Not a SWF file (bad signature)");
        }
        int version = raw[3] & 0xff;
        long fileLength = readUInt32(raw, 4);
        if (fileLength < 8 || fileLength > MAX_FILE_LENGTH) {
            throw new IOException("Unreasonable SWF file length: " + fileLength);
        }

        byte[] image = decompress(raw, compression, fileLength);

        // Movie header: RECT frame size, FIXED8 frame rate, UI16 frame count.
        if (image.length < 8 + 1) {
            throw new IOException("SWF body truncated");
        }
        SwfRect frameSize = SwfRect.parse(image, 8);
        int pos = 8 + frameSize.byteSize;
        if (pos + 4 > image.length) {
            throw new IOException("SWF movie header truncated");
        }
        double frameRate = readUInt16(image, pos) / 256.0;
        int frameCount = readUInt16(image, pos + 2);
        int firstTagOffset = pos + 4;

        List<SwfTag> tags = parseTags(image, firstTagOffset, image.length, true);

        return new SwfFile(compression, version, fileLength, image, frameSize, frameRate,
            frameCount, firstTagOffset, tags);
    }

    private static byte[] decompress(byte[] raw, Compression compression, long fileLength)
            throws IOException {
        if (compression == Compression.NONE) {
            return raw;
        }

        int bodyLength = (int) (fileLength - 8);
        InputStream bodyStream;
        if (compression == Compression.ZLIB) {
            bodyStream = new InflaterInputStream(
                new ByteArrayInputStream(raw, 8, raw.length - 8));
        }
        else {
            // ZWS: UI32 compressed size, 5 LZMA property bytes, raw LZMA stream.
            if (raw.length < 8 + 4 + 5) {
                throw new IOException("LZMA SWF truncated");
            }
            byte propsByte = raw[12];
            int dictSize = (int) readUInt32(raw, 13);
            // Pass -1 (unknown length) so the decoder reads to the LZMA
            // end-marker. SWF LZMA streams carry an end-marker, so supplying
            // the exact size makes xz-java report the stream as corrupt.
            bodyStream = new LZMAInputStream(
                new ByteArrayInputStream(raw, 17, raw.length - 17), -1, propsByte, dictSize);
        }

        ByteArrayOutputStream out = new ByteArrayOutputStream(bodyLength + 8);
        // Normalized header: FWS + version + declared length.
        out.write('F');
        out.write('W');
        out.write('S');
        out.write(raw[3]);
        for (int i = 4; i < 8; i++) {
            out.write(raw[i]);
        }
        byte[] buffer = new byte[64 * 1024];
        int remaining = bodyLength;
        try (InputStream in = bodyStream) {
            while (remaining > 0) {
                int n = in.read(buffer, 0, Math.min(buffer.length, remaining));
                if (n < 0) {
                    break; // tolerate short bodies; some tools write a wrong length
                }
                out.write(buffer, 0, n);
                remaining -= n;
            }
        }
        return out.toByteArray();
    }

    private static List<SwfTag> parseTags(byte[] image, int start, long end, boolean recurse) {
        List<SwfTag> result = new ArrayList<>();
        long offset = start;
        while (offset + 2 <= end) {
            int codeAndLength = readUInt16(image, (int) offset);
            int code = codeAndLength >>> 6;
            long length = codeAndLength & 0x3f;
            int headerLength = 2;
            if (length == 0x3f) {
                if (offset + 6 > end) {
                    break;
                }
                length = readUInt32(image, (int) offset + 2);
                headerLength = 6;
            }
            long dataOffset = offset + headerLength;
            if (dataOffset + length > end) {
                // Truncated tag; clamp so the rest of the file is still usable.
                length = Math.max(0, end - dataOffset);
            }
            List<SwfTag> children = Collections.emptyList();
            if (recurse && code == SwfTagTypes.DEFINE_SPRITE && length > 4) {
                // Sprite payload: UI16 id, UI16 frame count, then nested tags.
                children = parseTags(image, (int) dataOffset + 4, dataOffset + length, false);
            }
            result.add(new SwfTag(code, offset, headerLength, dataOffset, length, children));
            if (code == SwfTagTypes.END) {
                break;
            }
            offset = dataOffset + length;
        }
        return result;
    }

    /** All tags, including tags nested in DefineSprite. */
    public List<SwfTag> getTagsRecursive() {
        List<SwfTag> all = new ArrayList<>();
        for (SwfTag tag : tags) {
            all.add(tag);
            all.addAll(tag.getChildren());
        }
        return all;
    }

    public List<SwfTag> findTags(int code) {
        List<SwfTag> found = new ArrayList<>();
        for (SwfTag tag : getTagsRecursive()) {
            if (tag.getCode() == code) {
                found.add(tag);
            }
        }
        return found;
    }

    public boolean hasAvm2Code() {
        return !findTags(SwfTagTypes.DO_ABC).isEmpty() ||
            !findTags(SwfTagTypes.DO_ABC2).isEmpty();
    }

    public boolean hasAvm1Code() {
        if (!findTags(SwfTagTypes.DO_ACTION).isEmpty() ||
            !findTags(SwfTagTypes.DO_INIT_ACTION).isEmpty()) {
            return true;
        }
        return !findTags(SwfTagTypes.DEFINE_BUTTON).isEmpty() ||
            !findTags(SwfTagTypes.DEFINE_BUTTON2).isEmpty();
    }

    public Compression getCompression() {
        return compression;
    }

    public int getVersion() {
        return version;
    }

    public long getDeclaredFileLength() {
        return declaredFileLength;
    }

    /** The normalized, uncompressed file image ("FWS" header + body). */
    public byte[] getImage() {
        return image;
    }

    public SwfRect getFrameSize() {
        return frameSize;
    }

    public double getFrameRate() {
        return frameRate;
    }

    public int getFrameCount() {
        return frameCount;
    }

    public int getFirstTagOffset() {
        return firstTagOffset;
    }

    public List<SwfTag> getTags() {
        return tags;
    }

    static int readUInt16(byte[] data, int offset) {
        return (data[offset] & 0xff) | ((data[offset + 1] & 0xff) << 8);
    }

    static long readUInt32(byte[] data, int offset) {
        return (data[offset] & 0xffL) | ((data[offset + 1] & 0xffL) << 8) |
            ((data[offset + 2] & 0xffL) << 16) | ((data[offset + 3] & 0xffL) << 24);
    }
}
