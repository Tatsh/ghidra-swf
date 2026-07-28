package swf.format;

import java.util.ArrayList;
import java.util.List;

/**
 * Walks a tag payload into a list of {@link SwfField}s. Byte-aligned scalars,
 * colours, and strings are described precisely; bit-packed records (RECT,
 * MATRIX, CXFORM, shape and glyph streams) are delineated as byte spans with a
 * decoded summary, since Ghidra data types are byte-granular. A walker that runs
 * off the end of the payload yields no fields, and the loader falls back to a
 * plain byte-array fill for that tag.
 */
public final class SwfStructure {

    private final byte[] image;
    private final long start;
    private final long end;
    private final int streamSoundFormat;
    private final SwfBitReader reader;
    private final List<SwfField> fields = new ArrayList<>();

    private SwfStructure(byte[] image, long start, long end, int streamSoundFormat) {
        this.image = image;
        this.start = start;
        this.end = end;
        this.streamSoundFormat = streamSoundFormat;
        this.reader = new SwfBitReader(image, (int) start, (int) end);
    }

    /**
     * Parses the payload of {@code tag}. Returns an empty list for tags this
     * class does not model or for any payload that fails to decode cleanly.
     */
    public static List<SwfField> parse(byte[] image, SwfTag tag) {
        return parse(image, tag, -1);
    }

    /**
     * Parses the payload of {@code tag}, using {@code streamSoundFormat} (the
     * compression declared by the preceding SoundStreamHead, or -1 if unknown)
     * to decode SoundStreamBlock payloads.
     */
    public static List<SwfField> parse(byte[] image, SwfTag tag, int streamSoundFormat) {
        SwfStructure s = new SwfStructure(image, tag.getDataOffset(), tag.getEndOffset(),
            streamSoundFormat);
        try {
            s.walk(tag.getCode());
        }
        catch (RuntimeException e) {
            return List.of();
        }
        return s.fields;
    }

    private void walk(int code) {
        switch (code) {
            case SwfTagTypes.DEFINE_SHAPE:
            case SwfTagTypes.DEFINE_SHAPE2:
            case SwfTagTypes.DEFINE_SHAPE3:
            case SwfTagTypes.DEFINE_SHAPE4:
                walkShape(code);
                break;
            case SwfTagTypes.DEFINE_TEXT:
                walkText(false);
                break;
            case SwfTagTypes.DEFINE_TEXT2:
                walkText(true);
                break;
            case SwfTagTypes.DEFINE_EDIT_TEXT:
                walkEditText();
                break;
            case SwfTagTypes.DEFINE_FONT:
                walkDefineFont();
                break;
            case SwfTagTypes.DEFINE_FONT2:
            case SwfTagTypes.DEFINE_FONT3:
                walkDefineFont2();
                break;
            case SwfTagTypes.DEFINE_FONT4:
                walkDefineFont4();
                break;
            case SwfTagTypes.DEFINE_SOUND:
                walkSound();
                break;
            case SwfTagTypes.DEFINE_BITS:
                u16("characterId", null);
                blob("jpegData", "JPEG image data (uses the shared JPEGTables)");
                break;
            case SwfTagTypes.DEFINE_BITS_JPEG2:
                u16("characterId", null);
                blob("imageData", "self-contained JPEG, PNG, or GIF image data");
                break;
            case SwfTagTypes.DEFINE_BITS_JPEG3:
                walkBitsJpeg3(false);
                break;
            case SwfTagTypes.DEFINE_BITS_JPEG4:
                walkBitsJpeg3(true);
                break;
            case SwfTagTypes.DEFINE_BITS_LOSSLESS:
                walkBitsLossless(false);
                break;
            case SwfTagTypes.DEFINE_BITS_LOSSLESS2:
                walkBitsLossless(true);
                break;
            case SwfTagTypes.DEFINE_VIDEO_STREAM:
                walkVideoStream();
                break;
            case SwfTagTypes.DEFINE_BINARY_DATA:
                u16("tag", "character id");
                u32("reserved", "must be zero");
                blob("data", "arbitrary embedded binary (often a nested SWF or serialized data)");
                break;
            case SwfTagTypes.DEFINE_BUTTON:
                walkButton();
                break;
            case SwfTagTypes.DEFINE_BUTTON2:
                walkButton2();
                break;
            case SwfTagTypes.DEFINE_MORPH_SHAPE:
            case SwfTagTypes.DEFINE_MORPH_SHAPE2:
                walkMorphShape(code);
                break;
            case SwfTagTypes.SOUND_STREAM_HEAD:
            case SwfTagTypes.SOUND_STREAM_HEAD2:
                walkSoundStreamHead();
                break;
            case SwfTagTypes.SOUND_STREAM_BLOCK:
                walkSoundStreamBlock();
                break;
            case SwfTagTypes.FRAME_LABEL:
                walkFrameLabel();
                break;
            case SwfTagTypes.PLACE_OBJECT:
                walkPlaceObject();
                break;
            case SwfTagTypes.PLACE_OBJECT2:
                walkPlaceObject2();
                break;
            case SwfTagTypes.PLACE_OBJECT3:
            case SwfTagTypes.PLACE_OBJECT4:
                walkPlaceObject3();
                break;
            case SwfTagTypes.REMOVE_OBJECT:
                u16("characterId", null);
                u16("depth", null);
                break;
            case SwfTagTypes.REMOVE_OBJECT2:
                u16("depth", null);
                break;
            case SwfTagTypes.START_SOUND:
                u16("soundId", null);
                soundInfo();
                break;
            case SwfTagTypes.START_SOUND2:
                stringz("soundClassName");
                soundInfo();
                break;
            case SwfTagTypes.DEFINE_BUTTON_SOUND:
                walkButtonSound();
                break;
            case SwfTagTypes.DEFINE_FONT_INFO:
                walkFontInfo(false);
                break;
            case SwfTagTypes.DEFINE_FONT_INFO2:
                walkFontInfo(true);
                break;
            case SwfTagTypes.DEFINE_SCALING_GRID:
                u16("characterId", null);
                rect("splitter");
                break;
            case SwfTagTypes.CSM_TEXT_SETTINGS:
                u16("textId", null);
                u8("flags", "renderer and grid-fit bits");
                f32("thickness", null);
                f32("sharpness", null);
                u8("reserved", null);
                break;
            case SwfTagTypes.DEFINE_FONT_ALIGN_ZONES:
                u16("fontId", null);
                u8("csmTableHint", "thin, medium, or thick hint in the top two bits");
                blob("zoneTable", "per-glyph alignment zones");
                break;
            case SwfTagTypes.SET_TAB_INDEX:
                u16("depth", null);
                u16("tabIndex", null);
                break;
            case SwfTagTypes.VIDEO_FRAME:
                u16("streamId", null);
                u16("frameNum", null);
                blob("videoData", "codec-specific video frame data");
                break;
            case SwfTagTypes.PRODUCT_INFO:
                walkProductInfo();
                break;
            case SwfTagTypes.DEBUG_ID:
                blob("uuid", "16-byte debug UUID");
                break;
            case SwfTagTypes.PROTECT:
                if (reader.offset() < end) {
                    stringz("md5Password");
                }
                break;
            case SwfTagTypes.METADATA:
                stringz("metadata");
                break;
            case SwfTagTypes.ENABLE_TELEMETRY:
                u16("reserved", null);
                if (reader.offset() < end) {
                    blob("passwordHash", "SHA-256 of the telemetry password");
                }
                break;
            case SwfTagTypes.EXPORT_ASSETS:
            case SwfTagTypes.SYMBOL_CLASS:
                walkAssetList();
                break;
            case SwfTagTypes.IMPORT_ASSETS:
                stringz("url");
                walkAssetList();
                break;
            case SwfTagTypes.IMPORT_ASSETS2:
                stringz("url");
                u8("reserved1", null);
                u8("reserved2", null);
                walkAssetList();
                break;
            case SwfTagTypes.DEFINE_SCENE_AND_FRAME_LABEL_DATA:
                walkSceneAndFrameLabelData();
                break;
            default:
                break;
        }
    }

    private void walkShape(int code) {
        u16("shapeId", null);
        rect("shapeBounds");
        boolean shape4 = code == SwfTagTypes.DEFINE_SHAPE4;
        if (shape4) {
            rect("edgeBounds");
            u8("flags", "UsesFillWindingRule, UsesNonScalingStrokes, UsesScalingStrokes");
        }
        boolean alpha = code == SwfTagTypes.DEFINE_SHAPE3 || shape4;
        boolean extended = code != SwfTagTypes.DEFINE_SHAPE;
        fillStyleArray(alpha, extended, shape4);
        lineStyleArray(alpha, extended, shape4);
        u8("numFillLineBits", "NumFillBits (high nibble) and NumLineBits (low nibble)");
        blob("shapeRecords", "SHAPERECORDs: edges and style changes (bit-packed)");
    }

    private void fillStyleArray(boolean alpha, boolean extended, boolean shape4) {
        int count = styleCount("fillStyleCount", extended);
        for (int i = 0; i < count; i++) {
            fillStyle(alpha, shape4);
        }
    }

    private void lineStyleArray(boolean alpha, boolean extended, boolean shape4) {
        int count = styleCount("lineStyleCount", extended);
        for (int i = 0; i < count; i++) {
            if (shape4) {
                lineStyle2(alpha);
            }
            else {
                u16("lineWidth", "twips");
                color("lineColor", alpha);
            }
        }
    }

    private int styleCount(String name, boolean extended) {
        int at = reader.offset();
        int count = reader.readU8();
        if (extended && count == 0xff) {
            count = reader.readU16();
            add(at, 3, SwfField.Kind.BYTES, name, "extended count = " + count);
        }
        else {
            add(at, 1, SwfField.Kind.U8, name, null);
        }
        return count;
    }

    private void fillStyle(boolean alpha, boolean shape4) {
        int type = reader.readU8();
        add(reader.offset() - 1, 1, SwfField.Kind.U8, "fillStyleType", fillTypeName(type));
        if (type == 0x00) {
            color("color", alpha);
        }
        else if (type == 0x10 || type == 0x12 || type == 0x13) {
            matrix("gradientMatrix");
            gradient(alpha, type == 0x13);
        }
        else { // 0x40-0x43 bitmap
            u16("bitmapId", null);
            matrix("bitmapMatrix");
        }
    }

    private void lineStyle2(boolean alpha) {
        u16("lineWidth", "twips");
        int flagsAt = reader.offset();
        int startCap = (int) reader.readUnsigned(2);
        int join = (int) reader.readUnsigned(2);
        int hasFill = (int) reader.readUnsigned(1);
        reader.readUnsigned(1); // NoHScale
        reader.readUnsigned(1); // NoVScale
        reader.readUnsigned(1); // PixelHinting
        reader.readUnsigned(5); // reserved
        reader.readUnsigned(1); // NoClose
        reader.readUnsigned(2); // EndCapStyle
        reader.align();
        add(flagsAt, 2, SwfField.Kind.BYTES, "lineStyleFlags",
            "caps, join, and scaling options");
        if (join == 2) {
            u16("miterLimitFactor", "8.8 fixed-point");
        }
        if (hasFill == 1) {
            fillStyle(alpha, true);
        }
        else {
            color("lineColor", alpha);
        }
    }

    private void gradient(boolean alpha, boolean focal) {
        int info = reader.readU8();
        int numRecords = info & 0x0f;
        add(reader.offset() - 1, 1, SwfField.Kind.U8, "gradientInfo",
            "SpreadMode, InterpolationMode, and " + numRecords + " records");
        for (int i = 0; i < numRecords; i++) {
            u8("ratio", null);
            color("color", alpha);
        }
        if (focal) {
            u16("focalPoint", "8.8 fixed-point");
        }
    }

    private void walkText(boolean alpha) {
        u16("characterId", null);
        rect("textBounds");
        matrix("textMatrix");
        int glyphBits = reader.readU8();
        add(reader.offset() - 1, 1, SwfField.Kind.U8, "glyphBits", "bit width of glyph indices");
        int advanceBits = reader.readU8();
        add(reader.offset() - 1, 1, SwfField.Kind.U8, "advanceBits", "bit width of advances");
        while (reader.offset() < end) {
            int flags = reader.readU8();
            if (flags == 0) {
                add(reader.offset() - 1, 1, SwfField.Kind.U8, "endOfRecords", null);
                break;
            }
            boolean hasFont = (flags & 0x08) != 0;
            boolean hasColor = (flags & 0x04) != 0;
            boolean hasYOffset = (flags & 0x02) != 0;
            boolean hasXOffset = (flags & 0x01) != 0;
            add(reader.offset() - 1, 1, SwfField.Kind.U8, "textRecordFlags",
                "style-change record");
            if (hasFont) {
                u16("fontId", null);
            }
            if (hasColor) {
                color("textColor", alpha);
            }
            if (hasXOffset) {
                s16("xOffset", "twips");
            }
            if (hasYOffset) {
                s16("yOffset", "twips");
            }
            if (hasFont) {
                u16("textHeight", "twips");
            }
            int glyphCount = reader.readU8();
            add(reader.offset() - 1, 1, SwfField.Kind.U8, "glyphCount", null);
            int glyphStart = reader.offset();
            reader.readUnsigned(glyphCount * (glyphBits + advanceBits));
            reader.align();
            int glyphLen = reader.offset() - glyphStart;
            if (glyphLen > 0) {
                add(glyphStart, glyphLen, SwfField.Kind.BYTES, "glyphEntries",
                    glyphCount + " GLYPHENTRYs (bit-packed)");
            }
        }
    }

    private void walkEditText() {
        u16("characterId", null);
        rect("bounds");
        int flagStart = reader.offset();
        int hasText = bit();
        int wordWrap = bit();
        int multiline = bit();
        int password = bit();
        int readOnly = bit();
        int hasTextColor = bit();
        int hasMaxLength = bit();
        int hasFont = bit();
        int hasFontClass = bit();
        int autoSize = bit();
        int hasLayout = bit();
        int noSelect = bit();
        int border = bit();
        int wasStatic = bit();
        int html = bit();
        int useOutlines = bit();
        reader.align();
        List<String> on = new ArrayList<>();
        addFlag(on, hasText, "HasText");
        addFlag(on, wordWrap, "WordWrap");
        addFlag(on, multiline, "Multiline");
        addFlag(on, password, "Password");
        addFlag(on, readOnly, "ReadOnly");
        addFlag(on, autoSize, "AutoSize");
        addFlag(on, noSelect, "NoSelect");
        addFlag(on, border, "Border");
        addFlag(on, wasStatic, "WasStatic");
        addFlag(on, html, "HTML");
        addFlag(on, useOutlines, "UseOutlines");
        add(flagStart, 2, SwfField.Kind.BYTES, "flags",
            on.isEmpty() ? "no flags set" : String.join(", ", on));
        if (hasFont == 1) {
            u16("fontId", null);
        }
        if (hasFontClass == 1) {
            stringz("fontClass");
        }
        if (hasFont == 1) {
            u16("fontHeight", "twips");
        }
        if (hasTextColor == 1) {
            rgba("textColor");
        }
        if (hasMaxLength == 1) {
            u16("maxLength", null);
        }
        if (hasLayout == 1) {
            u8("align", "0=left, 1=right, 2=center, 3=justify");
            u16("leftMargin", "twips");
            u16("rightMargin", "twips");
            u16("indent", "twips");
            s16("leading", "twips");
        }
        stringz("variableName");
        if (hasText == 1) {
            stringz("initialText");
        }
    }

    private void walkDefineFont() {
        u16("fontId", null);
        int tableStart = reader.offset();
        int first = reader.readU16();
        int numGlyphs = first / 2;
        if (numGlyphs < 1) {
            throw new IllegalStateException("empty DefineFont offset table");
        }
        long[] offsets = new long[numGlyphs];
        offsets[0] = first;
        for (int i = 1; i < numGlyphs; i++) {
            offsets[i] = reader.readU16();
        }
        add(tableStart, numGlyphs * 2, SwfField.Kind.BYTES, "offsetTable",
            numGlyphs + " glyph offsets (UI16)");
        emitGlyphs(tableStart, offsets, (int) end);
    }

    private void walkDefineFont2() {
        u16("fontId", null);
        int flags = reader.readU8();
        add(reader.offset() - 1, 1, SwfField.Kind.U8, "flags",
            "HasLayout, ShiftJIS, SmallText, ANSI, WideOffsets, WideCodes, Italic, Bold");
        boolean hasLayout = (flags & 0x80) != 0;
        boolean wideOffsets = (flags & 0x08) != 0;
        boolean wideCodes = (flags & 0x04) != 0;
        u8("languageCode", null);
        int nameLen = reader.readU8();
        add(reader.offset() - 1, 1, SwfField.Kind.U8, "fontNameLen", null);
        if (nameLen > 0) {
            string("fontName", nameLen);
        }
        int numGlyphs = reader.readU16();
        add(reader.offset() - 2, 2, SwfField.Kind.U16, "numGlyphs", null);
        int entryWidth = wideOffsets ? 4 : 2;
        int tableStart = reader.offset();
        long[] offsets = new long[numGlyphs];
        for (int i = 0; i < numGlyphs; i++) {
            offsets[i] = entryWidth == 4 ? reader.readU32() : reader.readU16();
        }
        long codeTableOffset = entryWidth == 4 ? reader.readU32() : reader.readU16();
        add(tableStart, (numGlyphs + 1) * entryWidth, SwfField.Kind.BYTES, "offsetTable",
            "glyph offset table and code table offset");
        int codeTableStart = tableStart + (int) codeTableOffset;
        if (codeTableStart < reader.offset() || codeTableStart > end) {
            throw new IllegalStateException("bad code table offset");
        }
        emitGlyphs(tableStart, offsets, codeTableStart);
        int codeWidth = wideCodes ? 2 : 1;
        for (int i = 0; i < numGlyphs; i++) {
            int code = codeWidth == 2 ? reader.readU16() : reader.readU8();
            add(reader.offset() - codeWidth, codeWidth, codeWidth == 2 ? SwfField.Kind.U16
                : SwfField.Kind.U8, "code" + i, charNote(code));
        }
        if (hasLayout) {
            fontLayout(numGlyphs, wideCodes);
        }
    }

    /** Splits the glyph SHAPE stream into one span per glyph, using the offset table. */
    private void emitGlyphs(int tableStart, long[] offsets, int limit) {
        int n = offsets.length;
        for (int i = 0; i < n; i++) {
            int glyphStart = tableStart + (int) offsets[i];
            int glyphEnd = i < n - 1 ? tableStart + (int) offsets[i + 1] : limit;
            if (glyphStart < tableStart || glyphEnd > limit || glyphEnd < glyphStart) {
                throw new IllegalStateException("bad glyph offset");
            }
            if (glyphEnd > glyphStart) {
                add(glyphStart, glyphEnd - glyphStart, SwfField.Kind.BYTES, "glyph" + i,
                    "glyph SHAPE (bit-packed)");
            }
        }
        int cur = reader.offset();
        if (limit < cur) {
            throw new IllegalStateException("glyph table underflow");
        }
        reader.skip(limit - cur);
    }

    private void fontLayout(int numGlyphs, boolean wideCodes) {
        u16("fontAscent", null);
        u16("fontDescent", null);
        s16("fontLeading", null);
        for (int i = 0; i < numGlyphs; i++) {
            s16("advance" + i, "twips");
        }
        for (int i = 0; i < numGlyphs; i++) {
            rect("bounds" + i);
        }
        int kerningCount = reader.readU16();
        add(reader.offset() - 2, 2, SwfField.Kind.U16, "kerningCount", null);
        for (int i = 0; i < kerningCount; i++) {
            if (wideCodes) {
                u16("kernLeft" + i, null);
                u16("kernRight" + i, null);
            }
            else {
                u8("kernLeft" + i, null);
                u8("kernRight" + i, null);
            }
            s16("kernAdjust" + i, "twips");
        }
    }

    private static String charNote(int code) {
        String hex = String.format("U+%04X", code);
        return code >= 0x20 && code < 0x7f ? "'" + (char) code + "' (" + hex + ")" : hex;
    }

    private void walkDefineFont4() {
        u16("fontId", null);
        u8("flags", "bit 0 = HasFontData, bit 1 = Italic, bit 2 = Bold");
        stringz("fontName");
        blob("fontData", "embedded OpenType (CFF) font data");
    }

    private void walkSoundStreamHead() {
        u8("playbackFlags", "playback rate, size, and channel bits");
        int streamFlags = reader.readU8();
        add(reader.offset() - 1, 1, SwfField.Kind.U8, "streamFlags",
            "compression, rate, size, and channel bits");
        u16("streamSampleCount", "samples per SoundStreamBlock");
        int compression = (streamFlags >> 4) & 0x0f;
        if (compression == 2) {
            s16("latencySeek", "MP3 encoder delay, in samples");
        }
    }

    private void walkSoundStreamBlock() {
        if (streamSoundFormat == 2) {
            // MP3STREAMSOUNDDATA: sample count and seek, then a slice of MP3 frames.
            u16("sampleCount", "samples in this block");
            s16("seekSamples", "encoder delay / seek offset, in samples");
            blob("mp3Frames", "MPEG Layer III frames for this frame's audio");
        }
        else {
            String note = streamSoundFormat < 0 ? "streaming audio (see the SoundStreamHead)"
                    : soundFormatName(streamSoundFormat) + " streaming audio";
            blob("streamSoundData", note);
        }
    }

    private void walkFrameLabel() {
        stringz("name");
        if (reader.offset() < end) {
            u8("namedAnchor", "non-zero marks a named anchor (SWF 6+)");
        }
    }

    private void walkSound() {
        u16("soundId", null);
        int flags = reader.readU8();
        int format = (flags >> 4) & 0x0f;
        int rate = (flags >> 2) & 0x03;
        int size = (flags >> 1) & 0x01;
        int type = flags & 0x01;
        add(reader.offset() - 1, 1, SwfField.Kind.U8, "soundFlags", soundFormatName(format) + ", "
            + soundRateHz(rate) + " Hz, " + (size == 1 ? "16-bit" : "8-bit") + ", "
            + (type == 1 ? "stereo" : "mono"));
        u32("sampleCount", null);
        if (format == 2) {
            // MP3SOUNDDATA: a SeekSamples prefix, then a plain MPEG Layer III stream.
            s16("seekSamples", "encoder delay / seek offset, in samples (not part of the MP3)");
            blob("mp3Frames", "MPEG Layer III frames, each with its own frame header");
        }
        else {
            blob("soundData", soundFormatName(format) + " audio data");
        }
    }

    private void walkBitsJpeg3(boolean jpeg4) {
        u16("characterId", null);
        int alphaOffset = (int) reader.readU32();
        add(reader.offset() - 4, 4, SwfField.Kind.U32, "alphaDataOffset",
            "bytes of image data before the alpha channel");
        if (jpeg4) {
            u16("deblockParam", "8.8 fixed-point");
        }
        int imageStart = reader.offset();
        if (imageStart + alphaOffset > end) {
            throw new IllegalStateException("bad alpha data offset");
        }
        if (alphaOffset > 0) {
            add(imageStart, alphaOffset, SwfField.Kind.BYTES, "imageData",
                "JPEG, PNG, or GIF image data");
        }
        reader.skip(alphaOffset);
        blob("alphaData", "zlib-compressed alpha channel");
    }

    private void walkBitsLossless(boolean version2) {
        u16("characterId", null);
        int format = reader.readU8();
        add(reader.offset() - 1, 1, SwfField.Kind.U8, "bitmapFormat", losslessFormatName(format,
            version2));
        u16("bitmapWidth", "pixels");
        u16("bitmapHeight", "pixels");
        if (format == 3) {
            u8("colorTableSize", "palette entries minus one");
        }
        blob("zlibBitmapData", "zlib-compressed " + losslessFormatName(format, version2));
    }

    private void walkVideoStream() {
        u16("characterId", null);
        u16("numFrames", null);
        u16("width", "pixels");
        u16("height", "pixels");
        u8("flags", "deblocking and smoothing bits");
        int codec = reader.readU8();
        add(reader.offset() - 1, 1, SwfField.Kind.U8, "codecId", videoCodecName(codec));
    }

    private static String soundFormatName(int format) {
        switch (format) {
            case 0:
                return "uncompressed PCM (native-endian)";
            case 1:
                return "ADPCM";
            case 2:
                return "MP3";
            case 3:
                return "uncompressed PCM (little-endian)";
            case 4:
                return "Nellymoser 16 kHz";
            case 5:
                return "Nellymoser 8 kHz";
            case 6:
                return "Nellymoser";
            case 11:
                return "Speex";
            default:
                return "sound format " + format;
        }
    }

    private static int soundRateHz(int rate) {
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

    private static String losslessFormatName(int format, boolean version2) {
        switch (format) {
            case 3:
                return version2 ? "8-bit palette bitmap (RGBA)" : "8-bit palette bitmap";
            case 4:
                return "15-bit bitmap";
            case 5:
                return version2 ? "32-bit bitmap (RGBA)" : "24-bit bitmap";
            default:
                return "bitmap format " + format;
        }
    }

    private static String videoCodecName(int codec) {
        switch (codec) {
            case 2:
                return "Sorenson H.263";
            case 3:
                return "Screen video";
            case 4:
                return "VP6";
            case 5:
                return "VP6 with alpha";
            case 6:
                return "Screen video v2";
            default:
                return "codec " + codec;
        }
    }

    private void walkButtonSound() {
        u16("buttonId", null);
        String[] states =
            { "overUpToIdle", "idleToOverUp", "overUpToOverDown", "overDownToOverUp" };
        for (String state : states) {
            int soundChar = reader.readU16();
            add(reader.offset() - 2, 2, SwfField.Kind.U16, state + "SoundChar", null);
            if (soundChar != 0) {
                soundInfo();
            }
        }
    }

    private void walkFontInfo(boolean version2) {
        u16("fontId", null);
        int nameLen = reader.readU8();
        add(reader.offset() - 1, 1, SwfField.Kind.U8, "fontNameLen", null);
        if (nameLen > 0) {
            string("fontName", nameLen);
        }
        u8("flags", "SmallText, ShiftJIS, ANSI, Italic, Bold, WideCodes");
        if (version2) {
            u8("languageCode", null);
        }
        blob("codeTable", "glyph-to-character code table");
    }

    private void walkProductInfo() {
        u32("productId", null);
        u32("edition", null);
        u8("majorVersion", null);
        u8("minorVersion", null);
        u32("buildLow", null);
        u32("buildHigh", null);
        blob("compilationDate", "milliseconds since the Unix epoch (64-bit)");
    }

    private void walkAssetList() {
        int count = reader.readU16();
        add(reader.offset() - 2, 2, SwfField.Kind.U16, "count", null);
        for (int i = 0; i < count; i++) {
            u16("tag", "character id");
            stringz("name");
        }
    }

    private void walkSceneAndFrameLabelData() {
        long sceneCount = readEncoded("sceneCount");
        for (long i = 0; i < sceneCount; i++) {
            encU32("sceneOffset", "frame offset");
            stringz("sceneName");
        }
        long labelCount = readEncoded("frameLabelCount");
        for (long i = 0; i < labelCount; i++) {
            encU32("frameNum", null);
            stringz("frameLabel");
        }
    }

    private long readEncoded(String name) {
        int at = reader.offset();
        long value = reader.readEncodedU32();
        add(at, reader.offset() - at, SwfField.Kind.BYTES, name, "EncodedU32 = " + value);
        return value;
    }

    private void walkMorphShape(int code) {
        boolean v2 = code == SwfTagTypes.DEFINE_MORPH_SHAPE2;
        u16("characterId", null);
        rect("startBounds");
        rect("endBounds");
        if (v2) {
            rect("startEdgeBounds");
            rect("endEdgeBounds");
            u8("flags", "UsesNonScalingStrokes, UsesScalingStrokes");
        }
        int offsetAt = reader.offset();
        long offset = reader.readU32();
        add(offsetAt, 4, SwfField.Kind.U32, "offset", "bytes from here to EndEdges");
        int afterOffset = reader.offset();
        morphFillStyles();
        morphLineStyles(v2);
        int endEdgesStart = afterOffset + (int) offset;
        int startEdgesStart = reader.offset();
        if (endEdgesStart < startEdgesStart || endEdgesStart > end) {
            throw new IllegalStateException("bad morph EndEdges offset");
        }
        if (endEdgesStart > startEdgesStart) {
            add(startEdgesStart, endEdgesStart - startEdgesStart, SwfField.Kind.BYTES,
                "startEdges", "SHAPE (bit-packed)");
        }
        reader.skip(endEdgesStart - startEdgesStart);
        if (end > endEdgesStart) {
            add(endEdgesStart, (int) end - endEdgesStart, SwfField.Kind.BYTES, "endEdges",
                "SHAPE (bit-packed)");
        }
    }

    private void morphFillStyles() {
        int count = styleCount("fillStyleCount", true);
        for (int i = 0; i < count; i++) {
            morphFillStyle();
        }
    }

    private void morphFillStyle() {
        int type = reader.readU8();
        add(reader.offset() - 1, 1, SwfField.Kind.U8, "fillStyleType", fillTypeName(type));
        if (type == 0x00) {
            rgba("startColor");
            rgba("endColor");
        }
        else if (type == 0x10 || type == 0x12 || type == 0x13) {
            matrix("startMatrix");
            matrix("endMatrix");
            morphGradient();
        }
        else {
            u16("bitmapId", null);
            matrix("startMatrix");
            matrix("endMatrix");
        }
    }

    private void morphGradient() {
        int n = reader.readU8();
        add(reader.offset() - 1, 1, SwfField.Kind.U8, "numGradients", null);
        for (int i = 0; i < n; i++) {
            u8("startRatio", null);
            rgba("startColor");
            u8("endRatio", null);
            rgba("endColor");
        }
    }

    private void morphLineStyles(boolean v2) {
        int count = styleCount("lineStyleCount", true);
        for (int i = 0; i < count; i++) {
            if (v2) {
                morphLineStyle2();
            }
            else {
                u16("startWidth", "twips");
                u16("endWidth", "twips");
                rgba("startColor");
                rgba("endColor");
            }
        }
    }

    private void morphLineStyle2() {
        u16("startWidth", "twips");
        u16("endWidth", "twips");
        int flagsAt = reader.offset();
        reader.readUnsigned(2); // StartCapStyle
        int join = (int) reader.readUnsigned(2);
        int hasFill = (int) reader.readUnsigned(1);
        reader.readUnsigned(3); // NoHScale, NoVScale, PixelHinting
        reader.readUnsigned(5); // reserved
        reader.readUnsigned(1); // NoClose
        reader.readUnsigned(2); // EndCapStyle
        reader.align();
        add(flagsAt, 2, SwfField.Kind.BYTES, "lineStyleFlags", "caps, join, and scaling options");
        if (join == 2) {
            u16("miterLimitFactor", "8.8 fixed-point");
        }
        if (hasFill == 1) {
            morphFillStyle();
        }
        else {
            rgba("startColor");
            rgba("endColor");
        }
    }

    private void walkButton() {
        u16("buttonId", null);
        buttonRecords(false);
        if (reader.offset() < end) {
            blob("actions", "button ACTIONs (AVM1 byte code)");
        }
    }

    private void walkButton2() {
        u16("buttonId", null);
        u8("flags", "bit 0 = TrackAsMenu");
        u16("actionOffset", "offset to the first BUTTONCONDACTION, 0 if none");
        buttonRecords(true);
        while (reader.offset() < end) {
            buttonCondAction();
        }
    }

    private void buttonRecords(boolean version2) {
        while (reader.offset() < end) {
            int flags = reader.readU8();
            if (flags == 0) {
                add(reader.offset() - 1, 1, SwfField.Kind.U8, "endOfCharacters", null);
                break;
            }
            boolean hasBlend = version2 && (flags & 0x20) != 0;
            boolean hasFilter = version2 && (flags & 0x10) != 0;
            add(reader.offset() - 1, 1, SwfField.Kind.U8, "buttonRecordFlags",
                "hitTest, down, over, and up state bits");
            u16("characterId", null);
            u16("placeDepth", null);
            matrix("placeMatrix");
            if (version2) {
                cxform("colorTransform", true);
                if (hasFilter) {
                    filterList();
                }
                if (hasBlend) {
                    u8("blendMode", null);
                }
            }
        }
    }

    private void buttonCondAction() {
        int sizeAt = reader.offset();
        int size = reader.readU16();
        add(sizeAt, 2, SwfField.Kind.U16, "condActionSize", "offset to next, 0 if last");
        u16("condition", "key code and mouse or button transition flags");
        int start = reader.offset();
        int stop = size == 0 ? (int) end : sizeAt + size;
        if (stop > end) {
            stop = (int) end;
        }
        if (stop < start) {
            throw new IllegalStateException("bad BUTTONCONDACTION size");
        }
        if (stop > start) {
            add(start, stop - start, SwfField.Kind.BYTES, "actions", "AVM1 ACTIONs");
        }
        reader.skip(stop - start);
    }

    private void walkPlaceObject() {
        u16("characterId", null);
        u16("depth", null);
        matrix("matrix");
        if (reader.offset() < end) {
            cxform("colorTransform", false);
        }
    }

    private void walkPlaceObject3() {
        int flagStart = reader.offset();
        int hasClipActions = bit();
        int hasClipDepth = bit();
        int hasName = bit();
        int hasRatio = bit();
        int hasColorTransform = bit();
        int hasMatrix = bit();
        int hasCharacter = bit();
        int move = bit();
        bit(); // reserved
        int opaqueBackground = bit();
        int hasVisible = bit();
        int hasImage = bit();
        int hasClassName = bit();
        int hasCacheAsBitmap = bit();
        int hasBlendMode = bit();
        int hasFilterList = bit();
        reader.align();
        List<String> on = new ArrayList<>();
        addFlag(on, move, "Move");
        addFlag(on, hasCharacter, "HasCharacter");
        addFlag(on, hasMatrix, "HasMatrix");
        addFlag(on, hasColorTransform, "HasColorTransform");
        addFlag(on, hasRatio, "HasRatio");
        addFlag(on, hasName, "HasName");
        addFlag(on, hasClipDepth, "HasClipDepth");
        addFlag(on, hasFilterList, "HasFilterList");
        addFlag(on, hasBlendMode, "HasBlendMode");
        addFlag(on, hasCacheAsBitmap, "HasCacheAsBitmap");
        addFlag(on, hasVisible, "HasVisible");
        addFlag(on, opaqueBackground, "OpaqueBackground");
        addFlag(on, hasImage, "HasImage");
        addFlag(on, hasClassName, "HasClassName");
        addFlag(on, hasClipActions, "HasClipActions");
        add(flagStart, 2, SwfField.Kind.BYTES, "flags",
            on.isEmpty() ? "no flags set" : String.join(", ", on));
        u16("depth", null);
        if (hasClassName == 1 || (hasImage == 1 && hasCharacter == 1)) {
            stringz("className");
        }
        if (hasCharacter == 1) {
            u16("characterId", null);
        }
        if (hasMatrix == 1) {
            matrix("matrix");
        }
        if (hasColorTransform == 1) {
            cxform("colorTransform", true);
        }
        if (hasRatio == 1) {
            u16("ratio", null);
        }
        if (hasName == 1) {
            stringz("name");
        }
        if (hasClipDepth == 1) {
            u16("clipDepth", null);
        }
        if (hasFilterList == 1) {
            filterList();
        }
        if (hasBlendMode == 1) {
            u8("blendMode", "1=normal, 3=multiply, 8=screen, 9=lighten, and so on");
        }
        if (hasCacheAsBitmap == 1) {
            u8("bitmapCache", null);
        }
        if (hasVisible == 1) {
            u8("visible", null);
            rgba("backgroundColor");
        }
        if (hasClipActions == 1) {
            blob("clipActions", "CLIPACTIONS: event handlers");
        }
    }

    private void filterList() {
        int count = reader.readU8();
        add(reader.offset() - 1, 1, SwfField.Kind.U8, "numberOfFilters", null);
        for (int i = 0; i < count; i++) {
            filter();
        }
    }

    private void filter() {
        int id = reader.readU8();
        add(reader.offset() - 1, 1, SwfField.Kind.U8, "filterId", filterName(id));
        int start = reader.offset();
        switch (id) {
            case 0: // drop shadow
                reader.skip(23);
                break;
            case 1: // blur
                reader.skip(9);
                break;
            case 2: // glow
                reader.skip(15);
                break;
            case 3: // bevel
                reader.skip(27);
                break;
            case 4: // gradient glow
            case 7: { // gradient bevel
                int n = reader.readU8();
                reader.skip(n * 5 + 19);
                break;
            }
            case 5: { // convolution
                int mx = reader.readU8();
                int my = reader.readU8();
                reader.skip(8 + 4 * mx * my + 5);
                break;
            }
            case 6: // colour matrix
                reader.skip(80);
                break;
            default:
                throw new IllegalStateException("unknown filter id " + id);
        }
        add(start, reader.offset() - start, SwfField.Kind.BYTES, "filterParams", filterName(id));
    }

    private static String filterName(int id) {
        switch (id) {
            case 0:
                return "DropShadowFilter";
            case 1:
                return "BlurFilter";
            case 2:
                return "GlowFilter";
            case 3:
                return "BevelFilter";
            case 4:
                return "GradientGlowFilter";
            case 5:
                return "ConvolutionFilter";
            case 6:
                return "ColorMatrixFilter";
            case 7:
                return "GradientBevelFilter";
            default:
                return "filter " + id;
        }
    }

    private void walkPlaceObject2() {
        int flagStart = reader.offset();
        int hasClipActions = bit();
        int hasClipDepth = bit();
        int hasName = bit();
        int hasRatio = bit();
        int hasColorTransform = bit();
        int hasMatrix = bit();
        int hasCharacter = bit();
        int move = bit();
        reader.align();
        List<String> on = new ArrayList<>();
        addFlag(on, move, "Move");
        addFlag(on, hasCharacter, "HasCharacter");
        addFlag(on, hasMatrix, "HasMatrix");
        addFlag(on, hasColorTransform, "HasColorTransform");
        addFlag(on, hasRatio, "HasRatio");
        addFlag(on, hasName, "HasName");
        addFlag(on, hasClipDepth, "HasClipDepth");
        addFlag(on, hasClipActions, "HasClipActions");
        add(flagStart, 1, SwfField.Kind.BYTES, "flags",
            on.isEmpty() ? "no flags set" : String.join(", ", on));
        u16("depth", null);
        if (hasCharacter == 1) {
            u16("characterId", null);
        }
        if (hasMatrix == 1) {
            matrix("matrix");
        }
        if (hasColorTransform == 1) {
            cxform("colorTransform", true);
        }
        if (hasRatio == 1) {
            u16("ratio", null);
        }
        if (hasName == 1) {
            stringz("name");
        }
        if (hasClipDepth == 1) {
            u16("clipDepth", null);
        }
        if (hasClipActions == 1) {
            blob("clipActions", "CLIPACTIONS: event handlers");
        }
    }

    // Field emitters ------------------------------------------------------------------------

    private void u8(String name, String note) {
        long at = reader.offset();
        reader.readU8();
        add(at, 1, SwfField.Kind.U8, name, note);
    }

    private void u16(String name, String note) {
        long at = reader.offset();
        reader.readU16();
        add(at, 2, SwfField.Kind.U16, name, note);
    }

    private void s16(String name, String note) {
        long at = reader.offset();
        reader.readU16();
        add(at, 2, SwfField.Kind.S16, name, note);
    }

    private void u32(String name, String note) {
        long at = reader.offset();
        reader.readU32();
        add(at, 4, SwfField.Kind.U32, name, note);
    }

    private void f32(String name, String note) {
        long at = reader.offset();
        reader.skip(4);
        add(at, 4, SwfField.Kind.BYTES, name, note == null ? "IEEE 754 float" : note);
    }

    private void encU32(String name, String note) {
        int at = reader.offset();
        reader.readEncodedU32();
        add(at, reader.offset() - at, SwfField.Kind.BYTES, name,
            note == null ? "EncodedU32" : note);
    }

    private void soundInfo() {
        int flags = reader.readU8();
        add(reader.offset() - 1, 1, SwfField.Kind.U8, "soundInfoFlags",
            "SyncStop, SyncNoMultiple, HasEnvelope, HasLoops, HasOutPoint, HasInPoint");
        if ((flags & 0x01) != 0) {
            u32("inPoint", "samples");
        }
        if ((flags & 0x02) != 0) {
            u32("outPoint", "samples");
        }
        if ((flags & 0x04) != 0) {
            u16("loopCount", null);
        }
        if ((flags & 0x08) != 0) {
            int points = reader.readU8();
            add(reader.offset() - 1, 1, SwfField.Kind.U8, "envPointCount", null);
            for (int i = 0; i < points; i++) {
                u32("pos44", "sample position at 44.1 kHz");
                u16("leftLevel", null);
                u16("rightLevel", null);
            }
        }
    }

    private void rgba(String name) {
        long at = reader.offset();
        reader.skip(4);
        add(at, 4, SwfField.Kind.RGBA, name, null);
    }

    private void color(String name, boolean alpha) {
        if (alpha) {
            rgba(name);
        }
        else {
            long at = reader.offset();
            reader.skip(3);
            add(at, 3, SwfField.Kind.RGB, name, null);
        }
    }

    private static String fillTypeName(int type) {
        switch (type) {
            case 0x00:
                return "solid";
            case 0x10:
                return "linear gradient";
            case 0x12:
                return "radial gradient";
            case 0x13:
                return "focal radial gradient";
            case 0x40:
                return "repeating bitmap";
            case 0x41:
                return "clipped bitmap";
            case 0x42:
                return "non-smoothed repeating bitmap";
            case 0x43:
                return "non-smoothed clipped bitmap";
            default:
                return "unknown type 0x" + Integer.toHexString(type);
        }
    }

    private void stringz(String name) {
        long at = reader.offset();
        int len = reader.readStringZ();
        add(at, len, SwfField.Kind.STRINGZ, name, null);
    }

    private void string(String name, int len) {
        long at = reader.offset();
        reader.skip(len);
        add(at, len, SwfField.Kind.STRING, name, null);
    }

    private void rect(String name) {
        int at = reader.offset();
        SwfRect r = SwfRect.parse(image, at);
        reader.skip(r.byteSize);
        add(at, r.byteSize, SwfField.Kind.BYTES, name, "RECT " + r + " (twips " + r.xMin + ","
            + r.yMin + " to " + r.xMax + "," + r.yMax + ")");
    }

    private void matrix(String name) {
        int at = reader.offset();
        if (reader.readUnsigned(1) == 1) { // HasScale
            int n = (int) reader.readUnsigned(5);
            reader.readSigned(n);
            reader.readSigned(n);
        }
        if (reader.readUnsigned(1) == 1) { // HasRotate
            int n = (int) reader.readUnsigned(5);
            reader.readSigned(n);
            reader.readSigned(n);
        }
        int nt = (int) reader.readUnsigned(5);
        reader.readSigned(nt);
        reader.readSigned(nt);
        reader.align();
        add(at, reader.offset() - at, SwfField.Kind.BYTES, name,
            "MATRIX (scale, rotate, and translate)");
    }

    private void cxform(String name, boolean withAlpha) {
        int at = reader.offset();
        int hasAdd = (int) reader.readUnsigned(1);
        int hasMult = (int) reader.readUnsigned(1);
        int nbits = (int) reader.readUnsigned(4);
        int terms = withAlpha ? 4 : 3;
        if (hasMult == 1) {
            for (int i = 0; i < terms; i++) {
                reader.readSigned(nbits);
            }
        }
        if (hasAdd == 1) {
            for (int i = 0; i < terms; i++) {
                reader.readSigned(nbits);
            }
        }
        reader.align();
        add(at, reader.offset() - at, SwfField.Kind.BYTES, name,
            withAlpha ? "CXFORMWITHALPHA" : "CXFORM");
    }

    private int bit() {
        return (int) reader.readUnsigned(1);
    }

    private void blob(String name, String note) {
        int at = reader.offset();
        int len = (int) (end - at);
        if (len > 0) {
            add(at, len, SwfField.Kind.BYTES, name, note);
        }
    }

    private void add(long offset, int length, SwfField.Kind kind, String name, String note) {
        fields.add(new SwfField(offset, length, kind, name, note));
    }

    private static void addFlag(List<String> on, int set, String name) {
        if (set == 1) {
            on.add(name);
        }
    }
}
