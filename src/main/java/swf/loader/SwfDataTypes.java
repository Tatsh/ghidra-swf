package swf.loader;

import java.util.HashMap;
import java.util.Map;

import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.UnsignedIntegerDataType;
import ghidra.program.model.data.UnsignedShortDataType;

/**
 * Builds and caches the Flash-specific data types the loader applies to typed
 * asset tags. Every type lives under the {@code /SWF} category so it is grouped
 * beneath the SWF file in Ghidra's Data Type Manager.
 */
final class SwfDataTypes {

    static final CategoryPath CATEGORY = new CategoryPath("/SWF");

    private final Map<Integer, DataType> cache = new HashMap<>();

    /**
     * Returns the RECORDHEADER structure for a tag: a UI16 packing the tag code
     * (upper 10 bits) and length (lower 6 bits), followed by a UI32 length when
     * the tag uses the six-byte long form.
     */
    DataType tagHeader(boolean longForm) {
        int key = longForm ? -6 : -2;
        if (cache.containsKey(key)) {
            return cache.get(key);
        }
        DataType type = longForm
            ? struct("SWF_TagHeaderLong", s -> {
                s.add(u16(), "tagCodeAndLength", "(code << 6) | 0x3F; length is in the next field");
                s.add(u32(), "length", "payload length in bytes");
            })
            : struct("SWF_TagHeader", s -> {
                s.add(u16(), "tagCodeAndLength", "(code << 6) | length");
            });
        cache.put(key, type);
        return type;
    }

    /** Returns the header structure for a character-defining tag, or {@code null}. */
    DataType headerFor(int tagCode) {
        if (cache.containsKey(tagCode)) {
            return cache.get(tagCode);
        }
        DataType type = build(tagCode);
        cache.put(tagCode, type);
        return type;
    }

    private DataType build(int tagCode) {
        switch (tagCode) {
            case swf.format.SwfTagTypes.DEFINE_SOUND:
                return struct("SWF_DefineSound", s -> {
                    s.add(u16(), "soundId", null);
                    s.add(ByteDataType.dataType, "flags",
                        "format<<4 | rate<<2 | sampleSize<<1 | type");
                    s.add(u32(), "sampleCount", null);
                });
            case swf.format.SwfTagTypes.DEFINE_BINARY_DATA:
                return struct("SWF_DefineBinaryData", s -> {
                    s.add(u16(), "tag", "character id");
                    s.add(u32(), "reserved", "must be zero");
                });
            case swf.format.SwfTagTypes.DEFINE_BITS_LOSSLESS:
            case swf.format.SwfTagTypes.DEFINE_BITS_LOSSLESS2:
                return struct("SWF_DefineBitsLossless", s -> {
                    s.add(u16(), "characterId", null);
                    s.add(ByteDataType.dataType, "bitmapFormat", "3=8-bit, 4=15-bit, 5=24/32-bit");
                    s.add(u16(), "bitmapWidth", null);
                    s.add(u16(), "bitmapHeight", null);
                });
            case swf.format.SwfTagTypes.DEFINE_BITS_JPEG3:
                return struct("SWF_DefineBitsJPEG3", s -> {
                    s.add(u16(), "characterId", null);
                    s.add(u32(), "alphaDataOffset", "bytes of JPEG data before the alpha channel");
                });
            case swf.format.SwfTagTypes.DEFINE_BITS_JPEG4:
                return struct("SWF_DefineBitsJPEG4", s -> {
                    s.add(u16(), "characterId", null);
                    s.add(u32(), "alphaDataOffset", null);
                    s.add(u16(), "deblockParam", null);
                });
            case swf.format.SwfTagTypes.DEFINE_VIDEO_STREAM:
                return struct("SWF_DefineVideoStream", s -> {
                    s.add(u16(), "characterId", null);
                    s.add(u16(), "numFrames", null);
                    s.add(u16(), "width", null);
                    s.add(u16(), "height", null);
                    s.add(ByteDataType.dataType, "flags", "deblocking and smoothing bits");
                    s.add(ByteDataType.dataType, "codecId",
                        "2=H.263, 3=screen, 4=VP6, 5=VP6-alpha");
                });
            case swf.format.SwfTagTypes.DEFINE_SPRITE:
                return struct("SWF_DefineSprite", s -> {
                    s.add(u16(), "spriteId", null);
                    s.add(u16(), "frameCount", null);
                });
            case swf.format.SwfTagTypes.DEFINE_SHAPE:
            case swf.format.SwfTagTypes.DEFINE_SHAPE2:
            case swf.format.SwfTagTypes.DEFINE_SHAPE3:
            case swf.format.SwfTagTypes.DEFINE_SHAPE4:
                return struct("SWF_DefineShape", s -> {
                    s.add(u16(), "shapeId", "a bit-packed RECT bounds and shape records follow");
                });
            case swf.format.SwfTagTypes.DEFINE_BUTTON:
            case swf.format.SwfTagTypes.DEFINE_BUTTON2:
                return struct("SWF_DefineButton", s -> {
                    s.add(u16(), "buttonId", "button records and actions follow");
                });
            case swf.format.SwfTagTypes.DEFINE_TEXT:
            case swf.format.SwfTagTypes.DEFINE_TEXT2:
                return struct("SWF_DefineText", s -> {
                    s.add(u16(), "characterId",
                        "a bit-packed RECT bounds, matrix, and text records follow");
                });
            case swf.format.SwfTagTypes.DEFINE_EDIT_TEXT:
                return struct("SWF_DefineEditText", s -> {
                    s.add(u16(), "characterId", "a bit-packed RECT bounds and field flags follow");
                });
            case swf.format.SwfTagTypes.DEFINE_FONT:
            case swf.format.SwfTagTypes.DEFINE_FONT2:
            case swf.format.SwfTagTypes.DEFINE_FONT3:
            case swf.format.SwfTagTypes.DEFINE_FONT4:
                return struct("SWF_DefineFont", s -> {
                    s.add(u16(), "fontId", "glyph offset table and font data follow");
                });
            case swf.format.SwfTagTypes.FILE_ATTRIBUTES:
                return struct("SWF_FileAttributes", s -> {
                    s.add(u32(), "flags",
                        "UseDirectBlit, UseGPU, HasMetadata, ActionScript3, UseNetwork bits");
                });
            case swf.format.SwfTagTypes.SET_BACKGROUND_COLOR:
                return struct("SWF_SetBackgroundColor", s -> {
                    s.add(ByteDataType.dataType, "red", null);
                    s.add(ByteDataType.dataType, "green", null);
                    s.add(ByteDataType.dataType, "blue", null);
                });
            case swf.format.SwfTagTypes.SCRIPT_LIMITS:
                return struct("SWF_ScriptLimits", s -> {
                    s.add(u16(), "maxRecursionDepth", null);
                    s.add(u16(), "scriptTimeoutSeconds", null);
                });
            default:
                return null;
        }
    }

    /** A three-byte RGB colour. */
    DataType rgb() {
        return cache.computeIfAbsent(-100, k -> struct("SWF_RGB", s -> {
            s.add(ByteDataType.dataType, "red", null);
            s.add(ByteDataType.dataType, "green", null);
            s.add(ByteDataType.dataType, "blue", null);
        }));
    }

    /** A four-byte RGBA colour. */
    DataType rgba() {
        return cache.computeIfAbsent(-101, k -> struct("SWF_RGBA", s -> {
            s.add(ByteDataType.dataType, "red", null);
            s.add(ByteDataType.dataType, "green", null);
            s.add(ByteDataType.dataType, "blue", null);
            s.add(ByteDataType.dataType, "alpha", null);
        }));
    }

    private interface Filler {
        void fill(StructureDataType s);
    }

    private static DataType struct(String name, Filler filler) {
        StructureDataType s = new StructureDataType(CATEGORY, name, 0);
        filler.fill(s);
        return s;
    }

    private static DataType u16() {
        return UnsignedShortDataType.dataType;
    }

    private static DataType u32() {
        return UnsignedIntegerDataType.dataType;
    }
}
