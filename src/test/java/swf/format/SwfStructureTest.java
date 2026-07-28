package swf.format;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.util.List;

import org.junit.Test;

public class SwfStructureTest {

    private static SwfTag tag(int code, byte[] payload) {
        return new SwfTag(code, 0, 2, 0, payload.length, List.of());
    }

    private static void assertField(SwfField f, long offset, int length, SwfField.Kind kind,
            String name) {
        assertEquals(name, f.name);
        assertEquals(offset, f.offset);
        assertEquals(length, f.length);
        assertEquals(kind, f.kind);
    }

    @Test
    public void walksDefineEditText() {
        // characterId=1, RECT(nbits=0), flags(HasText only), variableName "v", initialText "hi".
        byte[] p = { 0x01, 0x00, 0x00, (byte) 0x80, 0x00, 'v', 0x00, 'h', 'i', 0x00 };
        List<SwfField> f = SwfStructure.parse(p, tag(SwfTagTypes.DEFINE_EDIT_TEXT, p));
        assertEquals(5, f.size());
        assertField(f.get(0), 0, 2, SwfField.Kind.U16, "characterId");
        assertField(f.get(1), 2, 1, SwfField.Kind.BYTES, "bounds");
        assertField(f.get(2), 3, 2, SwfField.Kind.BYTES, "flags");
        assertField(f.get(3), 5, 2, SwfField.Kind.STRINGZ, "variableName");
        assertField(f.get(4), 7, 3, SwfField.Kind.STRINGZ, "initialText");
    }

    @Test
    public void walksDefineText() {
        // id, RECT(nbits=0), MATRIX(identity), glyphBits=4, advanceBits=4, one glyph record, end.
        byte[] p = { 0x01, 0x00, 0x00, 0x00, 0x04, 0x04, (byte) 0x80, 0x01, 0x00, 0x00 };
        List<SwfField> f = SwfStructure.parse(p, tag(SwfTagTypes.DEFINE_TEXT, p));
        assertField(f.get(0), 0, 2, SwfField.Kind.U16, "characterId");
        assertField(f.get(1), 2, 1, SwfField.Kind.BYTES, "textBounds");
        assertField(f.get(2), 3, 1, SwfField.Kind.BYTES, "textMatrix");
        assertField(f.get(3), 4, 1, SwfField.Kind.U8, "glyphBits");
        assertField(f.get(4), 5, 1, SwfField.Kind.U8, "advanceBits");
        assertField(f.get(5), 6, 1, SwfField.Kind.U8, "textRecordFlags");
        assertField(f.get(6), 7, 1, SwfField.Kind.U8, "glyphCount");
        assertField(f.get(7), 8, 1, SwfField.Kind.BYTES, "glyphEntries");
        assertField(f.get(8), 9, 1, SwfField.Kind.U8, "endOfRecords");
    }

    @Test
    public void walksFrameLabelWithAnchor() {
        byte[] p = { 's', 'c', 0x00, 0x01 };
        List<SwfField> f = SwfStructure.parse(p, tag(SwfTagTypes.FRAME_LABEL, p));
        assertEquals(2, f.size());
        assertField(f.get(0), 0, 3, SwfField.Kind.STRINGZ, "name");
        assertField(f.get(1), 3, 1, SwfField.Kind.U8, "namedAnchor");
    }

    @Test
    public void walksPlaceObject2WithCharacterAndMatrix() {
        // flags = Move | HasCharacter | HasMatrix = 0x07, depth=2, charId=3, identity matrix.
        byte[] p = { 0x07, 0x02, 0x00, 0x03, 0x00, 0x00 };
        List<SwfField> f = SwfStructure.parse(p, tag(SwfTagTypes.PLACE_OBJECT2, p));
        assertField(f.get(0), 0, 1, SwfField.Kind.BYTES, "flags");
        assertField(f.get(1), 1, 2, SwfField.Kind.U16, "depth");
        assertField(f.get(2), 3, 2, SwfField.Kind.U16, "characterId");
        assertField(f.get(3), 5, 1, SwfField.Kind.BYTES, "matrix");
    }

    @Test
    public void walksDefineShape3FillStyles() {
        // shapeId, RECT(nbits=0), 1 solid RGBA fill, 0 line styles, fill/line bits, end record.
        byte[] p = { 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, (byte) 0xFF, 0x00, (byte) 0xFF, 0x00,
            0x00, 0x00 };
        List<SwfField> f = SwfStructure.parse(p, tag(SwfTagTypes.DEFINE_SHAPE3, p));
        assertField(f.get(0), 0, 2, SwfField.Kind.U16, "shapeId");
        assertField(f.get(1), 2, 1, SwfField.Kind.BYTES, "shapeBounds");
        assertField(f.get(2), 3, 1, SwfField.Kind.U8, "fillStyleCount");
        assertField(f.get(3), 4, 1, SwfField.Kind.U8, "fillStyleType");
        assertField(f.get(4), 5, 4, SwfField.Kind.RGBA, "color");
        assertField(f.get(5), 9, 1, SwfField.Kind.U8, "lineStyleCount");
    }

    @Test
    public void walksDefineButtonSound() {
        byte[] p = { 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
        List<SwfField> f = SwfStructure.parse(p, tag(SwfTagTypes.DEFINE_BUTTON_SOUND, p));
        assertEquals(5, f.size());
        assertField(f.get(0), 0, 2, SwfField.Kind.U16, "buttonId");
        assertField(f.get(1), 2, 2, SwfField.Kind.U16, "overUpToIdleSoundChar");
        assertField(f.get(4), 8, 2, SwfField.Kind.U16, "overDownToOverUpSoundChar");
    }

    @Test
    public void walksExportAssetsList() {
        byte[] p = { 0x01, 0x00, 0x02, 0x00, 'a', 0x00 };
        List<SwfField> f = SwfStructure.parse(p, tag(SwfTagTypes.EXPORT_ASSETS, p));
        assertEquals(3, f.size());
        assertField(f.get(0), 0, 2, SwfField.Kind.U16, "count");
        assertField(f.get(1), 2, 2, SwfField.Kind.U16, "tag");
        assertField(f.get(2), 4, 2, SwfField.Kind.STRINGZ, "name");
    }

    @Test
    public void walksStartSound() {
        byte[] p = { 0x03, 0x00, 0x00 };
        List<SwfField> f = SwfStructure.parse(p, tag(SwfTagTypes.START_SOUND, p));
        assertEquals(2, f.size());
        assertField(f.get(0), 0, 2, SwfField.Kind.U16, "soundId");
        assertField(f.get(1), 2, 1, SwfField.Kind.U8, "soundInfoFlags");
    }

    @Test
    public void walksDefineSoundDecodingFormat() {
        // flags = MP3 (format 2), 44.1 kHz (3), 16-bit (1), stereo (1) = 0x2F; then MP3SOUNDDATA
        // = SeekSamples (2 bytes) + two frame bytes.
        byte[] p = { 0x01, 0x00, 0x2F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, (byte) 0xFF,
            (byte) 0xFB };
        List<SwfField> f = SwfStructure.parse(p, tag(SwfTagTypes.DEFINE_SOUND, p));
        assertEquals(5, f.size());
        assertField(f.get(0), 0, 2, SwfField.Kind.U16, "soundId");
        assertField(f.get(1), 2, 1, SwfField.Kind.U8, "soundFlags");
        assertTrue(f.get(1).note.contains("MP3"));
        assertTrue(f.get(1).note.contains("stereo"));
        assertField(f.get(2), 3, 4, SwfField.Kind.U32, "sampleCount");
        assertField(f.get(3), 7, 2, SwfField.Kind.S16, "seekSamples");
        assertField(f.get(4), 9, 2, SwfField.Kind.BYTES, "mp3Frames");
        assertTrue(f.get(4).note.contains("Layer III"));
    }

    @Test
    public void walksDefineBitsLossless() {
        // characterId, format=5 (24-bit), width=16, height=32, one byte of bitmap data.
        byte[] p = { 0x01, 0x00, 0x05, 0x10, 0x00, 0x20, 0x00, (byte) 0xFF };
        List<SwfField> f = SwfStructure.parse(p, tag(SwfTagTypes.DEFINE_BITS_LOSSLESS, p));
        assertEquals(5, f.size());
        assertField(f.get(0), 0, 2, SwfField.Kind.U16, "characterId");
        assertField(f.get(1), 2, 1, SwfField.Kind.U8, "bitmapFormat");
        assertField(f.get(2), 3, 2, SwfField.Kind.U16, "bitmapWidth");
        assertField(f.get(3), 5, 2, SwfField.Kind.U16, "bitmapHeight");
        assertField(f.get(4), 7, 1, SwfField.Kind.BYTES, "zlibBitmapData");
    }

    @Test
    public void walksDefineFont2GlyphsAndCodes() {
        // fontId, flags=0, lang=0, nameLen=0, numGlyphs=1, offset[0]=4, codeOffset=5,
        // one 1-byte glyph, code table entry 'A'.
        byte[] p = { 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x04, 0x00, 0x05, 0x00, 0x00,
            0x41 };
        List<SwfField> f = SwfStructure.parse(p, tag(SwfTagTypes.DEFINE_FONT2, p));
        assertEquals(8, f.size());
        assertField(f.get(0), 0, 2, SwfField.Kind.U16, "fontId");
        assertField(f.get(4), 5, 2, SwfField.Kind.U16, "numGlyphs");
        assertField(f.get(5), 7, 4, SwfField.Kind.BYTES, "offsetTable");
        assertField(f.get(6), 11, 1, SwfField.Kind.BYTES, "glyph0");
        assertField(f.get(7), 12, 1, SwfField.Kind.U8, "code0");
        assertTrue(f.get(7).note.contains("'A'"));
    }

    @Test
    public void truncatedPayloadYieldsNoFields() {
        byte[] p = { 0x01 }; // DefineShape needs a UI16 id; one byte cannot decode.
        assertTrue(SwfStructure.parse(p, tag(SwfTagTypes.DEFINE_SHAPE, p)).isEmpty());
    }

    @Test
    public void unmodelledTagYieldsNoFields() {
        byte[] p = { 0x01, 0x02, 0x03 };
        assertTrue(SwfStructure.parse(p, tag(SwfTagTypes.METADATA, p)).isEmpty());
    }
}
