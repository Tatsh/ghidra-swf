package swf.format;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class SwfTagTypesTest {

    @Test
    public void knownTagNames() {
        assertEquals("End", SwfTagTypes.getName(SwfTagTypes.END));
        assertEquals("ShowFrame", SwfTagTypes.getName(SwfTagTypes.SHOW_FRAME));
        assertEquals("DoABC2", SwfTagTypes.getName(SwfTagTypes.DO_ABC2));
        assertEquals("DoAction", SwfTagTypes.getName(SwfTagTypes.DO_ACTION));
        assertEquals("DefineSprite", SwfTagTypes.getName(SwfTagTypes.DEFINE_SPRITE));
    }

    @Test
    public void unknownTagNameIsLabelled() {
        assertTrue(SwfTagTypes.getName(0xFE).startsWith("Unknown"));
    }
}
