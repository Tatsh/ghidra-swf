package swf.decompiler;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

public class As3DecompilerHelpersTest {

    @Test
    public void markRoundTrip() {
        String marked = As3Decompiler.mark(1234) + "loc1 = 5;";
        assertEquals("loc1 = 5;", As3Decompiler.stripMarks(marked));
    }

    @Test
    public void stripMarksRemovesAllMarkers() {
        String s = As3Decompiler.mark(1) + "a;\n" + As3Decompiler.mark(2) + "b;\n";
        assertEquals("a;\nb;\n", As3Decompiler.stripMarks(s));
    }

    @Test
    public void cleanupRemovesEmptyElse() {
        String in = "if (x) {\n    y();\n} else {\n}\n";
        assertEquals("if (x) {\n    y();\n}\n", As3Decompiler.cleanup(in));
    }

    @Test
    public void cleanupKeepsNonEmptyElse() {
        String in = "if (x) {\n} else {\n    z();\n}\n";
        assertEquals(in, As3Decompiler.cleanup(in));
    }
}
