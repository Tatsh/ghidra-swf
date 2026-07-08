package swf.decompiler;

import static org.junit.Assert.assertTrue;

import java.util.List;

import org.junit.Test;

public class StructuredTest {

    private static Structured.Block block(int start, int term, String... stmts) {
        Structured.Block b = new Structured.Block();
        b.start = start;
        b.term = term;
        for (String s : stmts) {
            b.stmts.add(s);
        }
        return b;
    }

    @Test
    public void structuresIfThen() {
        Structured.Block a = block(0, Structured.COND, "a();");
        a.target = 20;
        a.fallCond = "x > 0";
        a.takenCond = "x <= 0";
        Structured.Block body = block(10, Structured.FALL, "b();");
        Structured.Block join = block(20, Structured.RET, "return;");
        String out = new Structured(List.of(a, body, join), 30, 0).run();
        assertTrue(out, out.contains("a();"));
        assertTrue(out, out.contains("if (x > 0) {"));
        assertTrue(out, out.contains("    b();")); // body indented one level inside the if
        assertTrue(out, out.contains("return;"));
    }

    @Test
    public void structuresDoWhile() {
        Structured.Block header = block(0, Structured.FALL, "body();");
        Structured.Block test = block(10, Structured.COND, "i = (i + 1);");
        test.target = 0; // back edge to header
        test.takenCond = "i < 10";
        test.fallCond = "i >= 10";
        String out = new Structured(List.of(header, test), 20, 0).run();
        assertTrue(out, out.contains("do {"));
        assertTrue(out, out.contains("body();"));
        assertTrue(out, out.contains("i = (i + 1);"));
        assertTrue(out, out.contains("} while (i < 10);"));
    }

    @Test
    public void fallsBackToGotoForUnstructuredBranch() {
        // An unconditional forward jump over a block: emitted as a labelled goto.
        Structured.Block a = block(0, Structured.JUMP, "a();");
        a.target = 20;
        Structured.Block b = block(10, Structured.FALL, "b();");
        Structured.Block c = block(20, Structured.RET, "c();");
        String out = new Structured(List.of(a, b, c), 30, 0).run();
        assertTrue(out, out.contains("goto L20;"));
        assertTrue(out, out.contains("L20:"));
    }

    @Test
    public void codeStripsSourceMarker() {
        String marked = As3Decompiler.mark(123) + "loc1 = 5;";
        assertTrue(Structured.code(marked).equals("loc1 = 5;"));
    }
}
