package swf.decompiler;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Structures a list of basic blocks (produced by a VM-specific decompiler)
 * into if / if-else / while / do-while source, falling back to labelled goto
 * for control flow that is not a recognised reducible shape (so the output is
 * always faithful). Shared by the AVM2 and AVM1 decompilers.
 */
public final class Structured {

    public static final int FALL = 0, COND = 1, JUMP = 2, RET = 3, THROW = 4, SWITCH = 5;

    /** One basic block. {@code start} is a code-relative byte offset. */
    public static final class Block {
        public int start;
        public int term = FALL;
        public String fallCond;
        public String takenCond;
        public int target = -1;
        public int[] switchTargets;
        public final List<String> stmts = new ArrayList<>();
    }

    /** An exception handler: try covers [from,to); catch starts at handler. */
    public static final class Try {
        public final int from;
        public final int to;
        public final int handler;
        public final String decl;

        public Try(int from, int to, int handler, String decl) {
            this.from = from;
            this.to = to;
            this.handler = handler;
            this.decl = decl;
        }
    }

    private final List<Block> blocks;
    private final int codeLen;
    private final int indentLevel;
    private final List<Try> tries;
    private final Map<Integer, Integer> blockIndex = new HashMap<>();
    private final Set<Integer> gotoTargets = new HashSet<>();
    private final Set<Integer> activeLoops = new HashSet<>();
    private final Set<String> handledTries = new HashSet<>();

    public Structured(List<Block> blocks, int codeLen, int indentLevel) {
        this(blocks, codeLen, indentLevel, java.util.Collections.emptyList());
    }

    public Structured(List<Block> blocks, int codeLen, int indentLevel, List<Try> tries) {
        this.blocks = blocks;
        this.codeLen = codeLen;
        this.indentLevel = indentLevel;
        this.tries = tries;
        for (int i = 0; i < blocks.size(); i++) {
            blockIndex.put(blocks.get(i).start, i);
        }
    }

    public String run() {
        // Pass 1 discovers which branch targets remain as gotos (so labels are
        // printed); pass 2 emits for real. State that is consumed while
        // emitting (handled try regions) must be reset between the passes.
        emit(0, blocks.size(), indentLevel, new ArrayDeque<>(), new StringBuilder(), -1);
        handledTries.clear();
        StringBuilder out = new StringBuilder();
        emit(0, blocks.size(), indentLevel, new ArrayDeque<>(), out, -1);
        return out.toString();
    }

    private int idx(int codePos) {
        Integer i = blockIndex.get(codePos);
        return i == null ? -1 : i;
    }

    private void emit(int from, int to, int indent, Deque<int[]> loops, StringBuilder out,
            int regionExit) {
        int i = from;
        while (i < to) {
            Block b = blocks.get(i);
            List<Try> group = tryGroupAt(b.start);
            if (!group.isEmpty()) {
                int after = emitTry(group, i, to, indent, loops, out);
                if (after > i) {
                    i = after;
                    continue;
                }
            }
            int loopEnd = loopExtent(i, to);
            if (loopEnd > i) {
                emitLoop(i, loopEnd, indent, loops, out);
                i = loopEnd;
                continue;
            }
            label(b, indent, out);
            emitStmts(b, indent, out);
            switch (b.term) {
                case COND: {
                    int tIdx = idx(b.target);
                    if (tIdx > i && tIdx <= to) {
                        int eIdx = -1;
                        Block beforeJoin = blocks.get(tIdx - 1);
                        if (tIdx - 1 > i && beforeJoin.term == JUMP) {
                            int e = idx(beforeJoin.target);
                            if (e > tIdx && e <= to) {
                                eIdx = e;
                            }
                        }
                        if (eIdx > 0) {
                            line(out, indent, "if (" + b.fallCond + ") {");
                            emit(i + 1, tIdx, indent + 1, loops, out, blocks.get(tIdx).start);
                            line(out, indent, "} else {");
                            emit(tIdx, eIdx, indent + 1, loops, out, blocks.get(eIdx).start);
                            line(out, indent, "}");
                            i = eIdx;
                        }
                        else {
                            line(out, indent, "if (" + b.fallCond + ") {");
                            emit(i + 1, tIdx, indent + 1, loops, out, blocks.get(tIdx).start);
                            line(out, indent, "}");
                            i = tIdx;
                        }
                    }
                    else {
                        String ctl = control(b.target, regionExit, loops);
                        line(out, indent,
                            "if (" + b.takenCond + ") " + (ctl == null ? "{ }" : ctl));
                        i++;
                    }
                    break;
                }
                case JUMP: {
                    // Pre-tested loop: an unconditional jump into the condition
                    // test of the loop that starts at the next block. This is
                    // how ASC compiles while/for; emit it as a top-tested loop
                    // (a do-while here would wrongly run the body once first).
                    int pre = preTestedLoop(i, to);
                    if (pre > i) {
                        emitPreTestedLoop(i + 1, pre, indent, loops, out);
                        i = pre;
                        break;
                    }
                    String ctl = control(b.target, regionExit, loops);
                    if (ctl != null) {
                        line(out, indent, ctl);
                    }
                    i++;
                    break;
                }
                case SWITCH:
                    emitSwitch(b, indent, out, regionExit, loops);
                    i++;
                    break;
                case RET:
                case THROW:
                default:
                    i++;
                    break;
            }
        }
    }

    private List<Try> tryGroupAt(int startPos) {
        List<Try> group = new ArrayList<>();
        for (Try t : tries) {
            if (t.from == startPos && !handledTries.contains(keyOf(t))) {
                group.add(t);
            }
        }
        return group;
    }

    private static String keyOf(Try t) {
        return t.from + ":" + t.to + ":" + t.handler;
    }

    /**
     * Emits a {@code try} with one or more {@code catch} clauses (and a
     * {@code finally} for a type-* handler) for the group of exception handlers
     * that share this try-body start. The try body and each handler must be
     * contiguous, forward, non-overlapping block ranges; otherwise returns -1
     * and the caller falls back to labelled-goto flow.
     */
    private int emitTry(List<Try> group, int i, int to, int indent, Deque<int[]> loops,
            StringBuilder out) {
        int tryS = idx(group.get(0).from);
        if (tryS != i) {
            return -1;
        }
        // Handlers sorted by handler start; the try body ends at the earliest
        // handler target's preceding block.
        group.sort((a, b) -> Integer.compare(a.handler, b.handler));
        int firstHandler = idx(group.get(0).handler);
        if (firstHandler <= tryS) {
            return -1;
        }
        // Collect handler-start boundaries and validate ordering.
        int[] hIdx = new int[group.size()];
        for (int k = 0; k < group.size(); k++) {
            hIdx[k] = idx(group.get(k).handler);
            if (hIdx[k] < 0 || hIdx[k] > to) {
                return -1;
            }
        }
        // End of the whole construct: where the last handler flows out.
        int lastHandler = hIdx[hIdx.length - 1];
        int joinPos = -1;
        if (firstHandler - 1 >= 0 && blocks.get(firstHandler - 1).term == JUMP) {
            joinPos = blocks.get(firstHandler - 1).target;
        }
        int endIdx = joinPos >= 0 && idx(joinPos) > lastHandler && idx(joinPos) <= to
                ? idx(joinPos) : to;
        if (endIdx <= lastHandler) {
            endIdx = to;
        }
        for (Try t : group) {
            handledTries.add(keyOf(t));
        }
        line(out, indent, "try {");
        emit(tryS, firstHandler, indent + 1, loops, out, blocks.get(firstHandler).start);
        for (int k = 0; k < group.size(); k++) {
            Try t = group.get(k);
            int bodyStart = hIdx[k];
            int bodyEnd = k + 1 < group.size() ? hIdx[k + 1] : endIdx;
            if (bodyEnd < bodyStart) {
                bodyEnd = bodyStart;
            }
            int exitPos = bodyEnd < blocks.size() ? blocks.get(bodyEnd).start : codeLen;
            line(out, indent, "} " + t.decl + " {");
            emit(bodyStart, bodyEnd, indent + 1, loops, out, exitPos);
        }
        line(out, indent, "}");
        return endIdx;
    }

    private int loopExtent(int headerIdx, int to) {
        int header = blocks.get(headerIdx).start;
        if (activeLoops.contains(header)) {
            return -1;
        }
        int end = loopExtentRaw(headerIdx, to);
        return end > headerIdx && isStructurableLoop(headerIdx, end) ? end : -1;
    }

    private int loopExtentRaw(int headerIdx, int to) {
        int header = blocks.get(headerIdx).start;
        int end = -1;
        for (int j = headerIdx; j < to; j++) {
            Block b = blocks.get(j);
            if ((b.term == JUMP || b.term == COND) && b.target == header) {
                end = j + 1;
            }
        }
        return end;
    }

    private boolean isStructurableLoop(int from, int end) {
        Block header = blocks.get(from);
        int exitPos = end < blocks.size() ? blocks.get(end).start : codeLen;
        if (header.term == COND && (idx(header.target) >= end || header.target == exitPos)) {
            return true;
        }
        Block last = blocks.get(end - 1);
        return last.term == COND && last.target == header.start && end - 1 > from;
    }

    /**
     * If the JUMP block at {@code preIdx} is the pre-header of a pre-tested
     * loop — it jumps to the bottom condition of the loop that begins at the
     * next block, and that condition branches back to the loop header — returns
     * the loop-end block index; otherwise -1.
     */
    private int preTestedLoop(int preIdx, int to) {
        int headerIdx = preIdx + 1;
        if (headerIdx >= to) {
            return -1;
        }
        int header = blocks.get(headerIdx).start;
        if (activeLoops.contains(header)) {
            return -1;
        }
        int end = loopExtentRaw(headerIdx, to);
        if (end <= headerIdx || end > to) {
            return -1;
        }
        Block test = blocks.get(end - 1);
        return test.term == COND && test.target == header
            && blocks.get(preIdx).target == test.start ? end : -1;
    }

    private void emitPreTestedLoop(int headerIdx, int loopEnd, int indent, Deque<int[]> loops,
            StringBuilder out) {
        Block header = blocks.get(headerIdx);
        Block test = blocks.get(loopEnd - 1);
        int exitPos = loopEnd < blocks.size() ? blocks.get(loopEnd).start : codeLen;
        loops.push(new int[] { header.start, exitPos });
        activeLoops.add(header.start);
        // for-recovery: the block just before the test ends with an increment
        // and falls through to the test.
        int backIdx = loopEnd - 2;
        Block back = backIdx >= headerIdx ? blocks.get(backIdx) : null;
        String incr = back != null && back.term == FALL
            ? forIncrement2(test.takenCond, back) : null;
        if (incr != null) {
            line(out, indent, "for (; " + test.takenCond + "; " + incr + ") {");
            emit(headerIdx, backIdx, indent + 1, loops, out, back.start);
            label(back, indent + 1, out);
            emitStmtsExceptLast(back, indent + 1, out);
            line(out, indent, "}");
        }
        else {
            line(out, indent, "while (" + test.takenCond + ") {");
            emit(headerIdx, loopEnd - 1, indent + 1, loops, out, test.start);
            line(out, indent, "}");
        }
        activeLoops.remove(header.start);
        loops.pop();
    }

    /** Like forIncrement but the loop-back block may fall through (not JUMP). */
    private String forIncrement2(String cond, Block back) {
        if (back.stmts.isEmpty()) {
            return null;
        }
        String s = lastRealStmt(back);
        if (s == null) {
            return null;
        }
        s = code(s);
        if (!s.endsWith(";")) {
            return null;
        }
        int eq = s.indexOf(" = ");
        if (eq <= 0) {
            return null;
        }
        String var = s.substring(0, eq);
        String rhs = s.substring(eq + 3, s.length() - 1);
        boolean incr = rhs.startsWith("(" + var + " + ") || rhs.startsWith("(" + var + " - ");
        return incr && cond.contains(var) ? s.substring(0, s.length() - 1) : null;
    }

    private void emitLoop(int from, int to, int indent, Deque<int[]> loops, StringBuilder out) {
        Block header = blocks.get(from);
        int loopEnd = loopExtentRaw(from, to);
        int exitPos = loopEnd < blocks.size() ? blocks.get(loopEnd).start : codeLen;
        label(header, indent, out);
        loops.push(new int[] { header.start, exitPos });
        activeLoops.add(header.start);
        if (header.term == COND && (idx(header.target) >= loopEnd || header.target == exitPos)) {
            emitStmts(header, indent, out);
            // Recover a for-loop when the loop-back block ends with an increment
            // of a variable the condition tests: while(i<n){...; i=i+1} -> for.
            // The increment runs at the end of every iteration, so hoisting it
            // into the for-update is order-preserving.
            Block back = blocks.get(loopEnd - 1);
            String incr = forIncrement(header.fallCond, back);
            if (incr != null && loopEnd - 1 > from) {
                line(out, indent, "for (; " + header.fallCond + "; " + incr + ") {");
                emit(from + 1, loopEnd - 1, indent + 1, loops, out, back.start);
                label(back, indent + 1, out);
                emitStmtsExceptLast(back, indent + 1, out);
                line(out, indent, "}");
            }
            else {
                line(out, indent, "while (" + header.fallCond + ") {");
                emit(from + 1, loopEnd, indent + 1, loops, out, header.start);
                line(out, indent, "}");
            }
        }
        else {
            Block test = blocks.get(loopEnd - 1);
            line(out, indent, "do {");
            emit(from, loopEnd - 1, indent + 1, loops, out, test.start);
            emitStmts(test, indent + 1, out);
            line(out, indent, "} while (" + test.takenCond + ");");
        }
        activeLoops.remove(header.start);
        loops.pop();
    }

    /**
     * If {@code back} is the loop-back block consisting solely of an increment
     * assignment {@code v = (v + k)} (or -) to a variable the loop condition
     * tests, returns that assignment without its trailing semicolon for use as
     * a for-loop update; otherwise null.
     */
    private String forIncrement(String cond, Block back) {
        if (back.term != JUMP || back.stmts.isEmpty()) {
            return null;
        }
        String s = lastRealStmt(back);
        if (s == null) {
            return null;
        }
        s = code(s);
        if (!s.endsWith(";")) {
            return null;
        }
        int eq = s.indexOf(" = ");
        if (eq <= 0) {
            return null;
        }
        String var = s.substring(0, eq);
        String rhs = s.substring(eq + 3, s.length() - 1);
        boolean incr = rhs.startsWith("(" + var + " + ") || rhs.startsWith("(" + var + " - ");
        if (incr && cond.contains(var)) {
            return s.substring(0, s.length() - 1);
        }
        return null;
    }

    private String lastRealStmt(Block b) {
        for (int i = b.stmts.size() - 1; i >= 0; i--) {
            if (!code(b.stmts.get(i)).startsWith(" sw:")) {
                return b.stmts.get(i);
            }
        }
        return null;
    }

    private void emitStmtsExceptLast(Block b, int indent, StringBuilder out) {
        int lastReal = -1;
        for (int i = b.stmts.size() - 1; i >= 0; i--) {
            if (!code(b.stmts.get(i)).startsWith(" sw:")) {
                lastReal = i;
                break;
            }
        }
        for (int i = 0; i < b.stmts.size(); i++) {
            if (i == lastReal || code(b.stmts.get(i)).startsWith(" sw:")) {
                continue;
            }
            line(out, indent, b.stmts.get(i));
        }
    }

    private void emitSwitch(Block b, int indent, StringBuilder out, int regionExit,
            Deque<int[]> loops) {
        int[] t = b.switchTargets;
        line(out, indent, "switch (" + switchSelector(b) + ") {");
        if (t != null) {
            for (int c = 1; c < t.length; c++) {
                String ctl = control(t[c], regionExit, loops);
                line(out, indent + 1, "case " + (c - 1) + ": " + (ctl == null ? "break;" : ctl));
            }
            String def = control(t[0], regionExit, loops);
            line(out, indent + 1, "default: " + (def == null ? "break;" : def));
        }
        line(out, indent, "}");
    }

    private String switchSelector(Block b) {
        for (String s : b.stmts) {
            String c = code(s);
            if (c.startsWith(" sw:")) {
                return c.substring(4);
            }
        }
        return "_sel";
    }

    private String control(int targetPos, int regionExit, Deque<int[]> loops) {
        if (targetPos == regionExit) {
            return null;
        }
        for (int[] loop : loops) {
            if (targetPos == loop[0]) {
                return "continue;";
            }
            if (targetPos == loop[1]) {
                return "break;";
            }
        }
        gotoTargets.add(targetPos);
        return "goto L" + targetPos + ";";
    }

    private void label(Block b, int indent, StringBuilder out) {
        if (gotoTargets.contains(b.start)) {
            line(out, Math.max(0, indent - 1), "L" + b.start + ":");
        }
    }

    private void emitStmts(Block b, int indent, StringBuilder out) {
        for (String s : b.stmts) {
            if (code(s).startsWith(" sw:")) {
                continue;
            }
            line(out, indent, s);
        }
    }

    private void line(StringBuilder out, int indent, String s) {
        out.append("    ".repeat(Math.max(0, indent))).append(s).append('\n');
    }

    /** Returns a statement with its (optional) embedded source-address marker
     * removed, for text inspection (the marker is U+0001 &lt;digits&gt; U+0002). */
    static String code(String s) {
        int a = s.indexOf('\u0001');
        if (a < 0) {
            return s;
        }
        int b = s.indexOf('\u0002', a);
        return b < 0 ? s : s.substring(0, a) + s.substring(b + 1);
    }
}
