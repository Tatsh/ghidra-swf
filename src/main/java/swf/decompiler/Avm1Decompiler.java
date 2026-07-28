package swf.decompiler;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * A self-contained AVM1 (ActionScript 1/2) decompiler. It walks a DoAction / DoInitAction action
 * list, simulates the operand stack to rebuild expressions, decodes nested function bodies
 * (ActionDefineFunction / DefineFunction2), and structures control flow through the shared
 * {@link Structured} pass. No external tools.
 */
public final class Avm1Decompiler {

    private final byte[] img;
    private String[] cpool = new String[0];

    public Avm1Decompiler(byte[] image) {
        this.img = image;
    }

    private boolean withMarks = false;

    /**
     * When enabled, statements are prefixed with an invisible source-address marker so the
     * ActionScript panel can map cursor addresses to lines.
     */
    public Avm1Decompiler withSourceMarks(boolean b) {
        this.withMarks = b;
        return this;
    }

    /** Decompiles the action list occupying [start, end) into AS2-style source. */
    public String decompile(long start, long end, int indent) {
        Scope scope = new Scope((int) start, (int) end, indent);
        String out = scope.run();
        return withMarks ? out : As3Decompiler.stripMarks(out);
    }

    private int u8(int p) {
        return img[p] & 0xff;
    }

    private int u16(int p) {
        return (img[p] & 0xff) | ((img[p + 1] & 0xff) << 8);
    }

    private int s16(int p) {
        int v = u16(p);
        return v >= 0x8000 ? v - 0x10000 : v;
    }

    private long u32(int p) {
        return (img[p] & 0xffL) | ((img[p + 1] & 0xffL) << 8) | ((img[p + 2] & 0xffL) << 16)
                | ((img[p + 3] & 0xffL) << 24);
    }

    private String cstr(int p) {
        int e = p;
        while (e < img.length && img[e] != 0) {
            e++;
        }
        return new String(img, p, e - p, StandardCharsets.UTF_8);
    }

    private int cstrEnd(int p) {
        int e = p;
        while (e < img.length && img[e] != 0) {
            e++;
        }
        return e + 1;
    }

    /** One decompilation scope (top level or a function body). */
    private final class Scope {
        private final int start;
        private final int end;
        private final int indent;
        private final Map<Integer, String> regNames;
        private final Deque<String> stack = new ArrayDeque<>();
        private final Map<Integer, List<String>> stmtsAt = new HashMap<>();
        private final Map<Integer, String[]> condAt = new HashMap<>();
        private final Map<Integer, Integer> targetAt = new HashMap<>();
        private final Map<Integer, Integer> termAt = new HashMap<>();
        private final List<int[]> insns = new ArrayList<>(); // {pos, length}

        Scope(int start, int end, int indent) {
            this(start, end, indent, new HashMap<>());
        }

        Scope(int start, int end, int indent, Map<Integer, String> regNames) {
            this.start = start;
            this.end = end;
            this.indent = indent;
            this.regNames = regNames;
        }

        private String regName(int i) {
            String n = regNames.get(i);
            return n != null ? n : "_loc" + i;
        }

        String run() {
            walk();
            List<Structured.Block> blocks = buildBlocks();
            return new Structured(blocks, end, indent).run();
        }

        private void add(int pos, String s) {
            int eq = s.indexOf(" = ");
            if (eq > 0 && s.endsWith(";")
                    && s.substring(0, eq).equals(s.substring(eq + 3, s.length() - 1))) {
                return; // drop redundant "x = x;"
            }
            stmtsAt.computeIfAbsent(pos, k -> new ArrayList<>()).add(As3Decompiler.mark(pos) + s);
        }

        private String pop() {
            return stack.isEmpty() ? "undefined" : stack.pop();
        }

        private void walk() {
            int p = start;
            while (p < end) {
                int code = u8(p);
                int len = 1;
                int payload = p + 1;
                if (code >= 0x80) {
                    int plen = u16(p + 1);
                    len = 3 + plen;
                    payload = p + 3;
                }
                int next = p + len;
                int extraBodyLen = step(p, code, payload, next);
                insns.add(new int[]{p, len + extraBodyLen});
                p = next + extraBodyLen;
            }
        }

        /**
         * Simulates one action. Returns the number of extra trailing bytes the action owns beyond
         * its own record (a function body), so the walker can skip them.
         */
        private int step(int pos, int code, int pl, int next) {
            switch (code) {
                case 0x00: // End
                    return 0;
                case 0x96: // Push
                    decodePush(pl, next);
                    return 0;
                case 0x88: { // ConstantPool
                    int count = u16(pl);
                    int q = pl + 2;
                    String[] pool = new String[count];
                    for (int i = 0; i < count; i++) {
                        pool[i] = cstr(q);
                        q = cstrEnd(q);
                    }
                    cpool = pool;
                    return 0;
                }
                case 0x1c:
                    stack.push(varRef(pop()));
                    break; // GetVariable
                case 0x1d: { // SetVariable
                    String v = pop();
                    String n = unquote(pop());
                    add(pos, n + " = " + v + ";");
                    break;
                }
                case 0x4e: { // GetMember
                    String n = pop();
                    String o = pop();
                    stack.push(memberRef(o, n));
                    break;
                }
                case 0x4f: { // SetMember
                    String v = pop();
                    String n = pop();
                    String o = pop();
                    add(pos, memberRef(o, n) + " = " + v + ";");
                    break;
                }
                case 0x3c: { // DefineLocal
                    String v = pop();
                    String n = unquote(pop());
                    add(pos, "var " + n + " = " + v + ";");
                    break;
                }
                case 0x41:
                    add(pos, "var " + unquote(pop()) + ";");
                    break; // DefineLocal2
                case 0x3d: { // CallFunction
                    String name = unquote(pop());
                    String[] args = popArgc();
                    stack.push(name + "(" + String.join(", ", args) + ")");
                    break;
                }
                case 0x52: { // CallMethod
                    String name = pop();
                    String obj = pop();
                    String[] args = popArgc();
                    String call = name.equals("undefined") || name.isEmpty()
                            ? obj + "(" + String.join(", ", args) + ")"
                            : obj + "." + unquote(name) + "(" + String.join(", ", args) + ")";
                    stack.push(call);
                    break;
                }
                case 0x40: { // NewObject
                    String name = unquote(pop());
                    String[] args = popArgc();
                    stack.push("new " + name + "(" + String.join(", ", args) + ")");
                    break;
                }
                case 0x53: { // NewMethod
                    String name = pop();
                    String obj = pop();
                    String[] args = popArgc();
                    stack.push("new " + obj + "." + unquote(name) + "(" + String.join(", ", args)
                            + ")");
                    break;
                }
                case 0x17: { // Pop
                    String t = pop();
                    if (t.contains("(")) {
                        add(pos, t + ";");
                    }
                    break;
                }
                case 0x4c:
                    stack.push(stack.isEmpty() ? "undefined" : stack.peek());
                    break;
                case 0x3e:
                    add(pos, "return " + pop() + ";");
                    termAt.put(pos, Structured.RET);
                    break;
                case 0x26:
                    add(pos, "trace(" + pop() + ");");
                    break; // Trace
                case 0x0a:
                    bin("+");
                    break;
                case 0x0b:
                    bin("-");
                    break;
                case 0x0c:
                    bin("*");
                    break;
                case 0x0d:
                    bin("/");
                    break;
                case 0x47:
                    bin("+");
                    break; // Add2
                case 0x3f:
                    bin("%");
                    break; // Modulo
                case 0x48:
                    bin("<");
                    break; // Less2
                case 0x49:
                    bin("==");
                    break; // Equals2
                case 0x0e:
                    bin("==");
                    break; // Equals
                case 0x0f:
                    bin("<");
                    break; // Less
                case 0x67:
                    bin(">");
                    break; // Greater
                case 0x10:
                    bin("&&");
                    break; // And
                case 0x11:
                    bin("||");
                    break; // Or
                case 0x12:
                    stack.push("!(" + pop() + ")");
                    break; // Not
                case 0x21:
                    bin("+");
                    break; // StringAdd (concat)
                case 0x60:
                    bin("&");
                    break;
                case 0x61:
                    bin("|");
                    break;
                case 0x62:
                    bin("^");
                    break;
                case 0x63:
                    bin("<<");
                    break;
                case 0x64:
                    bin(">>");
                    break;
                case 0x65:
                    bin(">>>");
                    break;
                case 0x66:
                    bin("===");
                    break; // StrictEquals
                case 0x50:
                    stack.push("(" + pop() + " + 1)");
                    break; // Increment
                case 0x51:
                    stack.push("(" + pop() + " - 1)");
                    break; // Decrement
                case 0x4a:
                    stack.push("Number(" + pop() + ")");
                    break; // ToNumber
                case 0x4b:
                    stack.push("String(" + pop() + ")");
                    break; // ToString
                case 0x44:
                    stack.push("typeof(" + pop() + ")");
                    break; // TypeOf
                case 0x54:
                    bin("instanceof");
                    break;
                case 0x22: { // GetProperty
                    String i = pop();
                    String t = pop();
                    stack.push(t + "[" + i + "]");
                    break;
                }
                case 0x23: { // SetProperty
                    String v = pop();
                    String i = pop();
                    String t = pop();
                    add(pos, t + "[" + i + "] = " + v + ";");
                    break;
                }
                case 0x9b:
                    return defineFunction(pos, pl, next, false);
                case 0x8e:
                    return defineFunction(pos, pl, next, true);
                case 0x83: { // GetURL
                    String url = cstr(pl);
                    String target = cstr(cstrEnd(pl));
                    add(pos, "getURL(\"" + url + "\", \"" + target + "\");");
                    break;
                }
                case 0x9a:
                    add(pos, "getURL(" + pop() + ", " + pop() + ");");
                    break; // GetURL2
                case 0x81:
                    add(pos, "gotoAndStop(" + u16(pl) + ");");
                    break; // GotoFrame
                case 0x8c:
                    add(pos, "gotoAndStop(\"" + cstr(pl) + "\");");
                    break; // GotoLabel
                case 0x06:
                    add(pos, "play();");
                    break;
                case 0x07:
                    add(pos, "stop();");
                    break;
                case 0x04:
                    add(pos, "nextFrame();");
                    break;
                case 0x05:
                    add(pos, "prevFrame();");
                    break;
                case 0x8b:
                    add(pos, "setTarget(\"" + cstr(pl) + "\");");
                    break;
                case 0x20:
                    add(pos, "setTarget(" + pop() + ");");
                    break; // SetTarget2
                case 0x87: { // StoreRegister (non-destructive: value stays on stack)
                    int reg = u8(pl);
                    String v = pop();
                    String target = regName(reg);
                    if (!target.equals(v)) {
                        add(pos, target + " = " + v + ";");
                    }
                    // Downstream references the stored register, not the inlined
                    // expression, so a following pop does not re-emit it.
                    stack.push(target);
                    break;
                }
                case 0x99: // Jump
                    termAt.put(pos, Structured.JUMP);
                    targetAt.put(pos, next + s16(pl));
                    break;
                case 0x9d: { // If
                    String c = pop();
                    condAt.put(pos, new String[]{negate(c), c});
                    termAt.put(pos, Structured.COND);
                    targetAt.put(pos, next + s16(pl));
                    break;
                }
                case 0x9e: { // Call
                    pop();
                    add(pos, "call();");
                    break;
                }
                default:
                    break;
            }
            return 0;
        }

        private int defineFunction(int pos, int pl, int next, boolean v2) {
            int q = pl;
            String name = cstr(q);
            q = cstrEnd(q);
            int numParams = u16(q);
            q += 2;
            List<String> params = new ArrayList<>();
            Map<Integer, String> regs = new HashMap<>();
            if (v2) {
                q += 1; // register count
                int flags1 = u8(q);
                int flags2 = u8(q + 1);
                q += 2;
                for (int i = 0; i < numParams; i++) {
                    int reg = u8(q);
                    q += 1;
                    String pn = cstr(q);
                    q = cstrEnd(q);
                    params.add(pn);
                    if (reg != 0) {
                        regs.put(reg, pn);
                    }
                }
                // Preloaded registers, from register 1 upward, in fixed order.
                boolean preloadThis = (flags1 & 0x01) != 0;
                boolean preloadArgs = (flags1 & 0x04) != 0;
                boolean preloadSuper = (flags1 & 0x10) != 0;
                boolean preloadRoot = (flags1 & 0x40) != 0;
                boolean preloadParent = (flags1 & 0x80) != 0;
                boolean preloadGlobal = (flags2 & 0x01) != 0;
                int r = 1;
                if (preloadThis) {
                    regs.put(r++, "this");
                }
                if (preloadArgs) {
                    regs.put(r++, "arguments");
                }
                if (preloadSuper) {
                    regs.put(r++, "super");
                }
                if (preloadRoot) {
                    regs.put(r++, "_root");
                }
                if (preloadParent) {
                    regs.put(r++, "_parent");
                }
                if (preloadGlobal) {
                    regs.put(r++, "_global");
                }
            } else {
                for (int i = 0; i < numParams; i++) {
                    params.add(cstr(q));
                    q = cstrEnd(q);
                }
            }
            int codeSize = u16(q);
            int bodyStart = next;
            String body = new Scope(bodyStart, bodyStart + codeSize, indent + 1, regs).run();
            String header = name.isEmpty() ? "function (" : "function " + name + "(";
            String fn = header + String.join(", ", params) + ") {\n" + body
                    + "    ".repeat(Math.max(0, indent)) + "}";
            if (name.isEmpty()) {
                stack.push(fn);
            } else {
                add(pos, fn);
            }
            return codeSize;
        }

        private void decodePush(int pl, int endOfAction) {
            int p = pl;
            while (p < endOfAction) {
                int type = u8(p++);
                switch (type) {
                    case 0:
                        stack.push('"' + escape(cstr(p)) + '"');
                        p = cstrEnd(p);
                        break;
                    case 1: {
                        int bits = (int) u32(p);
                        stack.push(fmt(Float.intBitsToFloat(bits)));
                        p += 4;
                        break;
                    }
                    case 2:
                        stack.push("null");
                        break;
                    case 3:
                        stack.push("undefined");
                        break;
                    case 4:
                        stack.push(regName(u8(p)));
                        p += 1;
                        break;
                    case 5:
                        stack.push(u8(p) != 0 ? "true" : "false");
                        p += 1;
                        break;
                    case 6: {
                        long lo = u32(p);
                        long hi = u32(p + 4);
                        stack.push(fmt(Double.longBitsToDouble((hi << 32) | lo)));
                        p += 8;
                        break;
                    }
                    case 7:
                        stack.push(Integer.toString((int) u32(p)));
                        p += 4;
                        break;
                    case 8:
                        stack.push(constRef(u8(p)));
                        p += 1;
                        break;
                    case 9:
                        stack.push(constRef(u16(p)));
                        p += 2;
                        break;
                    default:
                        return;
                }
            }
        }

        private String[] popArgc() {
            String n = pop();
            int c;
            try {
                c = Integer.parseInt(n.trim());
            } catch (NumberFormatException e) {
                c = 0;
            }
            String[] a = new String[c];
            for (int i = 0; i < c; i++) {
                a[i] = pop();
            }
            return a;
        }

        private void bin(String op) {
            String b = pop();
            String a = pop();
            stack.push("(" + a + " " + op + " " + b + ")");
        }

        private List<Structured.Block> buildBlocks() {
            java.util.TreeSet<Integer> leaders = new java.util.TreeSet<>();
            leaders.add(start);
            for (int[] in : insns) {
                Integer term = termAt.get(in[0]);
                if (term != null) {
                    leaders.add(in[0] + in[1]);
                    Integer t = targetAt.get(in[0]);
                    if (t != null) {
                        leaders.add(t);
                    }
                }
            }
            List<Structured.Block> blocks = new ArrayList<>();
            Structured.Block cur = null;
            for (int[] in : insns) {
                int p = in[0];
                if (cur == null || leaders.contains(p)) {
                    cur = new Structured.Block();
                    cur.start = p;
                    blocks.add(cur);
                }
                List<String> s = stmtsAt.get(p);
                if (s != null) {
                    cur.stmts.addAll(s);
                }
                Integer term = termAt.get(p);
                if (term != null) {
                    cur.term = term;
                    cur.target = targetAt.getOrDefault(p, -1);
                    String[] c = condAt.get(p);
                    if (c != null) {
                        cur.fallCond = c[0];
                        cur.takenCond = c[1];
                    }
                    cur = null;
                }
            }
            return blocks;
        }

        private String constRef(int i) {
            return i >= 0 && i < cpool.length ? cpool[i] : "const" + i;
        }

        private String varRef(String name) {
            return unquote(name);
        }

        private String memberRef(String obj, String name) {
            String n = unquote(name);
            if (n.matches("[A-Za-z_$][A-Za-z0-9_$]*")) {
                return obj + "." + n;
            }
            return obj + "[" + name + "]";
        }
    }

    private static String unquote(String s) {
        if (s.length() >= 2 && s.charAt(0) == '"' && s.charAt(s.length() - 1) == '"') {
            return s.substring(1, s.length() - 1);
        }
        return s;
    }

    private static String negate(String cond) {
        if (cond.startsWith("!(") && cond.endsWith(")")) {
            return cond.substring(2, cond.length() - 1);
        }
        String[][] flips = {{" == ", " != "}, {" != ", " == "}, {" < ", " >= "}, {" >= ", " < "},
                {" > ", " <= "}, {" <= ", " > "}, {" === ", " !== "}};
        for (String[] f : flips) {
            if (cond.contains(f[0])) {
                return cond.replace(f[0], f[1]);
            }
        }
        return "!(" + cond + ")";
    }

    private static String fmt(double d) {
        if (d == Math.rint(d) && !Double.isInfinite(d)) {
            return Long.toString((long) d);
        }
        return Double.toString(d);
    }

    private static String escape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n")
                .replace("\r", "\\r").replace("\t", "\\t");
    }
}
