package swf.decompiler;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import swf.abc.AbcClassInfo;
import swf.abc.AbcConstantPool;
import swf.abc.AbcFile;
import swf.abc.AbcInstanceInfo;
import swf.abc.AbcMethodBody;
import swf.abc.AbcMethodInfo;
import swf.abc.AbcTrait;
import swf.abc.Avm2Instruction;

/**
 * A self-contained AVM2 -&gt; ActionScript 3 decompiler. No external tools.
 *
 * Declarations (packages, classes, extends/implements, typed fields, method signatures) are
 * reconstructed directly from the ABC instance, class and trait tables. Method bodies are
 * reconstructed by simulating the operand stack to rebuild expressions, then the basic-block graph
 * is structured into if / else / while where the control flow is reducible, falling back to
 * labelled goto otherwise so the output is always faithful to the byte code.
 */
public final class As3Decompiler {

    private final AbcFile abc;
    private final AbcConstantPool pool;

    private boolean withMarks = false;

    private final java.util.Set<String> collectedImports = new java.util.TreeSet<>();

    public As3Decompiler(AbcFile abc) {
        this.abc = abc;
        this.pool = abc.pool;
    }

    /**
     * When enabled, each statement line is prefixed with an invisible source address marker
     * ({@code <addr>}) so the ActionScript panel can map cursor addresses to lines. Stripped from
     * all other output.
     */
    public As3Decompiler withSourceMarks(boolean b) {
        this.withMarks = b;
        return this;
    }

    static final char MARK_START = '\u0001';
    static final char MARK_END = '\u0002';

    static String mark(long addr) {
        return MARK_START + Long.toString(addr) + MARK_END;
    }

    static String stripMarks(String text) {
        return text.replaceAll("\u0001[0-9]+\u0002", "");
    }

    private String finish(String text) {
        return withMarks ? text : stripMarks(text);
    }

    /** Decompiles every class in the ABC into ActionScript source. */
    public String decompile(byte[] image) {
        StringBuilder sb = new StringBuilder();
        sb.append("// Decompiled from ABC by ghidra-swf (self-contained AVM2 decompiler)\n");
        if (abc.tagName != null && !abc.tagName.isEmpty()) {
            sb.append("// tag: ").append(abc.tagName).append('\n');
        }
        sb.append('\n');
        for (int i = 0; i < abc.instances.length; i++) {
            sb.append(decompileClass(i, image)).append('\n');
        }
        return finish(sb.toString().replace(FIND_PREFIX, ""));
    }

    /**
     * Collects the fully-qualified class names this ABC imports: every external type the decompiler
     * would emit an {@code import} declaration for, unioned across all classes. Used to populate
     * Ghidra's Imports node.
     */
    public java.util.Set<String> collectImports(byte[] image) {
        collectedImports.clear();
        for (int i = 0; i < abc.instances.length; i++) {
            decompileClass(i, image);
        }
        return new java.util.TreeSet<>(collectedImports);
    }

    /**
     * Decompiles a single method body to ActionScript statements, prefixed by its resolved name and
     * signature. Used to annotate Ghidra functions.
     */
    public String decompileMethod(int methodIndex, byte[] image) {
        StringBuilder sb = new StringBuilder();
        sb.append(abc.getMethodName(methodIndex)).append(' ')
                .append(abc.getMethodSignature(methodIndex)).append(" {\n");
        sb.append(bodyText(methodIndex, image, 1));
        sb.append("}");
        return finish(cleanup(sb.toString().replace(FIND_PREFIX, "")));
    }

    /** Decompiles one class (by ABC instance index) to a full package/class unit. */
    public String decompileClass(int index, byte[] image) {
        AbcInstanceInfo inst = abc.instances[index];
        AbcClassInfo cls = abc.classes[index];
        String qname = pool.multinameToString(inst.nameIndex);
        String pkg = packageOf(qname);
        String simple = simpleName(qname);
        boolean isInterface = (inst.flags & AbcInstanceInfo.FLAG_INTERFACE) != 0;

        StringBuilder sb = new StringBuilder();
        sb.append("package ").append(pkg).append(" {\n");

        String kind = isInterface ? "interface" : "class";
        StringBuilder decl = new StringBuilder("    public ");
        if ((inst.flags & AbcInstanceInfo.FLAG_FINAL) != 0) {
            decl.append("final ");
        }
        if ((inst.flags & AbcInstanceInfo.FLAG_SEALED) == 0 && !isInterface) {
            decl.append("dynamic ");
        }
        decl.append(kind).append(' ').append(simple);
        String superName = pool.multinameToString(inst.superNameIndex);
        if (!superName.isEmpty() && !superName.equals("*") && !isInterface) {
            decl.append(" extends ").append(superName);
        }
        if (inst.interfaces.length > 0) {
            decl.append(isInterface ? " extends " : " implements ");
            for (int i = 0; i < inst.interfaces.length; i++) {
                if (i > 0) {
                    decl.append(", ");
                }
                decl.append(pool.multinameToString(inst.interfaces[i]));
            }
        }
        sb.append(decl).append(" {\n");

        for (AbcTrait t : cls.traits) {
            sb.append(memberFor(t, image, true, simple));
        }
        sb.append(constructorFor(inst, simple, image));
        for (AbcTrait t : inst.traits) {
            sb.append(memberFor(t, image, false, simple));
        }

        sb.append("    }\n");
        sb.append("}\n");
        return finish(cleanup(withImports(pkg, sb.toString().replace(FIND_PREFIX, ""))));
    }

    // Matches a fully-qualified type reference: one or more lowercase package
    // segments followed by a single uppercase-initial class segment, e.g.
    // flash.events.Event. Trailing members (".CLICK") are left as-is because
    // the class segment is the first uppercase one.
    private static final java.util.regex.Pattern FQ_TYPE = java.util.regex.Pattern
            .compile("(?<![\\w.])((?:[a-z_]\\w*\\.)+[A-Z]\\w*)(?![\\w])");

    /**
     * Rewrites a decompiled class unit to use {@code import} declarations: every fully-qualified
     * class reference is collected, emitted as an import inside the package block, and (when its
     * simple name is unambiguous) shortened to that simple name throughout the body — as a real
     * ActionScript source file would be written. String literals are left untouched.
     */
    private String withImports(String pkg, String unit) {
        String masked = maskStrings(unit);
        java.util.Set<String> fqns = new java.util.TreeSet<>();
        java.util.Map<String, java.util.Set<String>> bySimple = new java.util.HashMap<>();
        java.util.regex.Matcher m = FQ_TYPE.matcher(masked);
        while (m.find()) {
            String fq = m.group(1);
            String fqPkg = packageOf(fq);
            if (fqPkg.isEmpty() || fqPkg.equals(pkg)) {
                continue; // top-level or same package: no import needed
            }
            fqns.add(fq);
            bySimple.computeIfAbsent(simpleName(fq), k -> new java.util.HashSet<>()).add(fq);
        }
        collectedImports.addAll(fqns);
        if (fqns.isEmpty()) {
            return unit;
        }
        // Shorten unambiguous references (single FQ for a given simple name).
        String body = shortenOutsideStrings(unit, fqns, bySimple);
        StringBuilder imports = new StringBuilder();
        for (String fq : fqns) {
            imports.append("    import ").append(fq).append(";\n");
        }
        int brace = body.indexOf("{\n");
        if (brace < 0) {
            return body;
        }
        return body.substring(0, brace + 2) + imports + body.substring(brace + 2);
    }

    private String shortenOutsideStrings(String text, java.util.Set<String> fqns,
            java.util.Map<String, java.util.Set<String>> bySimple) {
        // Only shorten FQ names whose simple name maps to exactly one FQ.
        java.util.List<String> ordered = new java.util.ArrayList<>(fqns);
        ordered.sort((a, b) -> b.length() - a.length()); // longest first
        String[] parts = splitStrings(text);
        for (int i = 0; i < parts.length; i += 2) { // even indices are code, odd are strings
            String code = parts[i];
            for (String fq : ordered) {
                if (bySimple.get(simpleName(fq)).size() == 1) {
                    code = code.replaceAll(
                            "(?<![\\w.])" + java.util.regex.Pattern.quote(fq) + "(?![\\w])",
                            simpleName(fq));
                }
            }
            parts[i] = code;
        }
        return String.join("", parts);
    }

    /** Splits into alternating code / string-literal segments (string at odd indices). */
    private static String[] splitStrings(String text) {
        java.util.List<String> parts = new java.util.ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean inStr = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (!inStr && c == '"') {
                parts.add(cur.toString());
                cur.setLength(0);
                cur.append(c);
                inStr = true;
            } else if (inStr && c == '"' && text.charAt(i - 1) != '\\') {
                cur.append(c);
                parts.add(cur.toString());
                cur.setLength(0);
                inStr = false;
            } else {
                cur.append(c);
            }
        }
        parts.add(cur.toString());
        if (parts.size() % 2 == 0) {
            parts.add("");
        }
        return parts.toArray(new String[0]);
    }

    private static String maskStrings(String text) {
        String[] parts = splitStrings(text);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < parts.length; i++) {
            sb.append(i % 2 == 0 ? parts[i] : "\"\"");
        }
        return sb.toString();
    }

    private String constructorFor(AbcInstanceInfo inst, String simple, byte[] image) {
        AbcMethodInfo mi = methodInfo(inst.initMethodIndex);
        if (mi == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("        public function ").append(simple).append('(').append(params(mi))
                .append(") {\n");
        sb.append(bodyText(inst.initMethodIndex, image, 3));
        sb.append("        }\n");
        return sb.toString();
    }

    private String memberFor(AbcTrait t, byte[] image, boolean isStatic, String owner) {
        String name = pool.multinameLocalName(t.nameIndex);
        String mods = "        public " + (isStatic ? "static " : "");
        switch (t.kind) {
            case AbcTrait.KIND_SLOT:
            case AbcTrait.KIND_CONST: {
                String type = t.typeOrIndex == 0 ? "*" : pool.multinameToString(t.typeOrIndex);
                String kw = t.kind == AbcTrait.KIND_CONST ? "const" : "var";
                return mods + kw + ' ' + name + ':' + type + ";\n";
            }
            case AbcTrait.KIND_METHOD:
            case AbcTrait.KIND_GETTER:
            case AbcTrait.KIND_SETTER: {
                AbcMethodInfo mi = methodInfo(t.typeOrIndex);
                String ret = mi == null || mi.returnTypeIndex == 0
                        ? "*"
                        : pool.multinameToString(mi.returnTypeIndex);
                String accessor = t.kind == AbcTrait.KIND_GETTER
                        ? "get "
                        : t.kind == AbcTrait.KIND_SETTER ? "set " : "";
                StringBuilder sb = new StringBuilder();
                sb.append(mods).append("function ").append(accessor).append(name).append('(')
                        .append(mi == null ? "" : params(mi)).append("):").append(ret)
                        .append(" {\n");
                sb.append(bodyText(t.typeOrIndex, image, 3));
                sb.append("        }\n");
                return sb.toString();
            }
            case AbcTrait.KIND_CLASS:
                return mods + "// nested class " + name + "\n";
            default:
                return "";
        }
    }

    private String params(AbcMethodInfo mi) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < mi.paramTypes.length; i++) {
            if (i > 0) {
                sb.append(", ");
            }
            String pname = paramName(mi, i);
            if (pname == null) {
                pname = "param" + (i + 1);
            }
            String type = mi.paramTypes[i] == 0 ? "*" : pool.multinameToString(mi.paramTypes[i]);
            sb.append(pname).append(':').append(type);
        }
        if ((mi.flags & AbcMethodInfo.NEED_REST) != 0) {
            sb.append(mi.paramTypes.length > 0 ? ", " : "").append("...rest");
        }
        return sb.toString();
    }

    private String paramName(AbcMethodInfo mi, int i) {
        if (mi.paramNameIndexes.length == mi.paramTypes.length) {
            String n = pool.getString(mi.paramNameIndexes[i]);
            if (!n.isEmpty()) {
                return cleanName(n);
            }
        }
        return null;
    }

    /** Strips debug decorations like "pkg_fla:MainTimeline/foo" down to "foo". */
    private static String cleanName(String n) {
        int slash = n.lastIndexOf('/');
        if (slash >= 0) {
            n = n.substring(slash + 1);
        }
        int colon = n.lastIndexOf(':');
        if (colon >= 0) {
            n = n.substring(colon + 1);
        }
        return n.isEmpty() ? "arg" : n;
    }

    private String bodyText(int methodIndex, byte[] image, int indentLevel) {
        AbcMethodBody body = abc.getBodyForMethod(methodIndex);
        if (body == null) {
            return indent(indentLevel) + "// (no body / abstract)\n";
        }
        try {
            List<Avm2Instruction> insns = Avm2Instruction.decode(image, body.codeOffset,
                    body.codeLength);
            return new MethodDecompiler(methodIndex, body, insns, indentLevel).run();
        } catch (Exception e) {
            return indent(indentLevel) + "// body decode failed: " + e + "\n";
        }
    }

    private AbcMethodInfo methodInfo(int index) {
        return index >= 0 && index < abc.methods.length ? abc.methods[index] : null;
    }

    private static String packageOf(String qname) {
        int dot = qname.lastIndexOf('.');
        return dot < 0 ? "" : qname.substring(0, dot);
    }

    private static String simpleName(String qname) {
        int dot = qname.lastIndexOf('.');
        return dot < 0 ? qname : qname.substring(dot + 1);
    }

    static String indent(int level) {
        return "    ".repeat(Math.max(0, level));
    }

    /** Removes empty {@code else { }} blocks left by conditional structuring. */
    static String cleanup(String text) {
        String prev;
        do {
            prev = text;
            text = text.replaceAll("\\} else \\{\\n\\s*\\}", "}");
        } while (!text.equals(prev));
        return text;
    }

    private static final String FIND_PREFIX = "@@find@@";

    private static String escape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n")
                .replace("\r", "\\r").replace("\t", "\\t");
    }

    /**
     * Reconstructs one method body: stack simulation to rebuild expressions, basic-block
     * construction, then structured emission.
     */
    private final class MethodDecompiler {
        private final int methodIndex;
        private final AbcMethodBody body;
        private final List<Avm2Instruction> insns;
        private final int indentLevel;

        private final Deque<String> stack = new ArrayDeque<>();
        private final Map<Integer, List<String>> stmtsAt = new HashMap<>();
        private final Map<Integer, String[]> condAt = new HashMap<>();
        private final Map<Integer, Integer> targetAt = new HashMap<>();
        private final Map<Integer, Integer> termAt = new HashMap<>();
        private final Map<Integer, int[]> switchAt = new HashMap<>();

        MethodDecompiler(int methodIndex, AbcMethodBody body, List<Avm2Instruction> insns,
                int indentLevel) {
            this.methodIndex = methodIndex;
            this.body = body;
            this.insns = insns;
            this.indentLevel = indentLevel;
        }

        String run() {
            for (Avm2Instruction in : insns) {
                step(in);
            }
            List<Structured.Block> bs = buildBlocks();
            List<Structured.Try> tries = new ArrayList<>();
            for (AbcMethodBody.ExceptionInfo ex : body.exceptions) {
                String decl;
                if (ex.typeIndex == 0) {
                    decl = "finally";
                } else {
                    String type = pool.multinameToString(ex.typeIndex);
                    String var = pool.multinameLocalName(ex.varNameIndex);
                    decl = "catch (" + (var.isEmpty() ? "e" : var) + ":" + type + ")";
                }
                tries.add(new Structured.Try((int) ex.from, (int) ex.to, (int) ex.target, decl));
            }
            return new Structured(bs, body.codeLength, indentLevel, tries).run();
        }

        private void add(int pos, String stmt) {
            if (isSelfAssign(stmt)) {
                return; // drop redundant "x = x;" produced by dup/coerce patterns
            }
            stmtsAt.computeIfAbsent(pos, k -> new ArrayList<>())
                    .add(mark(body.codeOffset + pos) + stmt);
        }

        private boolean isSelfAssign(String s) {
            int eq = s.indexOf(" = ");
            return eq > 0 && s.endsWith(";")
                    && s.substring(0, eq).equals(s.substring(eq + 3, s.length() - 1));
        }

        private List<Structured.Block> buildBlocks() {
            Set<Integer> leaders = new java.util.TreeSet<>();
            leaders.add(0);
            // Exception handler boundaries must start blocks so try/catch can
            // be structured over whole blocks.
            for (AbcMethodBody.ExceptionInfo ex : body.exceptions) {
                leaders.add((int) ex.from);
                leaders.add((int) ex.to);
                leaders.add((int) ex.target);
            }
            for (Avm2Instruction in : insns) {
                Integer term = termAt.get(in.codePos);
                if (term != null) {
                    leaders.add(in.codePos + in.length);
                    Integer t = targetAt.get(in.codePos);
                    if (t != null) {
                        leaders.add(t);
                    }
                    int[] sw = switchAt.get(in.codePos);
                    if (sw != null) {
                        for (int x : sw) {
                            leaders.add(x);
                        }
                    }
                }
            }
            List<Structured.Block> bs = new ArrayList<>();
            Structured.Block cur = null;
            for (Avm2Instruction in : insns) {
                if (cur == null || leaders.contains(in.codePos)) {
                    cur = new Structured.Block();
                    cur.start = in.codePos;
                    bs.add(cur);
                }
                List<String> s = stmtsAt.get(in.codePos);
                if (s != null) {
                    cur.stmts.addAll(s);
                }
                Integer term = termAt.get(in.codePos);
                if (term != null) {
                    cur.term = term;
                    cur.target = targetAt.getOrDefault(in.codePos, -1);
                    String[] c = condAt.get(in.codePos);
                    if (c != null) {
                        cur.fallCond = c[0];
                        cur.takenCond = c[1];
                    }
                    cur.switchTargets = switchAt.get(in.codePos);
                    cur = null;
                }
            }
            return bs;
        }
        private String local(int i) {
            if (i == 0) {
                return "this";
            }
            AbcMethodInfo mi = methodInfo(methodIndex);
            if (mi != null && i <= mi.paramTypes.length) {
                String n = paramName(mi, i - 1);
                return n != null ? n : "param" + i;
            }
            return "loc" + i;
        }

        private String pop() {
            return stack.isEmpty() ? "undefined" : stack.pop();
        }

        private String[] popArgs(int n) {
            String[] a = new String[n];
            for (int j = n - 1; j >= 0; j--) {
                a[j] = pop();
            }
            return a;
        }

        private String argList(String[] a) {
            return String.join(", ", a);
        }

        private void step(Avm2Instruction in) {
            int op = in.opcode;
            int[] o = in.operands;
            int pos = in.codePos;
            switch (op) {
                case 0x24:
                case 0x25:
                    stack.push(Integer.toString(o[0]));
                    break;
                case 0x2d:
                    stack.push(intVal(o[0]));
                    break;
                case 0x2e:
                    stack.push(uintVal(o[0]));
                    break;
                case 0x2f:
                    stack.push(doubleVal(o[0]));
                    break;
                case 0x22:
                    stack.push(floatVal(o[0]));
                    break;
                case 0x54:
                    stack.push("float4#" + o[0]);
                    break;
                case 0x2c:
                    stack.push('"' + escape(pool.getString(o[0])) + '"');
                    break;
                case 0x26:
                    stack.push("true");
                    break;
                case 0x27:
                    stack.push("false");
                    break;
                case 0x20:
                    stack.push("null");
                    break;
                case 0x21:
                    stack.push("undefined");
                    break;
                case 0x28:
                    stack.push("NaN");
                    break;
                case 0x31:
                    stack.push(pool.getNamespaceName(o[0]));
                    break;
                case 0xd0:
                    stack.push(local(0));
                    break;
                case 0xd1:
                    stack.push(local(1));
                    break;
                case 0xd2:
                    stack.push(local(2));
                    break;
                case 0xd3:
                    stack.push(local(3));
                    break;
                case 0x62:
                    stack.push(local(o[0]));
                    break;
                case 0xd4:
                    add(pos, local(0) + " = " + pop() + ";");
                    break;
                case 0xd5:
                    add(pos, local(1) + " = " + pop() + ";");
                    break;
                case 0xd6:
                    add(pos, local(2) + " = " + pop() + ";");
                    break;
                case 0xd7:
                    add(pos, local(3) + " = " + pop() + ";");
                    break;
                case 0x63:
                    add(pos, local(o[0]) + " = " + pop() + ";");
                    break;
                case 0x2a:
                    stack.push(stack.isEmpty() ? "undefined" : stack.peek());
                    break;
                case 0x29: {
                    String t = pop();
                    if (hasSideEffect(t)) {
                        add(pos, t + ";");
                    }
                    break;
                }
                case 0x30:
                    pop();
                    break;
                case 0x1d:
                case 0x1c:
                    break;
                case 0x64:
                    stack.push("global");
                    break;
                case 0x65:
                    stack.push("this");
                    break;
                case 0x60:
                    stack.push(pool.multinameToString(o[0]));
                    break;
                case 0x5d:
                case 0x5e:
                case 0x5f:
                    stack.push(FIND_PREFIX + pool.multinameLocalName(o[0]));
                    break;
                case 0x66:
                    stack.push(member(pop(), pool.multinameLocalName(o[0])));
                    break;
                case 0x61:
                case 0x68: {
                    String val = pop();
                    String obj = pop();
                    add(pos, member(obj, pool.multinameLocalName(o[0])) + " = " + val + ";");
                    break;
                }
                case 0x6a:
                    stack.push("delete " + member(pop(), pool.multinameLocalName(o[0])));
                    break;
                case 0x46:
                case 0x4c: {
                    String[] a = popArgs(o[1]);
                    stack.push(callExpr(pop(), pool.multinameLocalName(o[0]), a));
                    break;
                }
                case 0x4f: {
                    String[] a = popArgs(o[1]);
                    add(pos, callExpr(pop(), pool.multinameLocalName(o[0]), a) + ";");
                    break;
                }
                case 0x45:
                case 0x4e: {
                    String[] a = popArgs(o[1]);
                    pop();
                    String call = "super." + pool.multinameLocalName(o[0]) + "(" + argList(a) + ")";
                    if (op == 0x4e) {
                        add(pos, call + ";");
                    } else {
                        stack.push(call);
                    }
                    break;
                }
                case 0x41: {
                    String[] a = popArgs(o[0]);
                    pop();
                    stack.push(pop() + "(" + argList(a) + ")");
                    break;
                }
                case 0x42: {
                    String[] a = popArgs(o[0]);
                    stack.push("new " + pop() + "(" + argList(a) + ")");
                    break;
                }
                case 0x4a: {
                    String[] a = popArgs(o[1]);
                    stack.push("new " + member(pop(), pool.multinameLocalName(o[0])) + "("
                            + argList(a) + ")");
                    break;
                }
                case 0x49: {
                    String[] a = popArgs(o[0]);
                    pop();
                    add(pos, "super(" + argList(a) + ");");
                    break;
                }
                case 0x53: {
                    String[] a = popArgs(o[0]);
                    stack.push(pop() + ".<" + argList(a) + ">");
                    break;
                }
                case 0x55: {
                    String[] pairs = popArgs(o[0] * 2);
                    StringBuilder x = new StringBuilder("{");
                    for (int j = 0; j < pairs.length; j += 2) {
                        if (j > 0) {
                            x.append(", ");
                        }
                        x.append(pairs[j]).append(": ").append(pairs[j + 1]);
                    }
                    stack.push(x.append("}").toString());
                    break;
                }
                case 0x56:
                    stack.push("[" + argList(popArgs(o[0])) + "]");
                    break;
                case 0x6c:
                    stack.push(member(pop(), "slot" + o[0]));
                    break;
                case 0x6d: {
                    String val = pop();
                    add(pos, member(pop(), "slot" + o[0]) + " = " + val + ";");
                    break;
                }
                case 0x80:
                case 0x82:
                case 0x83:
                case 0x84:
                case 0x85:
                case 0x88:
                case 0x89:
                case 0x73:
                case 0x74:
                case 0x75:
                case 0x76:
                case 0x70:
                case 0x77:
                case 0x81:
                    break;
                case 0x90:
                    stack.push("-(" + pop() + ")");
                    break;
                case 0x96:
                    stack.push("!(" + pop() + ")");
                    break;
                case 0x97:
                    stack.push("~(" + pop() + ")");
                    break;
                case 0x91:
                    stack.push("(" + pop() + " + 1)");
                    break;
                case 0x93:
                    stack.push("(" + pop() + " - 1)");
                    break;
                case 0x95:
                    stack.push("typeof(" + pop() + ")");
                    break;
                case 0xa0:
                    binary("+");
                    break;
                case 0xa1:
                    binary("-");
                    break;
                case 0xa2:
                    binary("*");
                    break;
                case 0xa3:
                    binary("/");
                    break;
                case 0xa4:
                    binary("%");
                    break;
                case 0xa5:
                    binary("<<");
                    break;
                case 0xa6:
                    binary(">>");
                    break;
                case 0xa7:
                    binary(">>>");
                    break;
                case 0xa8:
                    binary("&");
                    break;
                case 0xa9:
                    binary("|");
                    break;
                case 0xaa:
                    binary("^");
                    break;
                case 0xab:
                    binary("==");
                    break;
                case 0xac:
                    binary("===");
                    break;
                case 0xad:
                    binary("<");
                    break;
                case 0xae:
                    binary("<=");
                    break;
                case 0xaf:
                    binary(">");
                    break;
                case 0xb0:
                    binary(">=");
                    break;
                case 0xb1:
                    binary("instanceof");
                    break;
                case 0xb4:
                    binary("in");
                    break;
                case 0xc5:
                    binary("+");
                    break;
                case 0xc6:
                    binary("-");
                    break;
                case 0xc7:
                    binary("*");
                    break;
                case 0xb3: {
                    String type = pop();
                    stack.push("(" + pop() + " is " + type + ")");
                    break;
                }
                case 0xb2:
                    stack.push("(" + pop() + " is " + pool.multinameToString(o[0]) + ")");
                    break;
                case 0x87: {
                    String type = pop();
                    stack.push("(" + pop() + " as " + type + ")");
                    break;
                }
                case 0x48:
                    add(pos, "return " + pop() + ";");
                    termAt.put(pos, Structured.RET);
                    break;
                case 0x47:
                    add(pos, "return;");
                    termAt.put(pos, Structured.RET);
                    break;
                case 0x03:
                    add(pos, "throw " + pop() + ";");
                    termAt.put(pos, Structured.THROW);
                    break;
                case 0x10:
                    termAt.put(pos, Structured.JUMP);
                    targetAt.put(pos, in.branchTarget());
                    break;
                case 0x11:
                    cond(pos, in, unary(pop(), false));
                    break;
                case 0x12:
                    cond(pos, in, unary(pop(), true));
                    break;
                case 0x13:
                    cmpCond(pos, in, "==", "!=");
                    break;
                case 0x14:
                    cmpCond(pos, in, "!=", "==");
                    break;
                case 0x15:
                    cmpCond(pos, in, "<", ">=");
                    break;
                case 0x16:
                    cmpCond(pos, in, "<=", ">");
                    break;
                case 0x17:
                    cmpCond(pos, in, ">", "<=");
                    break;
                case 0x18:
                    cmpCond(pos, in, ">=", "<");
                    break;
                case 0x19:
                    cmpCond(pos, in, "===", "!==");
                    break;
                case 0x1a:
                    cmpCond(pos, in, "!==", "===");
                    break;
                case 0x0c:
                    cmpCond(pos, in, ">=", "<");
                    break;
                case 0x0d:
                    cmpCond(pos, in, ">", "<=");
                    break;
                case 0x0e:
                    cmpCond(pos, in, "<=", ">");
                    break;
                case 0x0f:
                    cmpCond(pos, in, "<", ">=");
                    break;
                case 0x1b: {
                    String sel = pop();
                    add(pos, " sw:" + sel);
                    termAt.put(pos, Structured.SWITCH);
                    switchAt.put(pos, in.switchTargets);
                    break;
                }
                case 0xef:
                case 0xf0:
                case 0xf1:
                case 0xf3:
                case 0x09:
                case 0x02:
                    break;
                default:
                    if (in.op == null) {
                        add(pos, "// db 0x" + Integer.toHexString(op));
                    }
                    break;
            }
        }

        private void binary(String opStr) {
            String b = pop();
            String a = pop();
            stack.push("(" + a + " " + opStr + " " + b + ")");
        }

        private void cmpCond(int pos, Avm2Instruction in, String takenOp, String fallOp) {
            String b = pop();
            String a = pop();
            condAt.put(pos, new String[]{a + " " + fallOp + " " + b, a + " " + takenOp + " " + b});
            termAt.put(pos, Structured.COND);
            targetAt.put(pos, in.branchTarget());
        }

        private void cond(int pos, Avm2Instruction in, String[] fallTaken) {
            condAt.put(pos, fallTaken);
            termAt.put(pos, Structured.COND);
            targetAt.put(pos, in.branchTarget());
        }

        private String[] unary(String x, boolean iffalse) {
            return iffalse ? new String[]{x, "!(" + x + ")"} : new String[]{"!(" + x + ")", x};
        }

        private String member(String obj, String name) {
            return obj.startsWith(FIND_PREFIX) ? name : obj + "." + name;
        }

        private String callExpr(String obj, String name, String[] args) {
            return obj.startsWith(FIND_PREFIX)
                    ? name + "(" + argList(args) + ")"
                    : obj + "." + name + "(" + argList(args) + ")";
        }

        private boolean hasSideEffect(String expr) {
            return expr.contains("(") || expr.startsWith("new ") || expr.startsWith("delete ");
        }

        private String intVal(int i) {
            return i > 0 && i < pool.ints.length ? Integer.toString(pool.ints[i]) : "0";
        }

        private String uintVal(int i) {
            return i > 0 && i < pool.uints.length ? Long.toString(pool.uints[i]) : "0";
        }

        private String doubleVal(int i) {
            if (i > 0 && i < pool.doubles.length) {
                double d = pool.doubles[i];
                if (d == Math.rint(d) && !Double.isInfinite(d)) {
                    return Long.toString((long) d);
                }
                return Double.toString(d);
            }
            return "0";
        }

        private String floatVal(int i) {
            return i > 0 && i < pool.floats.length ? pool.floats[i] + "f" : "0f";
        }
    }
}
