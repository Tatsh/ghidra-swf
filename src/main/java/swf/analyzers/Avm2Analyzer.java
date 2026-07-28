package swf.analyzers;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import swf.abc.AbcFile;
import swf.abc.AbcMethodBody;
import swf.format.SwfFile;
import swf.format.SwfTag;
import swf.format.SwfTagTypes;

/**
 * Locates AVM2 method bodies in every DoABC/DoABC2 tag, creates a function at each body's code
 * entry with its fully-qualified ActionScript name, records the signature and stack/local frame
 * sizes as comments, then disassembles.
 *
 * The analyzer is the authority on operand values: SLEIGH decodes only the low bits of LEB128
 * operands, so this pass would (in a later revision) also annotate each constant-pool reference.
 * For now it establishes correct functions and names, which is what drives Ghidra's navigation and
 * the decompiler.
 */
public class Avm2Analyzer extends AbstractAnalyzer {

    private static final String NAME = "SWF ActionScript (AVM2) functions";
    private static final String DESCRIPTION = "Parses ABC blocks in a SWF, creates functions with qualified ActionScript "
            + "names at each method body, and disassembles the byte code.";

    public Avm2Analyzer() {
        super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
        setDefaultEnablement(true);
        setSupportsOneTimeAnalysis();
    }

    @Override
    public boolean canAnalyze(Program program) {
        return "AVM2".equals(program.getLanguage().getProcessor().toString());
    }

    @Override
    public boolean getDefaultEnablement(Program program) {
        return true;
    }

    @Override
    public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
            throws CancelledException {
        byte[] image = readImage(program);
        if (image == null) {
            log.appendMsg("AVM2: could not read program image");
            return false;
        }

        SwfFile swf;
        try {
            swf = SwfFile.parse(image);
        } catch (IOException e) {
            log.appendMsg("AVM2: SWF re-parse failed: " + e.getMessage());
            return false;
        }

        String documentClass = readDocumentClassName(image, swf);
        EntryState entry = new EntryState();
        Map<String, Namespace> nsCache = new HashMap<>();
        int functions = 0;
        for (SwfTag tag : swf.getTagsRecursive()) {
            monitor.checkCancelled();
            if (tag.getCode() != SwfTagTypes.DO_ABC && tag.getCode() != SwfTagTypes.DO_ABC2) {
                continue;
            }
            functions += processAbcTag(program, image, tag, documentClass, entry, nsCache, monitor,
                    log);
        }
        applyEntryPoint(program, entry, log);
        ghidra.util.Msg.info(this,
                "AVM2: created " + functions + " function(s) from ABC method bodies.");
        return true;
    }

    private int processAbcTag(Program program, byte[] image, SwfTag tag, String documentClass,
            EntryState entryState, Map<String, Namespace> nsCache, TaskMonitor monitor,
            MessageLog log) throws CancelledException {
        // DoABC2 has UI32 flags + null-terminated name before the ABC; DoABC starts immediately.
        long start = tag.getDataOffset();
        if (tag.getCode() == SwfTagTypes.DO_ABC2) {
            start += 4; // flags
            while (start < tag.getEndOffset() && image[(int) start] != 0) {
                start++;
            }
            start++; // skip the null terminator
        }

        AbcFile abc;
        try {
            abc = AbcFile.parse(image, start, tag.getEndOffset(), tag.getName());
        } catch (IOException e) {
            log.appendMsg("AVM2: ABC parse failed at 0x" + Long.toHexString(start) + ": "
                    + e.getMessage());
            return 0;
        }

        recordEntryCandidates(program, abc, documentClass, entryState);
        Map<Integer, String> methodClass = mapMethodsToClasses(abc);

        swf.decompiler.As3Decompiler decompiler = new swf.decompiler.As3Decompiler(abc);
        Listing listing = program.getListing();
        int count = 0;
        for (AbcMethodBody body : abc.bodies) {
            monitor.checkCancelled();
            Address entry = program.getAddressFactory().getDefaultAddressSpace()
                    .getAddress(body.codeOffset);

            String raw = abc.getMethodName(body.methodIndex);
            String classFqn = methodClass.get(body.methodIndex);
            Namespace namespace = null;
            String name;
            if (classFqn != null && !classFqn.isEmpty()) {
                namespace = resolveClassNamespace(program, classFqn, nsCache, log);
                String prefix = classFqn + "::";
                name = sanitize(raw.startsWith(prefix) ? raw.substring(prefix.length()) : raw);
            } else {
                name = sanitize(raw);
            }
            try {
                Function existing = listing.getFunctionAt(entry);
                if (existing == null) {
                    var range = new ghidra.program.model.address.AddressSet(entry,
                            entry.add(Math.max(0, body.codeLength - 1)));
                    if (namespace != null) {
                        program.getFunctionManager().createFunction(name, namespace, entry, range,
                                SourceType.IMPORTED);
                    } else {
                        program.getFunctionManager().createFunction(name, entry, range,
                                SourceType.IMPORTED);
                    }
                }
                String as = decompiler.decompileMethod(body.methodIndex, image);
                listing.setComment(entry, ghidra.program.model.listing.CommentType.PLATE,
                        String.format("max_stack=%d local_count=%d code_len=%d%n%n%s",
                                body.maxStack, body.localCount, body.codeLength, as));
                count++;
            } catch (Exception e) {
                log.appendMsg("AVM2: function creation failed at 0x"
                        + Long.toHexString(body.codeOffset) + ": " + e.getMessage());
            }

            // Disassemble the body byte range.
            Address end = entry.add(Math.max(0, body.codeLength - 1));
            DisassembleCommand cmd = new DisassembleCommand(entry,
                    new ghidra.program.model.address.AddressSet(entry, end), true);
            cmd.applyTo(program, monitor);

            annotateOperands(program, abc, body, image, monitor);
        }
        registerImports(program, decompiler.collectImports(image), log);
        fillUndefined(program, tag.getDataOffset(), tag.getEndOffset(), monitor);
        return count;
    }

    /**
     * Defines every byte left undefined in a range as a byte array. Method bodies are already
     * disassembled to instructions, so this covers the ABC header, constant pool, and info tables
     * that the analyzer does not treat as code — leaving nothing shown as {@code ??} in the
     * listing.
     */
    private void fillUndefined(Program program, long start, long end, TaskMonitor monitor) {
        if (end <= start) {
            return;
        }
        var space = program.getAddressFactory().getDefaultAddressSpace();
        Listing listing = program.getListing();
        try {
            var set = new ghidra.program.model.address.AddressSet(space.getAddress(start),
                    space.getAddress(end - 1));
            for (var range : listing.getUndefinedRanges(set, true, monitor)) {
                listing.createData(range.getMinAddress(),
                        new ghidra.program.model.data.ArrayDataType(
                                ghidra.program.model.data.ByteDataType.dataType,
                                (int) range.getLength(), 1));
            }
        } catch (Exception e) {
            // Best-effort: any bytes that cannot be defined stay undefined.
        }
    }

    /**
     * Registers each imported ActionScript class as a Ghidra external location so it appears under
     * the Imports node of the Symbol Tree. The class's package becomes the library name and its
     * simple name the label, e.g. the import {@code flash.events.Event} lists as {@code Event}
     * under {@code flash.events}.
     */
    private void registerImports(Program program, java.util.Set<String> imports, MessageLog log) {
        var external = program.getExternalManager();
        for (String fqn : imports) {
            int dot = fqn.lastIndexOf('.');
            if (dot <= 0) {
                continue; // top-level type: nothing to group under
            }
            String library = fqn.substring(0, dot);
            String simple = fqn.substring(dot + 1);
            try {
                external.addExtLocation(library, simple, null, SourceType.IMPORTED);
            } catch (ghidra.util.exception.DuplicateNameException e) {
                // Already registered from another ABC block or class; ignore.
            } catch (Exception e) {
                log.appendMsg("AVM2: import markup issue for " + fqn + ": " + e.getMessage());
            }
        }
    }

    /**
     * Adds EOL comments resolving each instruction's constant-pool operand to its true value/name
     * (SLEIGH shows only the low bits of LEB128 operands), and wires lookupswitch case targets as
     * references so they disassemble.
     */
    private void annotateOperands(Program program, AbcFile abc, AbcMethodBody body, byte[] image,
            TaskMonitor monitor) {
        Listing listing = program.getListing();
        var space = program.getAddressFactory().getDefaultAddressSpace();
        try {
            for (swf.abc.Avm2Instruction in : swf.abc.Avm2Instruction.decode(image, body.codeOffset,
                    body.codeLength)) {
                Address at = space.getAddress(body.codeOffset + in.codePos);
                String note = resolveOperand(abc, in);
                if (note != null) {
                    listing.setComment(at, ghidra.program.model.listing.CommentType.EOL, note);
                }
                if (in.switchTargets != null) {
                    StringBuilder sb = new StringBuilder("lookupswitch ->");
                    for (int t : in.switchTargets) {
                        Address tgt = space.getAddress(body.codeOffset + t);
                        sb.append(' ').append(tgt);
                        program.getReferenceManager().addMemoryReference(at, tgt,
                                ghidra.program.model.symbol.RefType.COMPUTED_JUMP,
                                SourceType.ANALYSIS, 0);
                        new DisassembleCommand(tgt, null, true).applyTo(program, monitor);
                    }
                    listing.setComment(at, ghidra.program.model.listing.CommentType.EOL,
                            sb.toString());
                }
            }
        } catch (Exception e) {
            // non-fatal: comments are best-effort
        }
    }

    private String resolveOperand(AbcFile abc, swf.abc.Avm2Instruction in) {
        int[] o = in.operands;
        swf.abc.AbcConstantPool p = abc.pool;
        switch (in.opcode) {
            case 0x2c:
                return "\"" + p.getString(o[0]) + "\"";
            case 0x2d:
                return o[0] > 0 && o[0] < p.ints.length ? Integer.toString(p.ints[o[0]]) : null;
            case 0x2e:
                return o[0] > 0 && o[0] < p.uints.length ? Long.toString(p.uints[o[0]]) : null;
            case 0x2f:
                return o[0] > 0 && o[0] < p.doubles.length
                        ? Double.toString(p.doubles[o[0]])
                        : null;
            case 0x31:
                return p.getNamespaceName(o[0]);
            case 0x04:
            case 0x05:
            case 0x59:
            case 0x5d:
            case 0x5e:
            case 0x5f:
            case 0x60:
            case 0x61:
            case 0x66:
            case 0x68:
            case 0x6a:
            case 0x80:
            case 0x86:
            case 0xb2:
                return p.multinameToString(o[0]);
            case 0x40:
            case 0x44: // newfunction / callstatic
                return "method#" + o[0];
            case 0x45:
            case 0x46:
            case 0x4a:
            case 0x4c:
            case 0x4e:
            case 0x4f:
                return p.multinameToString(o[0]) + " (" + o[1] + " args)";
            case 0x58:
                return o[0] < abc.instances.length
                        ? p.multinameToString(abc.instances[o[0]].nameIndex)
                        : "class#" + o[0];
            default:
                return null;
        }
    }

    /**
     * Holds the best entry-point address found so far. The document class constructor is definitive
     * and, once found, is never overwritten; the last script initializer is a per-ABC fallback for
     * movies with no SymbolClass mapping (the last ABC tag processed wins).
     */
    private static final class EntryState {
        Address docEntry;
        Address scriptEntry;
    }

    /**
     * Records candidate entry points from one ABC block: the document class constructor (matched
     * against the SymbolClass character-0 name) and, as a fallback, the last script initializer,
     * which is the ABC's documented entry point.
     */
    private void recordEntryCandidates(Program program, AbcFile abc, String documentClass,
            EntryState entry) {
        var space = program.getAddressFactory().getDefaultAddressSpace();
        if (documentClass != null && entry.docEntry == null) {
            for (swf.abc.AbcInstanceInfo instance : abc.instances) {
                String name = normalizeClassName(abc.pool.multinameToString(instance.nameIndex));
                if (name.equals(documentClass)) {
                    AbcMethodBody body = abc.getBodyForMethod(instance.initMethodIndex);
                    if (body != null) {
                        entry.docEntry = space.getAddress(body.codeOffset);
                    }
                    break;
                }
            }
        }
        if (abc.scripts.length > 0) {
            AbcMethodBody body = abc
                    .getBodyForMethod(abc.scripts[abc.scripts.length - 1].initMethodIndex);
            if (body != null) {
                entry.scriptEntry = space.getAddress(body.codeOffset);
            }
        }
    }

    /**
     * Registers the resolved entry point as a Ghidra external entry point and labels it
     * {@code entry}. Prefers the document class constructor over the script initializer.
     */
    private void applyEntryPoint(Program program, EntryState entry, MessageLog log) {
        Address at = entry.docEntry != null ? entry.docEntry : entry.scriptEntry;
        if (at == null) {
            return;
        }
        try {
            program.getSymbolTable().addExternalEntryPoint(at);
            program.getSymbolTable().createLabel(at, "entry", SourceType.IMPORTED);
        } catch (Exception e) {
            log.appendMsg("AVM2: entry-point markup issue: " + e.getMessage());
        }
    }

    /**
     * Maps each method index to the fully-qualified name of the class that owns it — the
     * instance/class initializers and every method, getter, setter, or function trait. Methods not
     * owned by a class (script initializers and package-level functions) are left unmapped and stay
     * in the global space.
     */
    private Map<Integer, String> mapMethodsToClasses(AbcFile abc) {
        Map<Integer, String> owner = new HashMap<>();
        for (int i = 0; i < abc.instances.length; i++) {
            String fqn = abc.pool.multinameToString(abc.instances[i].nameIndex);
            if (fqn == null || fqn.isEmpty()) {
                continue;
            }
            putMethodClass(owner, abc.instances[i].initMethodIndex, fqn);
            for (swf.abc.AbcTrait trait : abc.instances[i].traits) {
                if (trait.isMethodKind()) {
                    putMethodClass(owner, trait.typeOrIndex, fqn);
                }
            }
            if (i < abc.classes.length) {
                putMethodClass(owner, abc.classes[i].initMethodIndex, fqn);
                for (swf.abc.AbcTrait trait : abc.classes[i].traits) {
                    if (trait.isMethodKind()) {
                        putMethodClass(owner, trait.typeOrIndex, fqn);
                    }
                }
            }
        }
        return owner;
    }

    private static void putMethodClass(Map<Integer, String> owner, int methodIndex, String fqn) {
        if (methodIndex >= 0 && !owner.containsKey(methodIndex)) {
            owner.put(methodIndex, fqn);
        }
    }

    /**
     * Resolves (creating as needed) the Ghidra class namespace for a fully- qualified ActionScript
     * class name, nesting package segments as plain namespaces and the final segment as a
     * GhidraClass so the class appears under the Classes node with its methods beneath it.
     */
    private Namespace resolveClassNamespace(Program program, String fqn,
            Map<String, Namespace> cache, MessageLog log) {
        Namespace cached = cache.get(fqn);
        if (cached != null) {
            return cached;
        }
        String[] parts = fqn.replace("::", ".").replace('/', '.').split("\\.");
        var symbolTable = program.getSymbolTable();
        Namespace namespace = program.getGlobalNamespace();
        try {
            for (int i = 0; i < parts.length - 1; i++) {
                namespace = symbolTable.getOrCreateNameSpace(namespace, sanitize(parts[i]),
                        SourceType.IMPORTED);
            }
            String className = sanitize(parts[parts.length - 1]);
            Namespace existing = symbolTable.getNamespace(className, namespace);
            namespace = existing != null
                    ? existing
                    : symbolTable.createClass(namespace, className, SourceType.IMPORTED);
        } catch (Exception e) {
            log.appendMsg("AVM2: class namespace issue for " + fqn + ": " + e.getMessage());
            return null;
        }
        cache.put(fqn, namespace);
        return namespace;
    }

    /**
     * Reads the main class name (character id 0) from the first SymbolClass tag that declares one.
     * Returns {@code null} when the movie has no such mapping, in which case the script initializer
     * fallback is used instead.
     */
    private String readDocumentClassName(byte[] image, SwfFile swf) {
        for (SwfTag tag : swf.findTags(SwfTagTypes.SYMBOL_CLASS)) {
            long pos = tag.getDataOffset();
            long end = tag.getEndOffset();
            if (pos + 2 > end) {
                continue;
            }
            int count = (image[(int) pos] & 0xff) | ((image[(int) pos + 1] & 0xff) << 8);
            pos += 2;
            for (int i = 0; i < count && pos + 2 <= end; i++) {
                int charId = (image[(int) pos] & 0xff) | ((image[(int) pos + 1] & 0xff) << 8);
                pos += 2;
                int nameStart = (int) pos;
                while (pos < end && image[(int) pos] != 0) {
                    pos++;
                }
                String name = new String(image, nameStart, (int) pos - nameStart,
                        java.nio.charset.StandardCharsets.UTF_8);
                pos++; // skip null terminator
                if (charId == 0 && !name.isEmpty()) {
                    return normalizeClassName(name);
                }
            }
        }
        return null;
    }

    private static String normalizeClassName(String name) {
        return name.replace("::", ".").replace('/', '.');
    }

    private byte[] readImage(Program program) {
        try {
            long size = program.getMemory().getBlock("swf").getSize();
            byte[] data = new byte[(int) size];
            program.getMemory().getBytes(
                    program.getAddressFactory().getDefaultAddressSpace().getAddress(0), data);
            return data;
        } catch (Exception e) {
            return null;
        }
    }

    private static String sanitize(String name) {
        StringBuilder sb = new StringBuilder(name.length());
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (Character.isLetterOrDigit(c) || c == '_' || c == ':' || c == '.') {
                sb.append(c);
            } else {
                sb.append('_');
            }
        }
        return sb.length() == 0 ? "anon" : sb.toString();
    }
}
