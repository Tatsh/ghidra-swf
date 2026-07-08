package swf.analyzers;

import java.io.IOException;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import swf.abc.AbcFile;
import swf.abc.AbcMethodBody;
import swf.format.SwfFile;
import swf.format.SwfTag;
import swf.format.SwfTagTypes;

/**
 * Locates AVM2 method bodies in every DoABC/DoABC2 tag, creates a function at
 * each body's code entry with its fully-qualified ActionScript name, records
 * the signature and stack/local frame sizes as comments, then disassembles.
 *
 * The analyzer is the authority on operand values: SLEIGH decodes only the
 * low bits of LEB128 operands, so this pass would (in a later revision) also
 * annotate each constant-pool reference. For now it establishes correct
 * functions and names, which is what drives Ghidra's navigation and the
 * decompiler.
 */
public class Avm2Analyzer extends AbstractAnalyzer {

    private static final String NAME = "SWF ActionScript (AVM2) functions";
    private static final String DESCRIPTION =
        "Parses ABC blocks in a SWF, creates functions with qualified ActionScript "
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
        }
        catch (IOException e) {
            log.appendMsg("AVM2: SWF re-parse failed: " + e.getMessage());
            return false;
        }

        int functions = 0;
        for (SwfTag tag : swf.getTagsRecursive()) {
            monitor.checkCancelled();
            if (tag.getCode() != SwfTagTypes.DO_ABC && tag.getCode() != SwfTagTypes.DO_ABC2) {
                continue;
            }
            functions += processAbcTag(program, image, tag, monitor, log);
        }
        ghidra.util.Msg.info(this, "AVM2: created " + functions
            + " function(s) from ABC method bodies.");
        return true;
    }

    private int processAbcTag(Program program, byte[] image, SwfTag tag, TaskMonitor monitor,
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
        }
        catch (IOException e) {
            log.appendMsg("AVM2: ABC parse failed at 0x" + Long.toHexString(start) + ": "
                + e.getMessage());
            return 0;
        }

        swf.decompiler.As3Decompiler decompiler = new swf.decompiler.As3Decompiler(abc);
        Listing listing = program.getListing();
        int count = 0;
        for (AbcMethodBody body : abc.bodies) {
            monitor.checkCancelled();
            Address entry = program.getAddressFactory().getDefaultAddressSpace()
                .getAddress(body.codeOffset);

            String name = sanitize(abc.getMethodName(body.methodIndex));
            try {
                Function existing = listing.getFunctionAt(entry);
                if (existing == null) {
                    program.getFunctionManager().createFunction(name, entry,
                        new ghidra.program.model.address.AddressSet(entry,
                            entry.add(Math.max(0, body.codeLength - 1))),
                        SourceType.IMPORTED);
                }
                program.getSymbolTable().createLabel(entry, name, SourceType.IMPORTED);
                String as = decompiler.decompileMethod(body.methodIndex, image);
                listing.setComment(entry, ghidra.program.model.listing.CommentType.PLATE,
                    String.format("max_stack=%d local_count=%d code_len=%d%n%n%s",
                        body.maxStack, body.localCount, body.codeLength, as));
                count++;
            }
            catch (Exception e) {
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
        return count;
    }

    /**
     * Adds EOL comments resolving each instruction's constant-pool operand to
     * its true value/name (SLEIGH shows only the low bits of LEB128 operands),
     * and wires lookupswitch case targets as references so they disassemble.
     */
    private void annotateOperands(Program program, AbcFile abc, AbcMethodBody body, byte[] image,
            TaskMonitor monitor) {
        Listing listing = program.getListing();
        var space = program.getAddressFactory().getDefaultAddressSpace();
        try {
            for (swf.abc.Avm2Instruction in : swf.abc.Avm2Instruction.decode(image,
                body.codeOffset, body.codeLength)) {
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
                            ghidra.program.model.symbol.RefType.COMPUTED_JUMP, SourceType.ANALYSIS,
                            0);
                        new DisassembleCommand(tgt, null, true).applyTo(program, monitor);
                    }
                    listing.setComment(at, ghidra.program.model.listing.CommentType.EOL,
                        sb.toString());
                }
            }
        }
        catch (Exception e) {
            // non-fatal: comments are best-effort
        }
    }

    private String resolveOperand(AbcFile abc, swf.abc.Avm2Instruction in) {
        int[] o = in.operands;
        swf.abc.AbcConstantPool p = abc.pool;
        switch (in.opcode) {
            case 0x2c: return "\"" + p.getString(o[0]) + "\"";
            case 0x2d: return o[0] > 0 && o[0] < p.ints.length ? Integer.toString(p.ints[o[0]])
                    : null;
            case 0x2e: return o[0] > 0 && o[0] < p.uints.length ? Long.toString(p.uints[o[0]])
                    : null;
            case 0x2f: return o[0] > 0 && o[0] < p.doubles.length ? Double.toString(p.doubles[o[0]])
                    : null;
            case 0x31: return p.getNamespaceName(o[0]);
            case 0x04: case 0x05: case 0x59: case 0x5d: case 0x5e: case 0x5f: case 0x60:
            case 0x61: case 0x66: case 0x68: case 0x6a: case 0x80: case 0x86: case 0xb2:
                return p.multinameToString(o[0]);
            case 0x40: case 0x44: // newfunction / callstatic
                return "method#" + o[0];
            case 0x45: case 0x46: case 0x4a: case 0x4c: case 0x4e: case 0x4f:
                return p.multinameToString(o[0]) + " (" + o[1] + " args)";
            case 0x58: return o[0] < abc.instances.length
                    ? p.multinameToString(abc.instances[o[0]].nameIndex) : "class#" + o[0];
            default:
                return null;
        }
    }

    private byte[] readImage(Program program) {
        try {
            long size = program.getMemory().getBlock("swf").getSize();
            byte[] data = new byte[(int) size];
            program.getMemory().getBytes(
                program.getAddressFactory().getDefaultAddressSpace().getAddress(0), data);
            return data;
        }
        catch (Exception e) {
            return null;
        }
    }

    private static String sanitize(String name) {
        StringBuilder sb = new StringBuilder(name.length());
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (Character.isLetterOrDigit(c) || c == '_' || c == ':' || c == '.') {
                sb.append(c);
            }
            else {
                sb.append('_');
            }
        }
        return sb.length() == 0 ? "anon" : sb.toString();
    }
}
