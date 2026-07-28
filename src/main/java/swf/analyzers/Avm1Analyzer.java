package swf.analyzers;

import java.io.IOException;
import java.util.List;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import swf.format.Avm1Action;
import swf.format.SwfFile;
import swf.format.SwfTag;
import swf.format.SwfTagTypes;

/**
 * Disassembles AVM1 action byte code carried by DoAction / DoInitAction tags.
 *
 * AVM1 records with code &ge; 0x80 have a variable payload whose length is a
 * UI16 field. SLEIGH decodes only the record header, so this analyzer walks
 * the action list, lays out each variable payload as data, and repairs the
 * header's fall-through to the following action so control flow is intact.
 */
public class Avm1Analyzer extends AbstractAnalyzer {

    private static final String NAME = "SWF ActionScript (AVM1) actions";
    private static final String DESCRIPTION =
        "Walks DoAction/DoInitAction tags in a SWF, disassembles AVM1 actions, and lays "
            + "out variable-length action payloads.";

    public Avm1Analyzer() {
        super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
        setDefaultEnablement(true);
        setSupportsOneTimeAnalysis();
    }

    @Override
    public boolean canAnalyze(Program program) {
        return "AVM1".equals(program.getLanguage().getProcessor().toString());
    }

    @Override
    public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
            throws CancelledException {
        byte[] image = readImage(program);
        if (image == null) {
            log.appendMsg("AVM1: could not read program image");
            return false;
        }
        SwfFile swf;
        try {
            swf = SwfFile.parse(image);
        }
        catch (IOException e) {
            log.appendMsg("AVM1: SWF re-parse failed: " + e.getMessage());
            return false;
        }

        int scripts = 0;
        for (SwfTag tag : swf.getTagsRecursive()) {
            monitor.checkCancelled();
            int code = tag.getCode();
            if (code == SwfTagTypes.DO_ACTION || code == SwfTagTypes.DO_INIT_ACTION) {
                long actionStart = tag.getDataOffset();
                if (code == SwfTagTypes.DO_INIT_ACTION) {
                    actionStart += 2; // UI16 sprite id precedes the action list
                }
                processScript(program, image, actionStart, tag.getEndOffset(), monitor, log);
                fillUndefined(program, actionStart, tag.getEndOffset(), monitor);
                scripts++;
            }
        }
        markEntryPoint(program, swf, log);
        ghidra.util.Msg.info(this, "AVM1: disassembled " + scripts + " action script(s).");
        return true;
    }

    private void processScript(Program program, byte[] image, long start, long end,
            TaskMonitor monitor, MessageLog log) throws CancelledException {
        List<Avm1Action> actions = Avm1Action.parse(image, start, end);
        if (actions.isEmpty()) {
            return;
        }
        Listing listing = program.getListing();
        Address scriptEntry = addr(program, start);
        Address scriptLast = addr(program, end - 1);
        // Idempotent: if the entry already lies inside a function (this script from a
        // prior analysis, or a nested DefineFunction Ghidra created), leave it alone
        // rather than clobber it or overlap it.
        if (program.getFunctionManager().getFunctionContaining(scriptEntry) != null) {
            return;
        }
        String name = String.format("SCR_%08X", start);
        try {
            // Clear any stale data at the entry (for example a byte array left by a
            // previous fill pass) so the function can be created cleanly.
            listing.clearCodeUnits(scriptEntry, scriptLast, false);
            program.getSymbolTable().createLabel(scriptEntry, name, SourceType.IMPORTED);
            createScriptFunction(program, name, scriptEntry, scriptLast, log);
            String as = new swf.decompiler.Avm1Decompiler(image).decompile(start, end, 1);
            listing.setComment(scriptEntry, CommentType.PLATE, name + " {\n" + as + "}");
        }
        catch (Exception e) {
            log.appendMsg("AVM1: script setup issue: " + e.getMessage());
        }

        for (Avm1Action action : actions) {
            monitor.checkCancelled();
            Address at = addr(program, action.offset);
            // Disassemble the (fixed-length) header/record.
            DisassembleCommand cmd = new DisassembleCommand(at, new AddressSet(at), true);
            cmd.applyTo(program, monitor);

            if (action.hasPayload() && action.payloadLength > 0) {
                Address payloadAt = addr(program, action.getPayloadOffset());
                try {
                    listing.clearCodeUnits(payloadAt, addr(program, action.getEndOffset() - 1),
                        false);
                    listing.createData(payloadAt,
                        new ArrayDataType(ByteDataType.dataType, action.payloadLength, 1));
                }
                catch (Exception e) {
                    // Non-fatal; leave payload undefined.
                }
                // Repair fall-through to the next action past the payload.
                Instruction insn = listing.getInstructionAt(at);
                if (insn != null && action.getEndOffset() < end) {
                    insn.setFallThrough(addr(program, action.getEndOffset()));
                }
            }
        }
    }

    /**
     * Marks the movie's execution entry point. AVM1 has no header-declared entry
     * offset; the player starts at the first DoAction on frame 1 of the main
     * timeline, i.e. the first top-level DoAction tag. That address is registered
     * as a Ghidra external entry point and labelled {@code entry}.
     */
    private void markEntryPoint(Program program, SwfFile swf, MessageLog log) {
        for (SwfTag tag : swf.getTags()) {
            if (tag.getCode() != SwfTagTypes.DO_ACTION) {
                continue;
            }
            Address entry = addr(program, tag.getDataOffset());
            try {
                program.getSymbolTable().addExternalEntryPoint(entry);
                program.getSymbolTable().createLabel(entry, "entry", SourceType.IMPORTED);
            }
            catch (Exception e) {
                log.appendMsg("AVM1: entry-point markup issue: " + e.getMessage());
            }
            return;
        }
    }

    /**
     * Defines any byte left undefined in an action script's range as a byte
     * array, so payload gaps between disassembled actions are not shown as
     * {@code ??} in the listing.
     */
    private void fillUndefined(Program program, long start, long end, TaskMonitor monitor) {
        if (end <= start) {
            return;
        }
        Listing listing = program.getListing();
        try {
            AddressSet set = new AddressSet(addr(program, start), addr(program, end - 1));
            for (var range : listing.getUndefinedRanges(set, true, monitor)) {
                listing.createData(range.getMinAddress(),
                    new ArrayDataType(ByteDataType.dataType, (int) range.getLength(), 1));
            }
        }
        catch (Exception e) {
            // Best-effort: any bytes that cannot be defined stay undefined.
        }
    }

    /**
     * Creates the script function, preferring the whole action range as its body
     * but falling back to a single-address body when that range overlaps a
     * function Ghidra already created (for example a nested DefineFunction).
     */
    private void createScriptFunction(Program program, String name, Address entry, Address last,
            MessageLog log) {
        var functions = program.getFunctionManager();
        try {
            functions.createFunction(name, entry, new AddressSet(entry, last),
                SourceType.IMPORTED);
        }
        catch (Exception e) {
            try {
                functions.createFunction(name, entry, new AddressSet(entry), SourceType.IMPORTED);
            }
            catch (Exception e2) {
                log.appendMsg("AVM1: could not create " + name + ": " + e2.getMessage());
            }
        }
    }

    private static Address addr(Program program, long offset) {
        return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
    }

    private byte[] readImage(Program program) {
        try {
            long size = program.getMemory().getBlock("swf").getSize();
            byte[] data = new byte[(int) size];
            program.getMemory().getBytes(addr(program, 0), data);
            return data;
        }
        catch (Exception e) {
            return null;
        }
    }
}
