package swf.loader;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.UnsignedIntegerDataType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import swf.format.SwfFile;
import swf.format.SwfTag;
import swf.format.SwfTagTypes;

/**
 * Loader for Adobe SWF (Shockwave Flash) files. Decompresses CWS/ZWS bodies
 * to a flat image, maps it as a single memory block whose addresses equal
 * file offsets, and marks up the movie header and every tag. When the movie
 * carries AVM2 (DoABC) bytecode it loads under the AVM2 processor so the
 * disassembler and decompiler operate on ActionScript byte code; otherwise
 * it falls back to AVM1 action bytecode.
 */
public class SwfLoader extends AbstractProgramWrapperLoader {

    public static final String NAME = "Shockwave Flash (SWF)";

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
        List<LoadSpec> loadSpecs = new ArrayList<>();
        if (provider.length() < 8) {
            return loadSpecs;
        }
        byte[] header = provider.readBytes(0, 8);
        SwfFile.Compression compression = SwfFile.probe(header);
        if (compression == null && !swf.format.HarmanDecrypt.isEncrypted(header)) {
            return loadSpecs;
        }

        String languageId = "AVM1:LE:32:default";
        try {
            SwfFile swf = SwfFile.parse(provider.readBytes(0, provider.length()));
            if (swf.hasAvm2Code()) {
                languageId = "AVM2:LE:32:default";
            }
        }
        catch (Exception e) {
            // Fall back to AVM1; a truncated or exotic file can still be inspected.
        }

        loadSpecs.add(new LoadSpec(this, 0,
            new ghidra.program.model.lang.LanguageCompilerSpecPair(languageId, "default"), true));
        return loadSpecs;
    }

    @Override
    protected void load(Program program, ImporterSettings settings)
            throws CancelledException, IOException {
        ByteProvider provider = settings.provider();
        MessageLog log = settings.log();
        TaskMonitor monitor = settings.monitor();

        byte[] raw = provider.readBytes(0, provider.length());
        SwfFile swf;
        try {
            swf = SwfFile.parse(raw);
        }
        catch (IOException e) {
            log.appendMsg("SWF parse failed: " + e.getMessage());
            throw e;
        }

        byte[] image = swf.getImage();
        FlatProgramAPI api = new FlatProgramAPI(program, monitor);
        Address base = program.getAddressFactory().getDefaultAddressSpace().getAddress(0);

        Memory memory = program.getMemory();
        try {
            MemoryBlock block = memory.createInitializedBlock("swf", base,
                new java.io.ByteArrayInputStream(image), image.length, monitor, false);
            block.setRead(true);
            block.setWrite(false);
            block.setExecute(true);
        }
        catch (Exception e) {
            log.appendMsg("Failed to create SWF memory block: " + e.getMessage());
            throw new IOException(e);
        }

        program.getOptions(Program.PROGRAM_INFO).setString("SWF Compression",
            swf.getCompression().name());
        program.getOptions(Program.PROGRAM_INFO).setInt("SWF Version", swf.getVersion());

        markupHeader(api, base, swf, log);
        markupTags(api, swf, log);
    }

    private void markupHeader(FlatProgramAPI api, Address base, SwfFile swf, MessageLog log) {
        try {
            api.createLabel(base, "SWF_Header", true);
            api.setPlateComment(base, String.format(
                "SWF %s v%d  %s  %.2f fps  %d frames  (uncompressed image %d bytes)",
                swf.getCompression(), swf.getVersion(), swf.getFrameSize(), swf.getFrameRate(),
                swf.getFrameCount(), swf.getImage().length));

            // Signature(3) + version(1) + fileLength(4) header structure.
            DataType sig = new ArrayDataType(CharDataType.dataType, 3, 1);
            StructureDataType hdr = new StructureDataType(new CategoryPath("/SWF"), "SWFHeader", 0);
            hdr.add(sig, "signature", "FWS/CWS/ZWS (normalized to FWS)");
            hdr.add(ByteDataType.dataType, "version", null);
            hdr.add(UnsignedIntegerDataType.dataType, "fileLength", "declared uncompressed length");
            api.createData(base, hdr);
        }
        catch (Exception e) {
            log.appendMsg("Header markup issue: " + e.getMessage());
        }
    }

    private void markupTags(FlatProgramAPI api, SwfFile swf, MessageLog log) {
        int idx = 0;
        for (SwfTag tag : swf.getTagsRecursive()) {
            Address addr = api.toAddr(tag.getHeaderOffset());
            try {
                String label = String.format("tag_%03d_%s", idx, tag.getName());
                api.createLabel(addr, label, true);
                StringBuilder comment = new StringBuilder();
                comment.append(tag.getName()).append(" (code ").append(tag.getCode())
                    .append("), payload ").append(tag.getDataLength()).append(" bytes @ 0x")
                    .append(Long.toHexString(tag.getDataOffset()));
                api.setPlateComment(addr, comment.toString());
            }
            catch (Exception e) {
                log.appendMsg("Tag markup issue at 0x" + Long.toHexString(tag.getHeaderOffset())
                    + ": " + e.getMessage());
            }
            idx++;
        }
        long abcTags = swf.findTags(SwfTagTypes.DO_ABC).size()
            + swf.findTags(SwfTagTypes.DO_ABC2).size();
        ghidra.util.Msg.info(this, "SWF: " + idx + " tags, " + abcTags + " ABC block(s).");
    }

    @Override
    public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
            ghidra.framework.model.DomainObject domainObject, boolean isLoadIntoProgram,
            boolean mirrorFsLayout) {
        return super.getDefaultOptions(provider, loadSpec, domainObject, isLoadIntoProgram,
            mirrorFsLayout);
    }
}
