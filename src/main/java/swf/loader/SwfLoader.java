package swf.loader;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;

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
import ghidra.program.model.data.UnsignedShortDataType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import swf.format.SwfField;
import swf.format.SwfFile;
import swf.format.SwfStructure;
import swf.format.SwfTag;
import swf.format.SwfTagTypes;

/**
 * Loader for Adobe SWF (Shockwave Flash) files. Decompresses CWS/ZWS bodies to a flat image, maps
 * it as a single memory block whose addresses equal file offsets, and marks up the movie header and
 * every tag. When the movie carries AVM2 (DoABC) bytecode it loads under the AVM2 processor so the
 * disassembler and decompiler operate on ActionScript byte code; otherwise it falls back to AVM1
 * action bytecode.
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
        } catch (Exception e) {
            // Fall back to AVM1; a truncated or exotic file can still be inspected.
        }

        loadSpecs.add(new LoadSpec(this, 0,
                new ghidra.program.model.lang.LanguageCompilerSpecPair(languageId, "default"),
                true));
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
        } catch (IOException e) {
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
        } catch (Exception e) {
            log.appendMsg("Failed to create SWF memory block: " + e.getMessage());
            throw new IOException(e);
        }

        program.getOptions(Program.PROGRAM_INFO).setString("SWF Compression",
                swf.getCompression().name());
        program.getOptions(Program.PROGRAM_INFO).setInt("SWF Version", swf.getVersion());

        SwfDataTypes types = new SwfDataTypes();
        markupHeader(api, base, swf, log);
        markupTags(api, swf, image, types, log);
    }

    private void markupHeader(FlatProgramAPI api, Address base, SwfFile swf, MessageLog log) {
        try {
            api.createLabel(base, "SWF_Header", true);
            api.setPlateComment(base,
                    String.format(
                            "SWF %s v%d  %s  %.2f fps  %d frames  (uncompressed image %d bytes)",
                            swf.getCompression(), swf.getVersion(), swf.getFrameSize(),
                            swf.getFrameRate(), swf.getFrameCount(), swf.getImage().length));

            // Signature(3) + version(1) + fileLength(4) header structure.
            DataType sig = new ArrayDataType(CharDataType.dataType, 3, 1);
            StructureDataType hdr = new StructureDataType(new CategoryPath("/SWF"), "SWFHeader", 0);
            hdr.add(sig, "signature", "FWS/CWS/ZWS (normalized to FWS)");
            hdr.add(ByteDataType.dataType, "version", null);
            hdr.add(UnsignedIntegerDataType.dataType, "fileLength", "declared uncompressed length");
            api.createData(base, hdr);

            // The rest of the movie header: FrameSize (a bit-packed RECT of variable width),
            // then FrameRate (UI16, 8.8 fixed-point) and FrameCount (UI16). The last four bytes
            // before the first tag are always FrameRate and FrameCount, so the RECT fills the gap.
            long firstTag = swf.getFirstTagOffset();
            long rectEnd = firstTag - 4;
            if (rectEnd > 8) {
                Address rectAt = api.toAddr(8);
                api.createData(rectAt,
                        new ArrayDataType(ByteDataType.dataType, (int) (rectEnd - 8), 1));
                api.createLabel(rectAt, "FrameSize", true);
                api.setEOLComment(rectAt, "RECT: movie bounds in twips (1/20 px)");
            }
            Address rateAt = api.toAddr(rectEnd);
            api.createData(rateAt, UnsignedShortDataType.dataType);
            api.createLabel(rateAt, "FrameRate", true);
            api.setEOLComment(rateAt, "8.8 fixed-point frames per second");
            Address countAt = api.toAddr(rectEnd + 2);
            api.createData(countAt, UnsignedShortDataType.dataType);
            api.createLabel(countAt, "FrameCount", true);
        } catch (Exception e) {
            log.appendMsg("Header markup issue: " + e.getMessage());
        }
    }

    /** Tag codes whose payload the analyzers disassemble; their bytes are left undefined here. */
    private static final java.util.Set<Integer> CODE_TAGS = java.util.Set.of(SwfTagTypes.DO_ACTION,
            SwfTagTypes.DO_INIT_ACTION, SwfTagTypes.DO_ABC, SwfTagTypes.DO_ABC2);

    /**
     * Lays down data across the whole image so nothing is left undefined. Every tag's RECORDHEADER
     * is typed, its label reflects the exported asset name (or a {@code TagName_addr} fallback),
     * any understood Flash-specific header is applied, and the remaining payload of a data tag is
     * filled as a byte array. Code tags (DoAction/DoABC) and sprite bodies are left for the
     * analyzers and their own nested tags respectively.
     */
    private void markupTags(FlatProgramAPI api, SwfFile swf, byte[] image, SwfDataTypes types,
            MessageLog log) {
        Map<Integer, String> names = collectAssetNames(swf, image);
        int idx = 0;
        int streamSoundFormat = -1;
        for (SwfTag tag : swf.getTagsRecursive()) {
            int code = tag.getCode();
            long data = tag.getDataOffset();
            long end = tag.getEndOffset();
            // Remember the streaming-sound compression so SoundStreamBlock payloads decode.
            if ((code == SwfTagTypes.SOUND_STREAM_HEAD || code == SwfTagTypes.SOUND_STREAM_HEAD2)
                    && data + 2 <= end) {
                streamSoundFormat = (readU16(image, data) >> 12) & 0x0f;
            }
            Address addr = api.toAddr(tag.getHeaderOffset());
            try {
                api.createLabel(addr, labelFor(tag, names, image), true);
                api.setPlateComment(addr,
                        tag.getName() + " (code " + code + "), payload " + tag.getDataLength()
                                + " bytes @ 0x" + Long.toHexString(data)
                                + commentSuffix(tag, names, image));
                tryCreateData(api, addr, types.tagHeader(tag.getHeaderLength() == 6));
            } catch (Exception e) {
                log.appendMsg("Tag markup issue at 0x" + Long.toHexString(tag.getHeaderOffset())
                        + ": " + e.getMessage());
            }
            long fillStart = data;
            List<SwfField> fields = SwfStructure.parse(image, tag, streamSoundFormat);
            if (!fields.isEmpty()) {
                for (SwfField field : fields) {
                    applyField(api, types, field);
                    fillStart = Math.max(fillStart, field.offset + field.length);
                }
            } else {
                DataType header = types.headerFor(code);
                if (header != null && tryCreateData(api, api.toAddr(data), header)) {
                    fillStart = data + header.getLength();
                }
            }
            if (!CODE_TAGS.contains(code) && code != SwfTagTypes.DEFINE_SPRITE) {
                fillBytes(api, fillStart, end);
            }
            idx++;
        }
        long abcTags = swf.findTags(SwfTagTypes.DO_ABC).size()
                + swf.findTags(SwfTagTypes.DO_ABC2).size();
        ghidra.util.Msg.info(this, "SWF: " + idx + " tags, " + abcTags + " ABC block(s).");
    }

    private String labelFor(SwfTag tag, Map<Integer, String> names, byte[] image) {
        if (CHARACTER_TAGS.contains(tag.getCode())
                && tag.getDataOffset() + 2 <= tag.getEndOffset()) {
            String exported = names.get(readU16(image, tag.getDataOffset()));
            if (exported != null) {
                return sanitize(exported);
            }
        }
        return String.format("%s_%08X", tag.getName(), tag.getHeaderOffset());
    }

    private String commentSuffix(SwfTag tag, Map<Integer, String> names, byte[] image) {
        if (!CHARACTER_TAGS.contains(tag.getCode())
                || tag.getDataOffset() + 2 > tag.getEndOffset()) {
            return "";
        }
        int charId = readU16(image, tag.getDataOffset());
        String exported = names.get(charId);
        return exported != null
                ? "\ncharacter #" + charId + " exported as \"" + exported + "\""
                : "\ncharacter #" + charId;
    }

    private static boolean tryCreateData(FlatProgramAPI api, Address at, DataType type) {
        try {
            api.createData(at, type);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /** Applies one decoded field: its data type plus an EOL comment naming it. */
    private void applyField(FlatProgramAPI api, SwfDataTypes types, SwfField field) {
        Address at = api.toAddr(field.offset);
        DataType type;
        switch (field.kind) {
            case U8:
                type = ByteDataType.dataType;
                break;
            case U16:
                type = UnsignedShortDataType.dataType;
                break;
            case U32:
                type = UnsignedIntegerDataType.dataType;
                break;
            case S16:
                type = ghidra.program.model.data.ShortDataType.dataType;
                break;
            case RGB:
                type = types.rgb();
                break;
            case RGBA:
                type = types.rgba();
                break;
            case STRINGZ:
                type = ghidra.program.model.data.TerminatedStringDataType.dataType;
                break;
            case STRING:
                type = new ArrayDataType(CharDataType.dataType, field.length, 1);
                break;
            case BYTES:
            default:
                type = new ArrayDataType(ByteDataType.dataType, field.length, 1);
                break;
        }
        if (tryCreateData(api, at, type)) {
            String comment = field.note != null ? field.name + " — " + field.note : field.name;
            try {
                api.setEOLComment(at, comment);
            } catch (Exception e) {
                // Comment is best-effort.
            }
        }
    }

    private static void fillBytes(FlatProgramAPI api, long start, long end) {
        if (end <= start) {
            return;
        }
        try {
            api.createData(api.toAddr(start),
                    new ArrayDataType(ByteDataType.dataType, (int) (end - start), 1));
        } catch (Exception e) {
            // Region is partly defined already; leave the remainder as-is.
        }
    }

    /** Tag codes that introduce a new character whose id is the leading UI16 of the payload. */
    private static final java.util.Set<Integer> CHARACTER_TAGS = java.util.Set.of(
            SwfTagTypes.DEFINE_SHAPE, SwfTagTypes.DEFINE_SHAPE2, SwfTagTypes.DEFINE_SHAPE3,
            SwfTagTypes.DEFINE_SHAPE4, SwfTagTypes.DEFINE_BITS, SwfTagTypes.DEFINE_BITS_JPEG2,
            SwfTagTypes.DEFINE_BITS_JPEG3, SwfTagTypes.DEFINE_BITS_JPEG4,
            SwfTagTypes.DEFINE_BITS_LOSSLESS, SwfTagTypes.DEFINE_BITS_LOSSLESS2,
            SwfTagTypes.DEFINE_BUTTON, SwfTagTypes.DEFINE_BUTTON2, SwfTagTypes.DEFINE_FONT,
            SwfTagTypes.DEFINE_FONT2, SwfTagTypes.DEFINE_FONT3, SwfTagTypes.DEFINE_FONT4,
            SwfTagTypes.DEFINE_TEXT, SwfTagTypes.DEFINE_TEXT2, SwfTagTypes.DEFINE_EDIT_TEXT,
            SwfTagTypes.DEFINE_SOUND, SwfTagTypes.DEFINE_SPRITE, SwfTagTypes.DEFINE_VIDEO_STREAM,
            SwfTagTypes.DEFINE_BINARY_DATA, SwfTagTypes.DEFINE_MORPH_SHAPE,
            SwfTagTypes.DEFINE_MORPH_SHAPE2);

    /**
     * Builds a character-id to export-name map from ExportAssets, SymbolClass, and DefineFontName
     * tags. All three share a {@code UI16 id + null-terminated name} layout (SymbolClass and
     * ExportAssets are count-prefixed lists).
     */
    private Map<Integer, String> collectAssetNames(SwfFile swf, byte[] image) {
        Map<Integer, String> names = new java.util.HashMap<>();
        for (SwfTag tag : swf.getTagsRecursive()) {
            int code = tag.getCode();
            long pos = tag.getDataOffset();
            long end = tag.getEndOffset();
            if (code == SwfTagTypes.EXPORT_ASSETS || code == SwfTagTypes.SYMBOL_CLASS) {
                if (pos + 2 > end) {
                    continue;
                }
                int count = readU16(image, pos);
                pos += 2;
                for (int i = 0; i < count && pos + 2 <= end; i++) {
                    int id = readU16(image, pos);
                    pos += 2;
                    String name = readCString(image, pos, end);
                    pos += name.length() + 1;
                    names.putIfAbsent(id, name);
                }
            } else if (code == SwfTagTypes.DEFINE_FONT_NAME && pos + 2 <= end) {
                int id = readU16(image, pos);
                String name = readCString(image, pos + 2, end);
                if (!name.isEmpty()) {
                    names.putIfAbsent(id, name);
                }
            }
        }
        return names;
    }

    private static int readU16(byte[] image, long offset) {
        int o = (int) offset;
        return (image[o] & 0xff) | ((image[o + 1] & 0xff) << 8);
    }

    private static String readCString(byte[] image, long offset, long end) {
        int start = (int) offset;
        int p = start;
        while (p < end && image[p] != 0) {
            p++;
        }
        return new String(image, start, p - start, java.nio.charset.StandardCharsets.UTF_8);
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
        return sb.length() == 0 ? "asset" : sb.toString();
    }

    @Override
    public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
            ghidra.framework.model.DomainObject domainObject, boolean isLoadIntoProgram,
            boolean mirrorFsLayout) {
        return super.getDefaultOptions(provider, loadSpec, domainObject, isLoadIntoProgram,
                mirrorFsLayout);
    }
}
