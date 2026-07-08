// Decompiles the loaded SWF's ABC (AVM2 / ActionScript 3) byte code to
// ActionScript source using ghidra-swf's built-in, self-contained decompiler.
// No external tools are required.
//
// One .as file is written per class into a chosen directory (organised by
// package), and a summary is printed to the console.
//
// @category SWF
// @menupath Tools.SWF.Decompile ActionScript
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.mem.MemoryBlock;
import swf.abc.AbcConstantPool;
import swf.abc.AbcFile;
import swf.abc.AbcInstanceInfo;
import swf.decompiler.As3Decompiler;
import swf.format.SwfFile;
import swf.format.SwfTag;
import swf.format.SwfTagTypes;

public class DecompileActionScript extends GhidraScript {

	@Override
	protected void run() throws Exception {
		MemoryBlock block = currentProgram.getMemory().getBlock("swf");
		if (block == null) {
			printerr("No 'swf' memory block; this program was not loaded by the SWF loader.");
			return;
		}
		byte[] image = new byte[(int) block.getSize()];
		block.getBytes(block.getStart(), image);

		SwfFile swf = SwfFile.parse(image);
		List<SwfTag> abcTags = new ArrayList<>(swf.findTags(SwfTagTypes.DO_ABC));
		abcTags.addAll(swf.findTags(SwfTagTypes.DO_ABC2));

		File outDir = askDirectory("ActionScript output directory", "Export");
		int classes = 0;

		// AVM1 (ActionScript 1/2) action scripts.
		int scriptNo = 0;
		for (SwfTag tag : swf.getTagsRecursive()) {
			int code = tag.getCode();
			if (code != SwfTagTypes.DO_ACTION && code != SwfTagTypes.DO_INIT_ACTION) {
				continue;
			}
			long s = tag.getDataOffset();
			if (code == SwfTagTypes.DO_INIT_ACTION) {
				s += 2;
			}
			String src = new swf.decompiler.Avm1Decompiler(image).decompile(s, tag.getEndOffset(),
				0);
			File file = new File(outDir, "avm1/action_script_" + (scriptNo++) + ".as");
			file.getParentFile().mkdirs();
			Files.writeString(file.toPath(), src);
			println("wrote " + file.getAbsolutePath());
		}

		if (abcTags.isEmpty() && scriptNo == 0) {
			println("No ActionScript code (no DoABC/DoABC2 or DoAction tags).");
			return;
		}

		for (SwfTag tag : abcTags) {
			long start = tag.getDataOffset();
			if (tag.getCode() == SwfTagTypes.DO_ABC2) {
				start += 4;
				while (start < tag.getEndOffset() && image[(int) start] != 0) {
					start++;
				}
				start++;
			}
			AbcFile abc;
			try {
				abc = AbcFile.parse(image, start, tag.getEndOffset(), tag.getName());
			}
			catch (IOException e) {
				printerr("ABC parse failed: " + e.getMessage());
				continue;
			}
			As3Decompiler decompiler = new As3Decompiler(abc);
			AbcConstantPool pool = abc.pool;
			for (int i = 0; i < abc.instances.length; i++) {
				AbcInstanceInfo inst = abc.instances[i];
				String qname = pool.multinameToString(inst.nameIndex);
				String source = decompiler.decompileClass(i, image);
				File file = fileFor(outDir, qname);
				file.getParentFile().mkdirs();
				Files.writeString(file.toPath(), source);
				println("wrote " + file.getAbsolutePath());
				classes++;
			}
		}
		println("Decompiled " + classes + " class(es) to " + outDir.getAbsolutePath());
	}

	private File fileFor(File outDir, String qname) {
		String path = qname.replace('.', File.separatorChar) + ".as";
		return new File(outDir, path);
	}
}
