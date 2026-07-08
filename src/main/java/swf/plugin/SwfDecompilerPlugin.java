package swf.plugin;

import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;

/**
 * Shows a self-contained ActionScript decompilation of the SWF function under
 * the cursor in a docked "ActionScript" panel. Unlike Ghidra's built-in
 * decompiler (which emits C-like pseudocode from the AVM p-code), this renders
 * idiomatic ActionScript reconstructed directly from the ABC / action byte
 * code.
 */
//@formatter:off
@PluginInfo(
    status = PluginStatus.STABLE,
    packageName = "SWF",
    category = PluginCategoryNames.CODE_VIEWER,
    shortDescription = "SWF ActionScript decompiler view",
    description = "Displays reconstructed ActionScript (AVM2/AVM1) for the "
        + "function under the cursor in a docked panel."
)
//@formatter:on
public class SwfDecompilerPlugin extends ProgramPlugin {

    private final SwfDecompilerProvider provider;

    public SwfDecompilerPlugin(PluginTool tool) {
        super(tool);
        provider = new SwfDecompilerProvider(tool, getName());
    }

    @Override
    protected void programActivated(Program program) {
        provider.setProgram(program);
    }

    @Override
    protected void programDeactivated(Program program) {
        provider.setProgram(null);
    }

    @Override
    protected void locationChanged(ProgramLocation loc) {
        if (loc != null) {
            provider.showAddress(loc.getAddress());
        }
    }
}
