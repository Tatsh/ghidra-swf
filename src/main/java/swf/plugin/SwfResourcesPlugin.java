package swf.plugin;

import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.listing.Program;

/**
 * Lists the SWF's embedded resources (sounds, images, binary data) in a docked
 * "SWF Resources" panel and exports them as self-contained, playable or
 * viewable files.
 */
//@formatter:off
@PluginInfo(
    status = PluginStatus.STABLE,
    packageName = "SWF",
    category = PluginCategoryNames.COMMON,
    shortDescription = "SWF resources view",
    description = "Lists and exports the embedded resources (sounds, images, binary data) "
        + "of a SWF as repaired, self-contained files."
)
//@formatter:on
public class SwfResourcesPlugin extends ProgramPlugin {

    private final SwfResourcesProvider provider;

    public SwfResourcesPlugin(PluginTool tool) {
        super(tool);
        provider = new SwfResourcesProvider(tool, getName());
    }

    @Override
    protected void programActivated(Program program) {
        provider.setProgram(program);
    }

    @Override
    protected void programDeactivated(Program program) {
        provider.setProgram(null);
    }
}
