package swf.plugin;

import java.awt.BorderLayout;
import java.awt.Desktop;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.io.File;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;

import javax.swing.AbstractAction;
import javax.swing.DefaultCellEditor;
import javax.swing.JComponent;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextField;
import javax.swing.KeyStroke;
import javax.swing.ListSelectionModel;

import docking.ActionContext;
import docking.ComponentProvider;
import docking.DefaultActionContext;
import docking.action.DockingAction;
import docking.action.MenuData;
import docking.action.ToolBarData;
import docking.widgets.filechooser.GhidraFileChooser;
import docking.widgets.filechooser.GhidraFileChooserMode;
import docking.widgets.table.AbstractSortedTableModel;
import docking.widgets.table.GTable;
import generic.theme.GIcon;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.Msg;
import swf.resources.ResourceExtractor;
import swf.resources.SwfResource;

/**
 * A docked "Resources" panel listing the embedded resources (sounds, images,
 * binary data) recovered from the SWF, with their address, name, type, and
 * size. Resources are repaired into self-contained files (playable MP3/WAV,
 * viewable PNG/JPEG, and so on). They can be exported to a folder, or opened
 * directly in the default application (double-click or Enter). The Name column
 * is editable (press F2) to control the exported file name.
 */
public class SwfResourcesProvider extends ComponentProvider {

    private final JPanel panel;
    private final GTable table;
    private final ResourceTableModel model;

    private File tempDir;

    public SwfResourcesProvider(PluginTool tool, String owner) {
        super(tool, "SWF Resources", owner);
        model = new ResourceTableModel();
        table = new GTable(model);
        table.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        table.setRowSelectionAllowed(true);
        table.setColumnSelectionAllowed(false);
        // Edit the Name only with F2, so a mouse click/double-click never starts
        // editing (double-click is reserved for "open").
        DefaultCellEditor nameEditor = new DefaultCellEditor(new JTextField());
        nameEditor.setClickCountToStart(Integer.MAX_VALUE);
        table.getColumnModel().getColumn(1).setCellEditor(nameEditor);
        setColumnWidths();
        bindKeys();
        table.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override
            public void mouseClicked(java.awt.event.MouseEvent e) {
                if (e.getClickCount() == 2) {
                    openSelected();
                }
            }
        });
        panel = new JPanel(new BorderLayout());
        panel.add(new JScrollPane(table), BorderLayout.CENTER);
        setTitle("SWF Resources");
        setIcon(new GIcon("icon.plugin.table.filter"));
        setDefaultWindowPosition(docking.WindowPosition.WINDOW);
        setVisible(true);
        createActions();
    }

    private void bindKeys() {
        var input = table.getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT);
        var actions = table.getActionMap();
        input.put(KeyStroke.getKeyStroke(KeyEvent.VK_A, InputEvent.CTRL_DOWN_MASK),
            "swf.selectAll");
        actions.put("swf.selectAll", new AbstractAction() {
            @Override
            public void actionPerformed(java.awt.event.ActionEvent e) {
                table.selectAll();
            }
        });
        input.put(KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, 0), "swf.open");
        actions.put("swf.open", new AbstractAction() {
            @Override
            public void actionPerformed(java.awt.event.ActionEvent e) {
                openSelected();
            }
        });
    }

    private void setColumnWidths() {
        var columns = table.getColumnModel();
        columns.getColumn(0).setPreferredWidth(90); // Address
        columns.getColumn(1).setPreferredWidth(320); // Name
        columns.getColumn(2).setPreferredWidth(230); // Type
        columns.getColumn(3).setPreferredWidth(70); // Size
        columns.getColumn(3).setMaxWidth(120);
    }

    private void createActions() {
        DockingAction open = new DockingAction("Open Resource", getOwner()) {
            @Override
            public void actionPerformed(ActionContext context) {
                openSelected();
            }
        };
        open.setPopupMenuData(new MenuData(new String[] { "Open" }, "resource"));
        open.setDescription("Open the resource in the default application");
        open.markHelpUnnecessary();
        dockingTool.addLocalAction(this, open);

        DockingAction exportSelected = new DockingAction("Export Selected Resources", getOwner()) {
            @Override
            public void actionPerformed(ActionContext context) {
                export(selectedResources());
            }
        };
        exportSelected.setToolBarData(
            new ToolBarData(new GIcon("icon.decompiler.action.export"), null));
        exportSelected.setPopupMenuData(
            new MenuData(new String[] { "Export Selected..." }, "resource"));
        exportSelected.setDescription("Export the selected resources to a folder");
        exportSelected.markHelpUnnecessary();
        dockingTool.addLocalAction(this, exportSelected);

        DockingAction exportAll = new DockingAction("Export All Resources", getOwner()) {
            @Override
            public void actionPerformed(ActionContext context) {
                export(model.resources);
            }
        };
        exportAll.setToolBarData(new ToolBarData(new GIcon("icon.save"), null));
        exportAll.setPopupMenuData(new MenuData(new String[] { "Export All..." }, "resource"));
        exportAll.setDescription("Export every resource to a folder");
        exportAll.markHelpUnnecessary();
        dockingTool.addLocalAction(this, exportAll);
    }

    @Override
    public ActionContext getActionContext(java.awt.event.MouseEvent event) {
        return new DefaultActionContext(this, table);
    }

    private List<SwfResource> selectedResources() {
        List<SwfResource> out = new ArrayList<>();
        for (int row : table.getSelectedRows()) {
            out.add(model.getRowObject(row));
        }
        return out;
    }

    private void export(List<SwfResource> resources) {
        if (resources.isEmpty()) {
            Msg.showInfo(this, panel, "Export Resources", "No resources selected.");
            return;
        }
        GhidraFileChooser chooser = new GhidraFileChooser(panel);
        chooser.setTitle("Choose an export folder");
        chooser.setFileSelectionMode(GhidraFileChooserMode.DIRECTORIES_ONLY);
        File dir = chooser.getSelectedFile(true);
        chooser.dispose();
        if (dir == null) {
            return;
        }
        int written = 0;
        for (SwfResource r : resources) {
            try {
                Files.write(new File(dir, r.fileName()).toPath(), r.data);
                written++;
            }
            catch (Exception e) {
                Msg.error(this, "Failed to write " + r.fileName() + ": " + e.getMessage());
            }
        }
        Msg.showInfo(this, panel, "Export Resources",
            "Exported " + written + " of " + resources.size() + " resource(s) to " + dir);
    }

    /** Writes the focused resource to a temp folder and opens it with the OS default app. */
    private void openSelected() {
        int row = table.getSelectedRow();
        if (row < 0) {
            return;
        }
        SwfResource r = model.getRowObject(row);
        try {
            if (tempDir == null) {
                tempDir = Files.createTempDirectory("ghidra-swf-resources").toFile();
                tempDir.deleteOnExit();
            }
            File file = new File(tempDir, r.fileName());
            Files.write(file.toPath(), r.data);
            if (Desktop.isDesktopSupported()
                && Desktop.getDesktop().isSupported(Desktop.Action.OPEN)) {
                Desktop.getDesktop().open(file);
            }
            else {
                Msg.showInfo(this, panel, "Open Resource", "Wrote " + file.getAbsolutePath());
            }
        }
        catch (Exception e) {
            Msg.showError(this, panel, "Open Resource",
                "Could not open " + r.fileName() + ": " + e.getMessage());
        }
    }

    void setProgram(Program p) {
        if (p == null) {
            model.setResources(List.of());
            return;
        }
        MemoryBlock block = p.getMemory().getBlock("swf");
        if (block == null) {
            model.setResources(List.of());
            return;
        }
        try {
            byte[] image = new byte[(int) block.getSize()];
            p.getMemory().getBytes(block.getStart(), image);
            model.setResources(ResourceExtractor.list(image));
        }
        catch (Exception e) {
            model.setResources(List.of());
            Msg.error(this, "Could not list SWF resources: " + e.getMessage());
        }
    }

    @Override
    public JComponent getComponent() {
        return panel;
    }

    private static final class ResourceTableModel extends AbstractSortedTableModel<SwfResource> {

        private static final String[] COLUMNS = { "Address", "Name", "Type", "Size" };
        private List<SwfResource> resources = new ArrayList<>();

        void setResources(List<SwfResource> list) {
            this.resources = new ArrayList<>(list);
            fireTableDataChanged();
        }

        @Override
        public String getName() {
            return "SWF Resources";
        }

        @Override
        public List<SwfResource> getModelData() {
            return resources;
        }

        @Override
        public int getColumnCount() {
            return COLUMNS.length;
        }

        @Override
        public String getColumnName(int column) {
            return COLUMNS[column];
        }

        @Override
        public Class<?> getColumnClass(int column) {
            return column == 3 ? Integer.class : String.class;
        }

        @Override
        public boolean isSortable(int column) {
            return true;
        }

        @Override
        public boolean isCellEditable(int row, int column) {
            return column == 1;
        }

        @Override
        public void setValueAt(Object value, int row, int column) {
            if (column != 1 || value == null) {
                return;
            }
            SwfResource current = getRowObject(row);
            int index = resources.indexOf(current);
            if (index >= 0) {
                resources.set(index, current.withName(value.toString()));
                fireTableDataChanged();
            }
        }

        @Override
        public Object getColumnValueForRow(SwfResource r, int column) {
            switch (column) {
                case 0:
                    return String.format("%08x", r.address);
                case 1:
                    return r.name;
                case 2:
                    return r.type;
                default:
                    return r.size();
            }
        }
    }
}
