package swf.plugin;

import java.awt.BorderLayout;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.TreeMap;

import java.awt.Color;
import java.util.Set;

import javax.swing.JComponent;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextPane;
import javax.swing.text.BadLocationException;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;

import java.io.File;
import java.nio.file.Files;

import docking.ActionContext;
import docking.ComponentProvider;
import docking.action.DockingAction;
import docking.action.ToolBarData;
import docking.widgets.filechooser.GhidraFileChooser;
import generic.theme.GIcon;
import generic.theme.Gui;
import ghidra.app.services.GoToService;
import ghidra.framework.plugintool.PluginTool;
import ghidra.util.Msg;
import ghidra.util.filechooser.ExtensionFileFilter;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import swf.abc.AbcClassInfo;
import swf.abc.AbcFile;
import swf.abc.AbcInstanceInfo;
import swf.abc.AbcMethodBody;
import swf.abc.AbcTrait;
import swf.decompiler.As3Decompiler;
import swf.decompiler.Avm1Decompiler;
import swf.format.SwfFile;
import swf.format.SwfTag;
import swf.format.SwfTagTypes;

/**
 * A docked panel that shows the self-contained ActionScript decompilation for
 * the function under the cursor: the full class (AVM2) or action script
 * (AVM1). This is the "decompile as ActionScript" view — the built-in Ghidra
 * decompiler only produces C-like pseudocode from the p-code.
 */
public class SwfDecompilerProvider extends ComponentProvider {

    private static final Set<String> KEYWORDS = Set.of("package", "import", "class", "interface",
        "extends", "implements", "public", "private", "protected", "internal", "static", "final",
        "dynamic", "override", "native", "function", "var", "const", "get", "set", "if", "else",
        "for", "each", "while", "do", "switch", "case", "default", "break", "continue", "return",
        "new", "delete", "typeof", "instanceof", "is", "as", "in", "throw", "try", "catch",
        "finally", "super", "this", "null", "true", "false", "undefined", "void", "namespace",
        "use", "goto");

    private final JPanel panel;
    private final JTextPane textPane;
    private final SimpleAttributeSet sKeyword = new SimpleAttributeSet();
    private final SimpleAttributeSet sType = new SimpleAttributeSet();
    private final SimpleAttributeSet sString = new SimpleAttributeSet();
    private final SimpleAttributeSet sComment = new SimpleAttributeSet();
    private final SimpleAttributeSet sNumber = new SimpleAttributeSet();

    private Program program;
    private byte[] image;
    private List<AbcFile> abcs = new ArrayList<>();
    private NavigableMap<Long, MethodLoc> avm2 = new TreeMap<>();
    private final Map<String, String> classCache = new HashMap<>();
    private List<long[]> avm1Scripts = new ArrayList<>();

    private final PluginTool tool;

    // Address -> [startOffset, endOffset] of the corresponding line in the
    // currently displayed (marker-stripped) document, and the reverse map
    // (line start offset -> address) for click-to-navigate.
    private final NavigableMap<Long, int[]> lineByAddr = new TreeMap<>();
    private final NavigableMap<Integer, Long> addrByOffset = new TreeMap<>();
    private String lastMarkedText = "";
    private Object currentHighlight;
    private boolean internalCaretChange = false;
    private final javax.swing.text.Highlighter.HighlightPainter linePainter =
        new javax.swing.text.DefaultHighlighter.DefaultHighlightPainter(
            themeColor("color.bg.currentline", new Color(0xE0, 0xE8, 0xFF)));

    public SwfDecompilerProvider(PluginTool tool, String owner) {
        super(tool, "ActionScript", owner);
        this.tool = tool;
        textPane = new JTextPane();
        textPane.setEditable(false);
        textPane.setFont(new java.awt.Font(java.awt.Font.MONOSPACED, java.awt.Font.PLAIN, 12));
        // Sync the Listing/decompiler when the user moves the caret in the panel
        // (arrow keys or click). Programmatic caret moves are guarded so they
        // don't bounce back.
        textPane.addCaretListener(e -> {
            if (!internalCaretChange) {
                navigateToOffset(e.getDot());
            }
        });
        initStyles();
        panel = new JPanel(new BorderLayout());
        panel.add(new JScrollPane(textPane), BorderLayout.CENTER);
        setTitle("ActionScript");
        setIcon(new GIcon("icon.decompiler.action.provider"));
        setDefaultWindowPosition(docking.WindowPosition.RIGHT);
        render("// ghidra-swf: navigate to a SWF function to see its ActionScript.");
        // Register the provider with the tool (adds it to the Window menu) and
        // show it. Local actions must be added AFTER the provider is registered.
        setVisible(true);
        createActions();
    }

    private void createActions() {
        DockingAction copy = new DockingAction("Copy ActionScript", getOwner()) {
            @Override
            public void actionPerformed(ActionContext context) {
                String sel = textPane.getSelectedText();
                String text = sel != null ? sel : textPane.getText();
                java.awt.Toolkit.getDefaultToolkit().getSystemClipboard()
                    .setContents(new java.awt.datatransfer.StringSelection(text), null);
            }
        };
        copy.setToolBarData(new ToolBarData(new GIcon("icon.copy"), null));
        copy.setDescription("Copy the ActionScript (selection, or all) to the clipboard");
        copy.markHelpUnnecessary();
        dockingTool.addLocalAction(this, copy);

        DockingAction export = new DockingAction("Export ActionScript", getOwner()) {
            @Override
            public void actionPerformed(ActionContext context) {
                exportToFile();
            }
        };
        export.setToolBarData(new ToolBarData(new GIcon("icon.decompiler.action.export"), null));
        export.setDescription("Export the current ActionScript to a .as file");
        export.markHelpUnnecessary();
        dockingTool.addLocalAction(this, export);
    }

    private void exportToFile() {
        String text = textPane.getText();
        if (text.isEmpty()) {
            return;
        }
        GhidraFileChooser chooser = new GhidraFileChooser(panel);
        chooser.setTitle("Export ActionScript");
        chooser.setFileFilter(ExtensionFileFilter.forExtensions("ActionScript source", "as"));
        File file = chooser.getSelectedFile(true);
        chooser.dispose();
        if (file == null) {
            return;
        }
        if (!file.getName().contains(".")) {
            file = new File(file.getParentFile(), file.getName() + ".as");
        }
        try {
            Files.writeString(file.toPath(), text);
            Msg.info(this, "Exported ActionScript to " + file.getAbsolutePath());
        }
        catch (Exception e) {
            Msg.showError(this, panel, "Export failed", "Could not write " + file + ": "
                + e.getMessage());
        }
    }

    private void initStyles() {
        StyleConstants.setForeground(sKeyword, themeColor("color.fg.decompiler.keyword",
            new Color(0x00, 0x00, 0xCC)));
        StyleConstants.setBold(sKeyword, true);
        StyleConstants.setForeground(sType, themeColor("color.fg.decompiler.type",
            new Color(0x2B, 0x91, 0xAF)));
        StyleConstants.setForeground(sString, themeColor("color.fg.decompiler.constant",
            new Color(0x00, 0x80, 0x00)));
        StyleConstants.setForeground(sNumber, themeColor("color.fg.decompiler.constant",
            new Color(0x00, 0x80, 0x00)));
        StyleConstants.setForeground(sComment, themeColor("color.fg.decompiler.comment",
            new Color(0x80, 0x80, 0x80)));
        StyleConstants.setItalic(sComment, true);
    }

    private static Color themeColor(String id, Color fallback) {
        try {
            Color c = Gui.getColor(id);
            return c != null ? c : fallback;
        }
        catch (Throwable t) {
            return fallback;
        }
    }

    @Override
    public JComponent getComponent() {
        return panel;
    }

    /** Re-index a newly activated program (or clear when deactivated). */
    void setProgram(Program p) {
        this.program = p;
        this.image = null;
        this.abcs = new ArrayList<>();
        this.avm2 = new TreeMap<>();
        this.avm1Scripts = new ArrayList<>();
        this.classCache.clear();
        if (p == null) {
            render("");
            return;
        }
        try {
            index();
        }
        catch (Exception e) {
            render("// ghidra-swf: could not index program: " + e.getMessage());
        }
    }

    private void index() throws IOException {
        MemoryBlock block = program.getMemory().getBlock("swf");
        if (block == null) {
            return;
        }
        image = new byte[(int) block.getSize()];
        try {
            program.getMemory().getBytes(block.getStart(), image);
        }
        catch (Exception e) {
            return;
        }
        SwfFile swf = SwfFile.parse(image);
        for (SwfTag tag : swf.getTagsRecursive()) {
            int code = tag.getCode();
            if (code == SwfTagTypes.DO_ABC || code == SwfTagTypes.DO_ABC2) {
                long start = tag.getDataOffset();
                if (code == SwfTagTypes.DO_ABC2) {
                    start += 4;
                    while (start < tag.getEndOffset() && image[(int) start] != 0) {
                        start++;
                    }
                    start++;
                }
                try {
                    AbcFile abc = AbcFile.parse(image, start, tag.getEndOffset(), tag.getName());
                    indexAbc(abc);
                }
                catch (IOException e) {
                    // skip unparsable ABC
                }
            }
            else if (code == SwfTagTypes.DO_ACTION || code == SwfTagTypes.DO_INIT_ACTION) {
                long s = tag.getDataOffset();
                if (code == SwfTagTypes.DO_INIT_ACTION) {
                    s += 2;
                }
                avm1Scripts.add(new long[] { s, tag.getEndOffset() });
            }
        }
    }

    private void indexAbc(AbcFile abc) {
        int abcIndex = abcs.size();
        abcs.add(abc);
        Map<Integer, Integer> methodToClass = new HashMap<>();
        for (int i = 0; i < abc.instances.length; i++) {
            AbcInstanceInfo inst = abc.instances[i];
            AbcClassInfo cls = abc.classes[i];
            methodToClass.put(inst.initMethodIndex, i);
            methodToClass.put(cls.initMethodIndex, i);
            for (AbcTrait t : inst.traits) {
                if (t.isMethodKind()) {
                    methodToClass.put(t.typeOrIndex, i);
                }
            }
            for (AbcTrait t : cls.traits) {
                if (t.isMethodKind()) {
                    methodToClass.put(t.typeOrIndex, i);
                }
            }
        }
        for (AbcMethodBody body : abc.bodies) {
            avm2.put(body.codeOffset, new MethodLoc(abcIndex, body.methodIndex,
                methodToClass.getOrDefault(body.methodIndex, -1), body.codeOffset,
                body.codeOffset + body.codeLength));
        }
    }

    /** Navigate the Listing/decompiler to the address mapped from a caret offset. */
    private void navigateToOffset(int offset) {
        if (program == null || addrByOffset.isEmpty()) {
            return;
        }
        Map.Entry<Integer, Long> e = addrByOffset.floorEntry(offset);
        if (e == null) {
            return;
        }
        GoToService goTo = tool.getService(GoToService.class);
        if (goTo == null) {
            return;
        }
        Address a = program.getAddressFactory().getDefaultAddressSpace().getAddress(e.getValue());
        goTo.goTo(a);
    }

    /** Update the panel for the given address (cursor location). */
    void showAddress(Address address) {
        if (program == null || address == null || image == null) {
            return;
        }
        long off = address.getOffset();
        Map.Entry<Long, MethodLoc> e = avm2.floorEntry(off);
        if (e != null && off < e.getValue().end) {
            showAvm2(e.getValue(), off);
            return;
        }
        for (long[] s : avm1Scripts) {
            if (off >= s[0] && off < s[1]) {
                showAvm1(s, off);
                return;
            }
        }
    }

    private void showAvm2(MethodLoc loc, long off) {
        AbcFile abc = abcs.get(loc.abcIndex);
        String text;
        if (loc.classIndex >= 0) {
            String key = loc.abcIndex + ":" + loc.classIndex;
            text = classCache.computeIfAbsent(key,
                k -> new As3Decompiler(abc).withSourceMarks(true).decompileClass(loc.classIndex,
                    image));
        }
        else {
            text = new As3Decompiler(abc).withSourceMarks(true).decompileMethod(loc.methodIndex,
                image);
        }
        render(text);
        highlightAddress(off);
    }

    private void showAvm1(long[] script, long off) {
        String key = "avm1:" + script[0];
        String text = classCache.computeIfAbsent(key,
            k -> new Avm1Decompiler(image).withSourceMarks(true).decompile(script[0], script[1],
                0));
        render(text);
        highlightAddress(off);
    }

    /**
     * Fills the pane with {@code marked} text (which carries invisible
     * source-address markers), stripping the markers for display, recording the
     * address&rarr;line ranges, and applying ActionScript highlighting.
     */
    private void render(String marked) {
        if (marked.equals(lastMarkedText)) {
            return; // same content already displayed; only the highlight moves
        }
        lastMarkedText = marked;
        lineByAddr.clear();
        addrByOffset.clear();
        StringBuilder display = new StringBuilder();
        int docPos = 0;
        for (String line : marked.split("\n", -1)) {
            long addr = -1;
            int a = line.indexOf('\u0001');
            String shown = line;
            if (a >= 0) {
                int b = line.indexOf('\u0002', a);
                if (b > a) {
                    try {
                        addr = Long.parseLong(line.substring(a + 1, b));
                    }
                    catch (NumberFormatException ignore) {
                        addr = -1;
                    }
                    shown = line.substring(0, a) + line.substring(b + 1);
                }
            }
            int start = docPos;
            int end = start + shown.length();
            if (addr >= 0) {
                lineByAddr.put(addr, new int[] { start, end });
                addrByOffset.put(start, addr);
            }
            display.append(shown).append('\n');
            docPos = end + 1;
        }
        StyledDocument doc = textPane.getStyledDocument();
        try {
            doc.remove(0, doc.getLength());
            doc.insertString(0, display.toString(), null);
        }
        catch (BadLocationException e) {
            return;
        }
        highlight(display.toString(), doc);
        internalCaretChange = true;
        textPane.setCaretPosition(0);
        internalCaretChange = false;
    }

    /** Highlights and scrolls to the line mapped from the given address. */
    private void highlightAddress(long off) {
        Map.Entry<Long, int[]> e = lineByAddr.floorEntry(off);
        javax.swing.text.Highlighter hl = textPane.getHighlighter();
        if (currentHighlight != null) {
            hl.removeHighlight(currentHighlight);
            currentHighlight = null;
        }
        if (e == null) {
            return;
        }
        int[] range = e.getValue();
        try {
            currentHighlight = hl.addHighlight(range[0], Math.min(range[1] + 1,
                textPane.getDocument().getLength()), linePainter);
            // Keep the caret on the synced line so subsequent arrow-key moves
            // are relative to it, but only move it when it is not already on
            // that line (so Left/Right within a line is not disrupted).
            int caret = textPane.getCaretPosition();
            if (caret < range[0] || caret > range[1]) {
                internalCaretChange = true;
                textPane.setCaretPosition(range[0]);
                internalCaretChange = false;
            }
            java.awt.Rectangle r = textPane.modelToView2D(range[0]).getBounds();
            if (r != null) {
                r.height += 40;
                textPane.scrollRectToVisible(r);
            }
        }
        catch (BadLocationException ignore) {
            // out of range; ignore
        }
    }

    private void highlight(String s, StyledDocument doc) {
        int n = s.length();
        int i = 0;
        while (i < n) {
            char c = s.charAt(i);
            if (c == '/' && i + 1 < n && s.charAt(i + 1) == '/') {
                int j = s.indexOf('\n', i);
                if (j < 0) {
                    j = n;
                }
                doc.setCharacterAttributes(i, j - i, sComment, true);
                i = j;
            }
            else if (c == '/' && i + 1 < n && s.charAt(i + 1) == '*') {
                int j = s.indexOf("*/", i + 2);
                j = j < 0 ? n : j + 2;
                doc.setCharacterAttributes(i, j - i, sComment, true);
                i = j;
            }
            else if (c == '"') {
                int j = i + 1;
                while (j < n && !(s.charAt(j) == '"' && s.charAt(j - 1) != '\\')) {
                    j++;
                }
                j = j < n ? j + 1 : n;
                doc.setCharacterAttributes(i, j - i, sString, true);
                i = j;
            }
            else if (Character.isDigit(c)) {
                int j = i;
                while (j < n && (Character.isLetterOrDigit(s.charAt(j)) || s.charAt(j) == '.'
                    || s.charAt(j) == 'x')) {
                    j++;
                }
                doc.setCharacterAttributes(i, j - i, sNumber, true);
                i = j;
            }
            else if (Character.isJavaIdentifierStart(c)) {
                int j = i;
                while (j < n && Character.isJavaIdentifierPart(s.charAt(j))) {
                    j++;
                }
                String word = s.substring(i, j);
                if (KEYWORDS.contains(word)) {
                    doc.setCharacterAttributes(i, j - i, sKeyword, true);
                }
                else if (Character.isUpperCase(c)) {
                    doc.setCharacterAttributes(i, j - i, sType, true);
                }
                i = j;
            }
            else {
                i++;
            }
        }
    }

    private static final class MethodLoc {
        final int abcIndex;
        final int methodIndex;
        final int classIndex;
        final long start;
        final long end;

        MethodLoc(int abcIndex, int methodIndex, int classIndex, long start, long end) {
            this.abcIndex = abcIndex;
            this.methodIndex = methodIndex;
            this.classIndex = classIndex;
            this.start = start;
            this.end = end;
        }
    }
}
