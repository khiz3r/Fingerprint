package ui

import burp.api.montoya.MontoyaApi
import engine.DetectionStore
import engine.SettingsStore
import engine.TechToggleStore
import model.Technology
import java.awt.BasicStroke
import java.awt.BorderLayout
import java.awt.Color
import java.awt.Component
import java.awt.FlowLayout
import java.awt.Font
import java.awt.Graphics
import java.awt.Graphics2D
import java.awt.RenderingHints
import javax.swing.BorderFactory
import javax.swing.Icon
import javax.swing.JButton
import javax.swing.JSeparator
import javax.swing.JLabel
import javax.swing.JOptionPane
import javax.swing.JPanel
import javax.swing.JScrollPane
import javax.swing.JSpinner
import javax.swing.JSplitPane
import javax.swing.JTextField
import javax.swing.JTree
import javax.swing.SpinnerNumberModel
import javax.swing.SwingConstants
import javax.swing.SwingUtilities
import javax.swing.event.ChangeListener
import javax.swing.event.DocumentEvent
import javax.swing.event.DocumentListener
import javax.swing.event.TreeSelectionListener
import javax.swing.tree.DefaultMutableTreeNode
import javax.swing.tree.DefaultTreeCellRenderer
import javax.swing.tree.DefaultTreeModel

class FingerprintTab(
    private val api: MontoyaApi,
    private val detectionStore: DetectionStore,
    private val technologies: List<Technology>,
    private val techToggleStore: TechToggleStore,
    private val settingsStore: SettingsStore,
    private val onClearResults: () -> Unit
) {

    val component: JPanel = JPanel(BorderLayout())

    private val tree = JTree(DefaultMutableTreeNode("Fingerprint results"))
    private val filterField = JTextField(20)
    private val viewer = DetectionViewerPanel(api)
    private val memoryLabel = JLabel()

    // Small signature label anchored in the middle of the toolbar, between the
    // Clear/Filter controls on the left and the Project data/Stack controls on the right.
    private val signatureLabel = JLabel("khiz3r", SwingConstants.CENTER).apply {
        font = font.deriveFont(Font.BOLD)
        foreground = Color(0xFF8C3A)
    }

    private var currentFilter = ""

    init {
        tree.isRootVisible = false
        tree.showsRootHandles = true

        // Force a plain BasicTreeUI instead of trusting UIManager to resolve whatever
        // tree UI Burp's active LAF (FlatLaf) provides. On a fresh Burp start this
        // resolves fine, but on an extension reload the JTree/renderer classes come
        // from a brand new isolated classloader while UIManager's cached UI-class
        // mapping can still be wired to the *previous* load's classloader. The install
        // then silently no-ops instead of throwing, and you get a flat, indent-less,
        // icon-less tree -- exactly the "broken" look after reload/restart. Installing
        // BasicTreeUI explicitly sidesteps UIManager's class lookup entirely, so this
        // can't go stale across reloads. We lose FlatLaf's cosmetic tree styling, but
        // indentation/lines/toggle behavior become reload-proof.
        tree.setUI(javax.swing.plaf.basic.BasicTreeUI())

        // Also stop relying on LAF-supplied icons (same failure mode: if icon lookup
        // for this classloader comes back null, DefaultTreeCellRenderer just draws no
        // icon at all, which shrinks the per-depth indent down to almost nothing and
        // makes a deep tree look collapsed/flat even though it's logically expanded
        // correctly). TreeIcons below are self-painted vector shapes -- no dependency
        // on any icon resource lookup, LAF, or classloader, so they can't go stale
        // across a reload either. Falls back to a generic folder/leaf pair as the
        // renderer's base default; per-row assignment (by node type/category) happens
        // in FilterHighlightTreeCellRenderer itself.
        val filterRenderer = FilterHighlightTreeCellRenderer { currentFilter }
        filterRenderer.openIcon = TreeIcons.DEFAULT
        filterRenderer.closedIcon = TreeIcons.DEFAULT
        filterRenderer.leafIcon = TreeIcons.REQUEST

        // BasicTreeUI reads these two client properties for per-depth pixel indent;
        // pin them explicitly rather than trusting whatever the active LAF's UIManager
        // defaults resolve to (same classloader-staleness risk as the UI delegate
        // itself). 12/12 matches FlatLaf's typical spacing closely enough to look
        // native while being independent of it.
        tree.putClientProperty("JTree.lineStyle", "Angled")
        (tree.ui as? javax.swing.plaf.basic.BasicTreeUI)?.apply {
            leftChildIndent = 12
            rightChildIndent = 12
        }

        // The theme's default Tree.selectionBackground reads as barely distinguishable
        // from the unselected row background on this dark theme, making it hard to tell
        // at a glance which row is actually selected. Lighten it relative to whatever
        // the active theme already provides (rather than hardcoding a color) so this
        // still looks correct if the user is on a lighter Burp theme.
        //
        // Note: JTree itself has no setSelectionBackground() (that's JList/JTable) --
        // selection color for a JTree is a property of its cell renderer instead, hence
        // setting it on the DefaultTreeCellRenderer subclass here rather than on `tree`.
        val baseSelectionBg = javax.swing.UIManager.getColor("Tree.selectionBackground") ?: Color(0x4A4A4A)
        filterRenderer.backgroundSelectionColor = lighten(baseSelectionBg, 0.22f)

        tree.cellRenderer = filterRenderer

        // Toolbar uses BorderLayout so the left group (Clear + Filter) is anchored west
        // and the right group (Stack toggle + memory label) is anchored east — the gap
        // between them expands with the window, matching the way Burp's own tab bars use
        // the full width of the row without wasting space.
        val toolbar = JPanel(BorderLayout())
        toolbar.border = BorderFactory.createEmptyBorder(2, 4, 2, 4)

        val clearButton = JButton("Clear results")
        clearButton.addActionListener {
            val confirm = JOptionPane.showConfirmDialog(
                component,
                "This wipes all fingerprint results (persisted and in-memory) for this project. Continue?",
                "Clear results",
                JOptionPane.YES_NO_OPTION
            )
            if (confirm == JOptionPane.YES_OPTION) {
                detectionStore.clearAll()
                onClearResults()
                // detectionStore.clearAll() rebuilds the tree asynchronously via the
                // change-listener (SwingUtilities.invokeLater), but the detail viewer on
                // the right doesn't listen for store changes at all — it only updates in
                // response to tree selection events. So without this, "Clear results"
                // wiped every row out of the tree but left whatever request/response was
                // last selected still sitting in the viewer pane, looking like the tab
                // "didn't clear". Reset both explicitly and immediately.
                tree.clearSelection()
                viewer.clear()
            }
        }

        // Master on/off switch: when off, Extension.dispatch() bails out before doing any
        // work at all for every HTTP response Burp hands it (see SettingsStore.scanningEnabled
        // and Extension.kt) -- no scanning, no dedupe/matcher work, nothing. The tab, tree,
        // and all previously recorded findings are left exactly as they were; only new
        // detection stops. Colored so the current state reads at a glance without needing
        // to read the label text.
        val scanToggleButton = JButton()
        scanToggleButton.isFocusPainted = false
        fun refreshScanToggleButton() {
            if (settingsStore.scanningEnabled) {
                scanToggleButton.text = "Scanning: ON"
                scanToggleButton.foreground = Color(0x4CAF50)
                scanToggleButton.toolTipText = "Click to stop all scanning (existing findings are kept)"
            } else {
                scanToggleButton.text = "Scanning: OFF"
                scanToggleButton.foreground = Color(0xE05555)
                scanToggleButton.toolTipText = "Click to resume scanning"
            }
        }
        refreshScanToggleButton()
        scanToggleButton.addActionListener {
            settingsStore.setScanningEnabled(!settingsStore.scanningEnabled)
        }
        // Covers the case where scanningEnabled is ever flipped from somewhere other
        // than this button -- keeps the label/color honest, same pattern as the
        // threshold spinner above.
        settingsStore.addChangeListener {
            SwingUtilities.invokeLater { refreshScanToggleButton() }
        }

        val manageChecksButton = JButton("Manage checks")
        manageChecksButton.toolTipText = "Enable/disable individual technology checks without editing technologies.json"
        manageChecksButton.addActionListener {
            val owner = SwingUtilities.getWindowAncestor(component)
            ManageChecksDialog.show(owner, technologies, techToggleStore)
        }

        // How many distinct-URL requests must match a technology before it flips from
        // TENTATIVE to CONFIRMED for a host (was a hardcoded constant in DetectionStore;
        // now a live, persisted preference -- see SettingsStore). Bounds come from
        // SettingsStore itself so this control can never propose a value the store would
        // just clamp anyway.
        val thresholdSpinnerModel = SpinnerNumberModel(
            settingsStore.confirmedThreshold,
            SettingsStore.MIN_THRESHOLD,
            SettingsStore.MAX_THRESHOLD,
            1
        )
        val thresholdSpinner = JSpinner(thresholdSpinnerModel)
        thresholdSpinner.toolTipText = "Number of distinct requests required before a technology is marked Confirmed and stops being scanned for on that host"
        // Keep the spinner's text field narrow (default is quite wide for a 1-2 digit
        // number) so it doesn't crowd the rest of the toolbar.
        (thresholdSpinner.editor as? JSpinner.DefaultEditor)?.textField?.columns = 3
        thresholdSpinner.addChangeListener(ChangeListener {
            settingsStore.setConfirmedThreshold(thresholdSpinnerModel.number.toInt())
        })
        // If something else changes the threshold (currently nothing does, but this
        // keeps the spinner honest if that ever changes) or on load, reflect the store's
        // clamped value rather than whatever was last typed.
        settingsStore.addChangeListener {
            SwingUtilities.invokeLater {
                if (thresholdSpinnerModel.number.toInt() != settingsStore.confirmedThreshold) {
                    thresholdSpinnerModel.value = settingsStore.confirmedThreshold
                }
            }
        }

        // Left section: Clear + Manage checks + Confirm-after spinner + Filter host search field
        val leftGroup = JPanel(FlowLayout(FlowLayout.LEFT, 4, 0))
        leftGroup.isOpaque = false
        leftGroup.add(scanToggleButton)
        leftGroup.add(JSeparator(SwingConstants.VERTICAL).also {
            it.preferredSize = java.awt.Dimension(1, 20)
        })
        leftGroup.add(clearButton)
        leftGroup.add(manageChecksButton)
        leftGroup.add(JLabel("Confirm after:"))
        leftGroup.add(thresholdSpinner)
        leftGroup.add(JLabel("requests"))
        leftGroup.add(JLabel("Filter hosts:"))
        leftGroup.add(filterField)

        // Right section: Stack/Side-by-side toggle (moved here from DetectionViewerPanel
        // so it sits in one consistent row with the other controls, and the viewer panel
        // uses its full vertical space for content) + memory label.
        val rightGroup = JPanel(FlowLayout(FlowLayout.RIGHT, 4, 0))
        rightGroup.isOpaque = false
        val stackToggle = viewer.layoutToggleButton()
        rightGroup.add(memoryLabel)
        rightGroup.add(JSeparator(SwingConstants.VERTICAL).also {
            it.preferredSize = java.awt.Dimension(1, 20)
        })
        rightGroup.add(stackToggle)

        toolbar.add(leftGroup, BorderLayout.WEST)
        toolbar.add(signatureLabel, BorderLayout.CENTER)
        toolbar.add(rightGroup, BorderLayout.EAST)

        filterField.document.addDocumentListener(object : DocumentListener {
            override fun insertUpdate(e: DocumentEvent) = applyFilter()
            override fun removeUpdate(e: DocumentEvent) = applyFilter()
            override fun changedUpdate(e: DocumentEvent) = applyFilter()
        })

        val treeScroll = JScrollPane(tree)
        treeScroll.border = BorderFactory.createEmptyBorder()

        val split = JSplitPane(JSplitPane.HORIZONTAL_SPLIT, treeScroll, viewer.component)
        split.resizeWeight = 0.35
        split.dividerLocation = 380

        component.add(toolbar, BorderLayout.NORTH)
        component.add(split, BorderLayout.CENTER)

        tree.addTreeSelectionListener(TreeSelectionListener {
            val node = tree.selectionPath?.lastPathComponent as? DefaultMutableTreeNode ?: return@TreeSelectionListener
            val data = node.userObject as? NodeData.RequestNode ?: return@TreeSelectionListener
            viewer.show(data.detection)
        })

        val refreshPending = java.util.concurrent.atomic.AtomicBoolean(false)
        detectionStore.addChangeListener {
            // Only ever one refresh in flight. If a burst of detections arrives faster
            // than the EDT can process them (easy to hit under normal browsing/scanning
            // traffic -- this fires once per recorded detection, from up to 4 worker
            // threads), previously every single one queued its own full tree-model
            // rebuild, and dozens of these back-to-back rebuilds could visibly tear the
            // tree mid-repaint. Coalescing to one pending refresh doesn't lose any data:
            // whichever refresh actually runs always calls detectionStore.snapshot() at
            // that moment, so it picks up everything recorded so far regardless of how
            // many notifications got collapsed into it.
            if (refreshPending.compareAndSet(false, true)) {
                SwingUtilities.invokeLater {
                    refreshPending.set(false)
                    refreshTree()
                }
            }
        }

        // Initial tree population. FingerprintTab is constructed in
        // Extension.initialize(), which Burp calls on its extension-loading thread —
        // not the EDT. All Swing state mutations (tree.model, label text, etc.) must
        // happen on the EDT, so defer the first refresh there.
        SwingUtilities.invokeLater { refreshTree() }
    }

    /** Blends [color] toward white by [amount] (0..1) without hardcoding an absolute shade. */
    private fun lighten(color: Color, amount: Float): Color {
        val r = (color.red + (255 - color.red) * amount).toInt().coerceIn(0, 255)
        val g = (color.green + (255 - color.green) * amount).toInt().coerceIn(0, 255)
        val b = (color.blue + (255 - color.blue) * amount).toInt().coerceIn(0, 255)
        return Color(r, g, b)
    }

    private fun applyFilter() {
        currentFilter = filterField.text
        refreshTree()
    }

    private fun refreshTree() {
        val oldRoot = tree.model.root as? DefaultMutableTreeNode
        val expandedKeys = mutableSetOf<List<String>>()
        if (oldRoot != null) {
            for (row in 0 until tree.rowCount) {
                val path = tree.getPathForRow(row)
                if (path != null && tree.isExpanded(path)) {
                    expandedKeys.add(pathKey(path.lastPathComponent as DefaultMutableTreeNode))
                }
            }
        }
        val selectedKey = tree.selectionPath?.let { pathKey(it.lastPathComponent as DefaultMutableTreeNode) }

        val snapshot = detectionStore.snapshot()
        val newRoot = HostTreeModel.build(snapshot, currentFilter)
        tree.model = DefaultTreeModel(newRoot)

        memoryLabel.text = "Project data: ${formatBytes(detectionStore.estimatedMemoryBytes())}"

        // Re-expand top-level (host) nodes by default so the tree doesn't collapse back
        // to fully-closed on every new detection. Only the host level is auto-expanded —
        // category/technology/request nodes are left for the user to open manually, so a
        // rehydrate that repopulates many hosts at once doesn't dump a huge fully-opened
        // tree in your face; you drill into what you actually want to look at.
        //
        // Bug fix: this previously called `tree.expandRow(i)` for i in 0 until
        // childCount. expandRow() takes a *visible row index*, not a child index — and
        // expanding row 0 inserts that host's category/tech children as new rows
        // immediately after it, shifting every subsequent host down. So on the very next
        // iteration, "row 1" was no longer host #1, it was host #0's first category node,
        // and so on for every host after it. Expanding by TreePath instead of row index
        // makes each expansion independent of how many rows earlier expansions already
        // inserted.
        for (i in 0 until newRoot.childCount) {
            val hostNode = newRoot.getChildAt(i) as DefaultMutableTreeNode
            tree.expandPath(javax.swing.tree.TreePath(hostNode.path))
        }
        // ...then restore whatever the user had manually expanded/selected before this
        // rebuild, matched by stable identity (host name / category / tech id / request
        // position) rather than the node's display label — the label changes on every
        // count or state update (e.g. "TENTATIVE (2)" -> "TENTATIVE (3)"), so matching on
        // label would silently fail to restore right when it matters most: mid-scan.
        restoreExpansionAndSelection(newRoot, expandedKeys, selectedKey)
    }

    /** Human-readable byte count (B / KB / MB / GB), for the toolbar's project-data size label. */
    private fun formatBytes(bytes: Long): String {
        if (bytes < 1024) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024) return String.format("%.1f KB", kb)
        val mb = kb / 1024.0
        if (mb < 1024) return String.format("%.1f MB", mb)
        val gb = mb / 1024.0
        return String.format("%.2f GB", gb)
    }

    /** Stable identity for a node, independent of its (possibly still-changing) display label. */
    private fun nodeKey(userObject: Any?, siblingIndex: Int): String = when (userObject) {
        is NodeData.HostNode -> "H:${userObject.host}"
        is NodeData.CategoryNode -> "C:${userObject.category.name}"
        is NodeData.TechNode -> "T:${userObject.techId}"
        is NodeData.RequestNode -> "R:$siblingIndex"
        else -> "?:$siblingIndex"
    }

    private fun pathKey(node: DefaultMutableTreeNode): List<String> {
        val keys = mutableListOf<String>()
        var current: DefaultMutableTreeNode? = node
        while (current != null && current.parent != null) {
            val parent = current.parent as DefaultMutableTreeNode
            keys.add(0, nodeKey(current.userObject, parent.getIndex(current)))
            current = parent
        }
        return keys
    }

    private fun restoreExpansionAndSelection(
        root: DefaultMutableTreeNode,
        expandedKeys: Set<List<String>>,
        selectedKey: List<String>?
    ) {
        fun walk(node: DefaultMutableTreeNode) {
            val key = pathKey(node)
            if (expandedKeys.contains(key)) {
                tree.expandPath(javax.swing.tree.TreePath(node.path))
            }
            if (selectedKey != null && key == selectedKey) {
                tree.selectionPath = javax.swing.tree.TreePath(node.path)
            }
            for (i in 0 until node.childCount) {
                walk(node.getChildAt(i) as DefaultMutableTreeNode)
            }
        }
        for (i in 0 until root.childCount) {
            walk(root.getChildAt(i) as DefaultMutableTreeNode)
        }
    }
}

/**
 * A small self-painted vector icon (14x14 by default). Deliberately avoids any
 * UIManager/LAF/resource-file lookup -- everything is drawn with plain Graphics2D calls,
 * so these can't go missing or fall back to blank across an extension reload the way
 * LAF-supplied tree icons did (see the BasicTreeUI note in FingerprintTab.init).
 */
private class ShapeIcon(
    private val size: Int = 14,
    private val paint: (g2: Graphics2D, w: Int, h: Int) -> Unit
) : Icon {
    override fun getIconWidth() = size
    override fun getIconHeight() = size

    override fun paintIcon(c: Component?, g: Graphics, x: Int, y: Int) {
        val g2 = g.create() as Graphics2D
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        g2.translate(x, y)
        paint(g2, size, size)
        g2.dispose()
    }
}

/**
 * One distinct symbol + color per node type/category, so a glance at the left edge of a
 * row tells you what it is without reading the label -- a host vs. a SERVER finding vs. a
 * FRAMEWORK finding vs. a single request all look different at a glance.
 */
private object TreeIcons {
    private val WHITE = Color(0xFFFFFF)
    val HOST_COLOR = WHITE
    val SERVER_COLOR = WHITE
    val LANGUAGE_COLOR = WHITE
    val FRAMEWORK_COLOR = WHITE
    val CLOUD_PLATFORM_COLOR = WHITE
    val REQUEST_COLOR = WHITE
    val DEFAULT_COLOR = WHITE

    /** Globe: outer circle + equator + one meridian ellipse. */
    val HOST: Icon = ShapeIcon { g2, w, h ->
        g2.color = HOST_COLOR
        g2.stroke = BasicStroke(1.3f)
        g2.drawOval(1, 1, w - 2, h - 2)
        g2.drawLine(1, h / 2, w - 1, h / 2)
        g2.drawOval(w / 4, 1, w / 2, h - 2)
    }

    /** Server rack: three stacked bars, each with a small status dot. */
    val SERVER: Icon = ShapeIcon { g2, w, h ->
        val barH = (h - 2) / 3
        for (i in 0 until 3) {
            val y = 1 + i * barH
            g2.color = SERVER_COLOR
            g2.fillRoundRect(1, y, w - 2, barH - 1, 2, 2)
            g2.color = Color(0x1E1E1E)
            g2.fillOval(w - 5, y + (barH - 1) / 2, 2, 2)
        }
    }

    /** Code brackets "</>": used for LANGUAGE. */
    val LANGUAGE: Icon = ShapeIcon { g2, w, h ->
        g2.color = LANGUAGE_COLOR
        g2.stroke = BasicStroke(1.6f)
        g2.drawLine(5, 3, 1, h / 2)
        g2.drawLine(1, h / 2, 5, h - 3)
        g2.drawLine(w - 5, 3, w - 1, h / 2)
        g2.drawLine(w - 1, h / 2, w - 5, h - 3)
        g2.drawLine(w / 2 + 2, 2, w / 2 - 2, h - 2)
    }

    /** Overlapping layers: used for FRAMEWORK (a framework sits as a layer over a language). */
    val FRAMEWORK: Icon = ShapeIcon { g2, w, h ->
        g2.color = FRAMEWORK_COLOR
        g2.stroke = BasicStroke(1.3f)
        g2.drawRect(1, h - 6, w - 4, 5)
        g2.drawRect(3, h - 9, w - 4, 5)
        g2.drawRect(5, h - 12, w - 4, 5)
    }

    /** Cloud: three overlapping ovals over a rounded base. */
    val CLOUD_PLATFORM: Icon = ShapeIcon { g2, w, h ->
        g2.color = CLOUD_PLATFORM_COLOR
        g2.fillOval(1, h / 2 - 2, 6, 6)
        g2.fillOval(4, h / 2 - 4, 7, 7)
        g2.fillOval(8, h / 2 - 2, 6, 6)
        g2.fillRoundRect(1, h / 2 + 1, w - 2, h / 2 - 3, 3, 3)
    }

    /** Right-pointing chevron/arrow: an individual captured request. */
    val REQUEST: Icon = ShapeIcon { g2, w, h ->
        g2.color = REQUEST_COLOR
        g2.stroke = BasicStroke(1.5f)
        g2.drawLine(2, h / 2, w - 5, h / 2)
        g2.drawLine(w - 7, 3, w - 2, h / 2)
        g2.drawLine(w - 7, h - 3, w - 2, h / 2)
    }

    /** Small generic tag, used for any category name not explicitly styled above. */
    val DEFAULT: Icon = ShapeIcon { g2, w, h ->
        g2.color = DEFAULT_COLOR
        g2.stroke = BasicStroke(1.2f)
        g2.drawRoundRect(1, 2, w - 2, h - 5, 3, 3)
        g2.fillOval(w - 6, 4, 2, 2)
    }

    fun iconFor(categoryName: String): Icon = when (categoryName) {
        "SERVER" -> SERVER
        "LANGUAGE" -> LANGUAGE
        "FRAMEWORK" -> FRAMEWORK
        "CLOUD_PLATFORM" -> CLOUD_PLATFORM
        else -> DEFAULT
    }
}

/**
 * Tree cell renderer that:
 *  - assigns a distinct symbol + color per node type (host / SERVER / LANGUAGE /
 *    FRAMEWORK / CLOUD_PLATFORM / request), so the tree is scannable by shape and color
 *    without reading every label
 *  - tints each row's text to match its icon color when unselected, so the color-coding
 *    isn't limited to a 14px icon -- the whole row reads as "this is a FRAMEWORK row" etc.
 *  - highlights the substring of a host node's label matching the live "Filter hosts:"
 *    text (case-insensitive), using the same orange accent as the rest of the toolbar.
 *    HostTreeModel.build() already restricts which hosts are shown to those whose name
 *    contains the filter substring -- this renderer makes that match visible directly on
 *    the row instead of leaving the user to spot it themselves. Only host nodes are
 *    filter-highlighted (category/tech/request rows aren't matched against the host
 *    filter at all, so highlighting them would be misleading).
 */
private class FilterHighlightTreeCellRenderer(
    private val currentFilter: () -> String
) : DefaultTreeCellRenderer() {

    companion object {
        private val HIGHLIGHT_BG = Color(0xFF8C3A)
        private val HIGHLIGHT_FG = Color(0x1E1E1E)
    }

    override fun getTreeCellRendererComponent(
        tree: JTree,
        value: Any?,
        selected: Boolean,
        expanded: Boolean,
        leaf: Boolean,
        row: Int,
        hasFocus: Boolean
    ): Component {
        val label = super.getTreeCellRendererComponent(
            tree, value, selected, expanded, leaf, row, hasFocus
        ) as JLabel

        val node = value as? DefaultMutableTreeNode
        val userObject = node?.userObject

        // Symbol per node type -- shape alone carries the distinction now (uniform
        // bright-white icons), so row text stays at the theme's default color instead
        // of being tinted per category.
        when (userObject) {
            is NodeData.HostNode -> label.icon = TreeIcons.HOST
            is NodeData.CategoryNode -> label.icon = TreeIcons.iconFor(userObject.category.name)
            is NodeData.TechNode -> label.icon = TreeIcons.iconFor(userObject.entry.technology.category.name)
            is NodeData.RequestNode -> label.icon = TreeIcons.REQUEST
            else -> {}
        }

        val isHostNode = userObject is NodeData.HostNode
        val filter = currentFilter().trim()
        val plainText = label.text

        if (!isHostNode || filter.isEmpty() || plainText == null) {
            return label
        }

        val matchIndex = plainText.indexOf(filter, ignoreCase = true)
        if (matchIndex < 0) {
            return label
        }

        val before = escapeHtml(plainText.substring(0, matchIndex))
        val match = escapeHtml(plainText.substring(matchIndex, matchIndex + filter.length))
        val after = escapeHtml(plainText.substring(matchIndex + filter.length))
        val bgHex = String.format("#%06X", HIGHLIGHT_BG.rgb and 0xFFFFFF)
        val fgHex = String.format("#%06X", HIGHLIGHT_FG.rgb and 0xFFFFFF)
        label.text = "<html>$before<span style='background-color:$bgHex;color:$fgHex'>&nbsp;$match&nbsp;</span>$after</html>"
        return label
    }

    private fun escapeHtml(text: String): String {
        return text
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
    }
}