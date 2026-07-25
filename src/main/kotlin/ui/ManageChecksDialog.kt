package ui

import engine.TechToggleStore
import model.Technology
import java.awt.BorderLayout
import java.awt.Dimension
import java.awt.FlowLayout
import java.awt.Window
import javax.swing.BorderFactory
import javax.swing.JButton
import javax.swing.JDialog
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JScrollPane
import javax.swing.JTable
import javax.swing.JTextField
import javax.swing.ListSelectionModel
import javax.swing.RowFilter
import javax.swing.event.DocumentEvent
import javax.swing.event.DocumentListener
import javax.swing.table.AbstractTableModel
import javax.swing.table.TableRowSorter

/**
 * "Manage checks" -- lets the user disable individual technologies from the ruleset
 * without editing technologies.json, per TechToggleStore. Changes take effect
 * immediately (TechToggleStore.setEnabledBulk() persists + notifies on every edit); this
 * dialog doesn't buffer changes behind an OK/Cancel, since the underlying store has no
 * concept of "pending" state to buffer against.
 */
object ManageChecksDialog {

    /**
     * The subset of technology IDs considered "common" for the "Common only" preset.
     * Covers the servers, frameworks, languages, and cloud platforms a penetration tester
     * encounters on the overwhelming majority of modern production targets -- the 294-entry
     * full ruleset includes a long tail of niche, legacy, and region-specific technologies
     * that generate a lot of matching work for very little practical signal on typical
     * engagements. Enabling only these ~90 gives a clean default without requiring manual
     * per-technology toggles.
     *
     * Manually curated: widely-deployed by market share (nginx/Apache/IIS/Cloudflare/AWS),
     * common in pentesting targets (Laravel/Django/Rails/Spring/Express), or high
     * signal-to-noise for backend fingerprinting (Varnish/Gunicorn/Kestrel/Tomcat).
     */
    internal val COMMON_TECH_IDS: Set<String> = setOf(
        // Servers
        "nginx",
        "apache-http-server",
        "iis",
        "litespeed",
        "caddy",
        "openresty",
        "apache-tomcat",
        "jetty",
        "gunicorn",
        "kestrel",
        "varnish",
        "envoy",
        "h2o",
        "lighttpd",
        "phusion-passenger",
        "uvicorn",
        "daphne",
        "hypercorn",
        "waitress",
        "tengine",
        "glassfish",
        "websphere",
        "weblogic-server",
        "jboss-application-server",
        "amazon-ec2",
        "amazon-elb",
        "amazon-alb",
        "f5-bigip",
        "kong",
        "application-request-routing",
        "w3-total-cache",
        "wp-rocket",
        "wordpress-super-cache",
        "redis-object-cache",
        // Frameworks
        "express",
        "django",
        "ruby-on-rails",
        "laravel",
        "symfony",
        "spring",
        "next-js",
        "nuxt-js",
        "flask",
        "fastapi",
        "koa",
        "nestjs",
        "codeigniter",
        "cakephp",
        "yii",
        "zend",
        "microsoft-asp-net",
        "react",
        "graphql",
        "phoenix",
        "meteor",
        "sails-js",
        "hono",
        "actix-web",
        "ktor",
        "micronaut",
        "quarkus",
        "java-servlet",
        "javaserver-pages",
        "javaserver-faces",
        "mod-wsgi",
        "mod-jk",
        "mod-perl",
        "thinkphp",
        "livewire",
        // Languages
        "php",
        "python",
        "ruby",
        "java",
        "node-js-raw-runtime",
        "go-net-http",
        "perl",
        "lua",
        "dart",
        "erlang",
        "bun",
        // Cloud / CDN
        "amazon-web-services",
        "azure",
        "cloudflare-workers",
        "vercel",
        "heroku",
        "google-cloud-load-balancing",
        "fly-io",
        "render",
        "railway",
        "netlify",
        "github-pages",
        "wp-engine",
        "kinsta",
        "pantheon",
        "siteground",
        "cloudways",
        "hetzner",
        "ovhcloud",
        "akamai-connected-cloud"
    )

    fun show(owner: Window?, technologies: List<Technology>, toggleStore: TechToggleStore) {
        val dialog = JDialog(owner, "Manage checks", java.awt.Dialog.ModalityType.APPLICATION_MODAL)
        dialog.contentPane.layout = BorderLayout()

        val model = ChecksTableModel(technologies, toggleStore)
        val table = JTable(model)
        table.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION)
        table.columnModel.getColumn(0).apply {
            preferredWidth = 40
            maxWidth = 40
        }
        table.columnModel.getColumn(1).preferredWidth = 260
        table.columnModel.getColumn(2).preferredWidth = 120
        table.rowHeight = 22
        table.fillsViewportHeight = true

        val sorter = TableRowSorter(model)
        table.rowSorter = sorter

        // --- Top bar: search field + enabled count ---
        val searchField = JTextField(24)
        val countLabel = JLabel()

        fun refreshCount() {
            val disabledCount = technologies.count { !toggleStore.isEnabled(it.id) }
            countLabel.text = "${technologies.size - disabledCount} of ${technologies.size} checks enabled"
        }
        refreshCount()

        // The table model doesn't own enabled/disabled state -- it reads through to
        // toggleStore on every getValueAt() call -- so a single fireTableDataChanged()
        // after any edit keeps every row (including ones a bulk action touched but the
        // table cell editor never directly wrote to) in sync, and refreshes the count.
        toggleStore.addChangeListener {
            javax.swing.SwingUtilities.invokeLater {
                model.fireTableDataChanged()
                refreshCount()
            }
        }

        searchField.document.addDocumentListener(object : DocumentListener {
            private fun apply() {
                val text = searchField.text
                sorter.rowFilter = if (text.isBlank()) {
                    null
                } else {
                    RowFilter.regexFilter("(?i)" + java.util.regex.Pattern.quote(text), 1, 2)
                }
            }
            override fun insertUpdate(e: DocumentEvent) = apply()
            override fun removeUpdate(e: DocumentEvent) = apply()
            override fun changedUpdate(e: DocumentEvent) = apply()
        })

        val topBar = JPanel(BorderLayout())
        topBar.border = BorderFactory.createEmptyBorder(6, 6, 6, 6)
        val searchPanel = JPanel(FlowLayout(FlowLayout.LEFT, 4, 0))
        searchPanel.add(JLabel("Filter:"))
        searchPanel.add(searchField)
        topBar.add(searchPanel, BorderLayout.WEST)
        topBar.add(countLabel, BorderLayout.EAST)

        // --- Bottom bar: bulk actions (act on the rows currently visible through the
        // filter, not the whole ruleset -- so "disable all" after typing a category name
        // in the filter only disables that category). ---
        fun visibleIds(): List<String> {
            val ids = mutableListOf<String>()
            for (viewRow in 0 until table.rowCount) {
                val modelRow = table.convertRowIndexToModel(viewRow)
                ids.add(model.techIdAt(modelRow))
            }
            return ids
        }

        val enableAllButton = JButton("Enable all shown")
        enableAllButton.addActionListener {
            toggleStore.setEnabledBulk(visibleIds(), true)
        }
        val disableAllButton = JButton("Disable all shown")
        disableAllButton.addActionListener {
            toggleStore.setEnabledBulk(visibleIds(), false)
        }
        val commonOnlyButton = JButton("Common only")
        commonOnlyButton.toolTipText = "Enable only widely-deployed technologies, disable the long tail of niche/rare ones"
        commonOnlyButton.addActionListener {
            val confirm = javax.swing.JOptionPane.showConfirmDialog(
                dialog,
                "This disables every check except the ${COMMON_TECH_IDS.size} most common technologies, " +
                    "across the whole ruleset (ignoring the current filter). Continue?",
                "Common only",
                javax.swing.JOptionPane.YES_NO_OPTION
            )
            if (confirm == javax.swing.JOptionPane.YES_OPTION) {
                val allIds = technologies.map { it.id }
                toggleStore.setEnabledBulk(allIds, false)
                toggleStore.setEnabledBulk(allIds.filter { it in COMMON_TECH_IDS }, true)
            }
        }
        val closeButton = JButton("Close")
        closeButton.addActionListener { dialog.dispose() }

        val bottomBar = JPanel(BorderLayout())
        bottomBar.border = BorderFactory.createEmptyBorder(6, 6, 6, 6)
        val bulkPanel = JPanel(FlowLayout(FlowLayout.LEFT, 4, 0))
        bulkPanel.add(enableAllButton)
        bulkPanel.add(disableAllButton)
        bulkPanel.add(commonOnlyButton)
        bottomBar.add(bulkPanel, BorderLayout.WEST)
        val closePanel = JPanel(FlowLayout(FlowLayout.RIGHT, 4, 0))
        closePanel.add(closeButton)
        bottomBar.add(closePanel, BorderLayout.EAST)

        val scroll = JScrollPane(table)

        dialog.contentPane.add(topBar, BorderLayout.NORTH)
        dialog.contentPane.add(scroll, BorderLayout.CENTER)
        dialog.contentPane.add(bottomBar, BorderLayout.SOUTH)

        dialog.preferredSize = Dimension(520, 560)
        dialog.pack()
        dialog.setLocationRelativeTo(owner)
        dialog.isVisible = true
    }

    private class ChecksTableModel(
        private val technologies: List<Technology>,
        private val toggleStore: TechToggleStore
    ) : AbstractTableModel() {

        private val columns = arrayOf("On", "Technology", "Category")

        fun techIdAt(row: Int): String = technologies[row].id

        override fun getRowCount(): Int = technologies.size
        override fun getColumnCount(): Int = columns.size
        override fun getColumnName(column: Int): String = columns[column]
        override fun getColumnClass(columnIndex: Int): Class<*> =
            if (columnIndex == 0) java.lang.Boolean::class.java else String::class.java

        override fun isCellEditable(rowIndex: Int, columnIndex: Int): Boolean = columnIndex == 0

        override fun getValueAt(rowIndex: Int, columnIndex: Int): Any {
            val tech = technologies[rowIndex]
            return when (columnIndex) {
                0 -> toggleStore.isEnabled(tech.id)
                1 -> tech.name
                else -> tech.category.name
            }
        }

        override fun setValueAt(aValue: Any?, rowIndex: Int, columnIndex: Int) {
            if (columnIndex != 0) return
            val enabled = aValue as? Boolean ?: return
            toggleStore.setEnabled(technologies[rowIndex].id, enabled)
            fireTableCellUpdated(rowIndex, columnIndex)
        }
    }
}
