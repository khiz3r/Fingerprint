package ui

import engine.TechEntry
import model.Detection
import model.TechCategory
import javax.swing.tree.DefaultMutableTreeNode

/** userObject payloads for each tree node depth. */
sealed class NodeData {
    data class HostNode(val host: String) : NodeData() {
        override fun toString() = host
    }

    data class CategoryNode(val category: TechCategory, val count: Int) : NodeData() {
        override fun toString() = "$category ($count)"
    }

    data class TechNode(val techId: String, val entry: TechEntry) : NodeData() {
        override fun toString(): String {
            val stateLabel = entry.state.name
            return "${entry.technology.name} (${entry.technology.category}) — $stateLabel (${entry.detections.size})"
        }
    }

    data class RequestNode(val detection: Detection) : NodeData() {
        override fun toString(): String {
            val request = detection.requestResponse.request()
            val method = request?.method() ?: "?"
            val path = request?.pathWithoutQuery() ?: detection.host
            return "$method $path"
        }
    }
}

object HostTreeModel {

    /**
     * Builds a fresh tree from a DetectionStore snapshot. hostFilter, if non-blank,
     * keeps only hosts whose name contains it (case-insensitive substring).
     */
    fun build(
        snapshot: LinkedHashMap<String, Map<String, TechEntry>>,
        hostFilter: String
    ): DefaultMutableTreeNode {
        val root = DefaultMutableTreeNode("Fingerprint results")
        val filter = hostFilter.trim().lowercase()

        for ((host, techMap) in snapshot) {
            if (filter.isNotEmpty() && !host.lowercase().contains(filter)) continue
            if (techMap.isEmpty()) continue

            val hostNode = DefaultMutableTreeNode(NodeData.HostNode(host))

            val byCategory = techMap.values.groupBy { it.technology.category }
            for (category in TechCategory.entries) {
                val entries = byCategory[category] ?: continue
                if (entries.isEmpty()) continue

                val categoryNode = DefaultMutableTreeNode(NodeData.CategoryNode(category, entries.size))
                for (entry in entries.sortedBy { it.technology.name }) {
                    val techNode = DefaultMutableTreeNode(NodeData.TechNode(entry.technology.id, entry))
                    for (detection in entry.detections) {
                        techNode.add(DefaultMutableTreeNode(NodeData.RequestNode(detection)))
                    }
                    categoryNode.add(techNode)
                }
                hostNode.add(categoryNode)
            }

            root.add(hostNode)
        }

        return root
    }
}
