package dev.asterwarden.android.core

data class CollectionTreeNode(
    val key: String,
    val organizationId: String,
    val collectionId: String?,
    val label: String,
    val fullPath: String,
    val depth: Int,
    val directCount: Int,
    val totalCount: Int,
    val descendantCollectionIds: List<String>,
    val children: List<CollectionTreeNode>,
)

data class OrganizationTreeGroup(
    val organizationId: String,
    val organizationName: String,
    val itemCount: Int,
    val collectionCount: Int,
    val collections: List<CollectionTreeNode>,
)

object CollectionTreeBuilder {
    private class MutableNode(
        val key: String,
        val organizationId: String,
        var collectionId: String? = null,
        var label: String,
        val fullPath: String,
        val depth: Int,
        val children: LinkedHashMap<String, MutableNode> = linkedMapOf(),
    )

    fun splitPath(rawName: String): List<String> {
        val parts = rawName.split('/').map { it.trim() }.filter { it.isNotEmpty() }
        return if (parts.isNotEmpty()) parts else listOf(rawName.trim().ifEmpty { "Collection" })
    }

    fun build(
        organizations: List<VaultOrganization>,
        collections: List<VaultCollection>,
        items: List<VaultItem>,
        fallbackOrgName: String = "Organization",
    ): List<OrganizationTreeGroup> {
        val activeItems = items.filter {
            it.archivedDate.isNullOrBlank() && !VaultTemplates.isTemplateDefinition(it)
        }

        val orgItemSets = mutableMapOf<String, MutableSet<String>>()
        val colItemSets = mutableMapOf<String, MutableSet<String>>()

        for (item in activeItems) {
            item.organizationId?.takeIf { it.isNotBlank() }?.let { oid ->
                orgItemSets.getOrPut(oid) { mutableSetOf() }.add(item.id)
            }
            for (cid in item.collectionIds) {
                if (cid.isNotBlank()) {
                    colItemSets.getOrPut(cid) { mutableSetOf() }.add(item.id)
                }
            }
        }

        val orgNames = linkedMapOf<String, String>()
        for (org in organizations) {
            orgNames[org.id] = org.name.trim().ifEmpty { fallbackOrgName }
        }
        val colsByOrg = linkedMapOf<String, MutableList<VaultCollection>>()
        for (col in collections) {
            val oid = col.organizationId.ifBlank { "__orphan__" }
            if (oid !in orgNames) orgNames[oid] = fallbackOrgName
            colsByOrg.getOrPut(oid) { mutableListOf() }.add(col)
        }

        fun finalize(node: MutableNode): Pair<CollectionTreeNode, Set<String>> {
            val sortedChildren = node.children.values
                .sortedBy { it.label.lowercase() }
                .map(::finalize)

            val directSet = node.collectionId?.let { colItemSets[it] } ?: emptySet()
            val merged = LinkedHashSet<String>(directSet)
            val descendantIds = mutableListOf<String>()
            node.collectionId?.let { descendantIds.add(it) }

            for ((childNode, childItems) in sortedChildren) {
                merged.addAll(childItems)
                descendantIds.addAll(childNode.descendantCollectionIds)
            }

            return CollectionTreeNode(
                key = node.key,
                organizationId = node.organizationId,
                collectionId = node.collectionId,
                label = node.label,
                fullPath = node.fullPath,
                depth = node.depth,
                directCount = directSet.size,
                totalCount = merged.size,
                descendantCollectionIds = descendantIds,
                children = sortedChildren.map { it.first },
            ) to merged
        }

        return orgNames.entries.map { (orgId, orgName) ->
            val orgCols = colsByOrg[orgId].orEmpty()
            val roots = linkedMapOf<String, MutableNode>()

            for (col in orgCols) {
                val segments = splitPath(col.name)
                var level = roots
                var runningPath = ""
                segments.forEachIndexed { idx, seg ->
                    runningPath = if (runningPath.isEmpty()) seg else "$runningPath/$seg"
                    val segKey = seg.lowercase()
                    val existing = level.getOrPut(segKey) {
                        MutableNode(
                            key = "$orgId:$runningPath",
                            organizationId = orgId,
                            label = seg,
                            fullPath = runningPath,
                            depth = idx,
                        )
                    }
                    if (idx == segments.lastIndex) {
                        existing.collectionId = col.id
                        existing.label = seg
                    }
                    level = existing.children
                }
            }

            val finalizedRoots = roots.values
                .sortedBy { it.label.lowercase() }
                .map(::finalize)

            val orgItems = LinkedHashSet<String>(orgItemSets[orgId].orEmpty())
            for ((_, childItems) in finalizedRoots) {
                orgItems.addAll(childItems)
            }

            OrganizationTreeGroup(
                organizationId = orgId,
                organizationName = orgName,
                itemCount = orgItems.size,
                collectionCount = orgCols.size,
                collections = finalizedRoots.map { it.first },
            )
        }.sortedBy { it.organizationName.lowercase() }
    }
}
