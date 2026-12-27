export interface OrgLike {
  id: string;
  name: string;
}

export interface CollectionLike {
  id: string;
  organizationId: string;
  name: string;
}

export interface OrgItemLike {
  id: string;
  organizationId?: string | null;
  collectionIds?: string[];
  archivedDate?: string | null;
}

export interface CollectionTreeNode {
  /** Stable unique key across organizations */
  key: string;
  organizationId: string;
  /** Real collection ID if a collection exists at this exact path; null for virtual intermediate nodes */
  collectionId: string | null;
  /** Segment display label (e.g. "Backend" for "Engineering/Backend") */
  label: string;
  /** Normalized slash-joined path (e.g. "Engineering/Backend") */
  fullPath: string;
  /** Depth inside its organization (0 = root collection) */
  depth: number;
  /** Active items directly assigned to this collection (0 for virtual nodes) */
  directCount: number;
  /** Total distinct active items in this node and all descendant collections */
  totalCount: number;
  /** Real collection IDs at or beneath this node */
  descendantCollectionIds: string[];
  children: CollectionTreeNode[];
}

export interface OrganizationTreeGroup {
  organizationId: string;
  organizationName: string;
  /** Total distinct active items belonging to this organization */
  itemCount: number;
  /** Number of real collections under this organization */
  collectionCount: number;
  /** Nested collapsible collection tree */
  collections: CollectionTreeNode[];
}

export function splitCollectionPath(rawName: string): string[] {
  const parts = rawName
    .split('/')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  return parts.length > 0 ? parts : [rawName.trim() || 'Collection'];
}

interface MutableNode {
  key: string;
  organizationId: string;
  collectionId: string | null;
  label: string;
  fullPath: string;
  depth: number;
  childrenMap: Map<string, MutableNode>;
}

/**
 * Group Bitwarden/Vaultwarden organizations and slash-delimited collections into
 * a clean hierarchical tree with accurate distinct item counts.
 */
export function buildOrganizationTree(
  organizations: readonly OrgLike[],
  collections: readonly CollectionLike[],
  items: readonly OrgItemLike[],
  fallbackOrgName = 'Organization',
): OrganizationTreeGroup[] {
  const activeItems = items.filter((item) => !item.archivedDate);

  // Map organizationId -> Set of distinct active item IDs
  const orgItemSets = new Map<string, Set<string>>();
  // Map collectionId -> Set of distinct active item IDs
  const colItemSets = new Map<string, Set<string>>();

  for (const item of activeItems) {
    if (item.organizationId) {
      let set = orgItemSets.get(item.organizationId);
      if (!set) {
        set = new Set<string>();
        orgItemSets.set(item.organizationId, set);
      }
      set.add(item.id);
    }
    for (const cid of item.collectionIds || []) {
      let set = colItemSets.get(cid);
      if (!set) {
        set = new Set<string>();
        colItemSets.set(cid, set);
      }
      set.add(item.id);
    }
  }

  // Collect all known orgs (plus any org referenced only by a collection)
  const orgMap = new Map<string, string>();
  for (const org of organizations) {
    orgMap.set(org.id, org.name.trim() || fallbackOrgName);
  }
  for (const col of collections) {
    if (col.organizationId && !orgMap.has(col.organizationId)) {
      orgMap.set(col.organizationId, fallbackOrgName);
    }
  }

  // Group collections by organizationId
  const colsByOrg = new Map<string, CollectionLike[]>();
  for (const col of collections) {
    const oid = col.organizationId || '__orphan__';
    if (!orgMap.has(oid)) orgMap.set(oid, fallbackOrgName);
    const list = colsByOrg.get(oid);
    if (list) list.push(col);
    else colsByOrg.set(oid, [col]);
  }

  const finalizeNode = (node: MutableNode): { finalized: CollectionTreeNode; itemSet: Set<string> } => {
    const childResults = Array.from(node.childrenMap.values())
      .sort((a, b) => a.label.localeCompare(b.label, undefined, { sensitivity: 'base' }))
      .map(finalizeNode);

    const directSet = node.collectionId ? colItemSets.get(node.collectionId) : undefined;
    const mergedItemSet = new Set<string>(directSet ? Array.from(directSet) : []);
    const descendantIds: string[] = node.collectionId ? [node.collectionId] : [];

    for (const child of childResults) {
      for (const id of child.itemSet) mergedItemSet.add(id);
      for (const cid of child.finalized.descendantCollectionIds) descendantIds.push(cid);
    }

    return {
      finalized: {
        key: node.key,
        organizationId: node.organizationId,
        collectionId: node.collectionId,
        label: node.label,
        fullPath: node.fullPath,
        depth: node.depth,
        directCount: directSet ? directSet.size : 0,
        totalCount: mergedItemSet.size,
        descendantCollectionIds: descendantIds,
        children: childResults.map((c) => c.finalized),
      },
      itemSet: mergedItemSet,
    };
  };

  const groups: OrganizationTreeGroup[] = [];
  for (const [orgId, orgName] of orgMap.entries()) {
    const orgCols = colsByOrg.get(orgId) || [];
    const rootMap = new Map<string, MutableNode>();

    for (const col of orgCols) {
      const segments = splitCollectionPath(col.name);
      let levelMap = rootMap;
      let runningPath = '';
      for (let i = 0; i < segments.length; i++) {
        const seg = segments[i];
        runningPath = runningPath ? `${runningPath}/${seg}` : seg;
        const segKey = seg.toLowerCase();
        let node = levelMap.get(segKey);
        if (!node) {
          node = {
            key: `${orgId}:${runningPath}`,
            organizationId: orgId,
            collectionId: null,
            label: seg,
            fullPath: runningPath,
            depth: i,
            childrenMap: new Map(),
          };
          levelMap.set(segKey, node);
        }
        if (i === segments.length - 1) {
          node.collectionId = col.id;
          node.label = seg;
        }
        levelMap = node.childrenMap;
      }
    }

    const finalizedRoots = Array.from(rootMap.values())
      .sort((a, b) => a.label.localeCompare(b.label, undefined, { sensitivity: 'base' }))
      .map(finalizeNode);

    const orgItems = new Set<string>(orgItemSets.get(orgId) || []);
    for (const r of finalizedRoots) {
      for (const id of r.itemSet) orgItems.add(id);
    }

    groups.push({
      organizationId: orgId,
      organizationName: orgName,
      itemCount: orgItems.size,
      collectionCount: orgCols.length,
      collections: finalizedRoots.map((r) => r.finalized),
    });
  }

  return groups.sort((a, b) =>
    a.organizationName.localeCompare(b.organizationName, undefined, { sensitivity: 'base' }),
  );
}
