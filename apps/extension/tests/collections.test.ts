import { describe, expect, it } from 'vitest';
import { buildOrganizationTree, splitCollectionPath } from '@asterwarden/shared';

describe('buildOrganizationTree', () => {
  it('normalizes slash-delimited paths cleanly', () => {
    expect(splitCollectionPath('Engineering/Backend/Prod')).toEqual(['Engineering', 'Backend', 'Prod']);
    expect(splitCollectionPath('/Ops//K8s/')).toEqual(['Ops', 'K8s']);
    expect(splitCollectionPath('  Default  ')).toEqual(['Default']);
  });

  it('groups collections under organizations with nested virtual and real parents', () => {
    const orgs = [
      { id: 'org-b', name: 'Beta Corp' },
      { id: 'org-a', name: 'Acme Inc' },
    ];
    const cols = [
      { id: 'c1', organizationId: 'org-a', name: 'Engineering/Backend' },
      { id: 'c2', organizationId: 'org-a', name: 'Engineering/Frontend' },
      { id: 'c3', organizationId: 'org-a', name: 'Engineering/Backend/Prod' },
      { id: 'c4', organizationId: 'org-a', name: 'Finance' },
      { id: 'c5', organizationId: 'org-b', name: 'Shared' },
    ];
    const items = [
      { id: 'i1', organizationId: 'org-a', collectionIds: ['c1', 'c3'] },
      { id: 'i2', organizationId: 'org-a', collectionIds: ['c2'] },
      { id: 'i3', organizationId: 'org-a', collectionIds: ['c4'] },
      { id: 'i4', organizationId: 'org-a', collectionIds: ['c4'], archivedDate: '2026-01-01T00:00:00Z' },
      { id: 'i5', organizationId: 'org-b', collectionIds: ['c5'] },
    ];

    const tree = buildOrganizationTree(orgs, cols, items);
    expect(tree.map((g) => g.organizationName)).toEqual(['Acme Inc', 'Beta Corp']);

    const acme = tree[0];
    expect(acme.itemCount).toBe(3); // excludes archived item i4, deduplicates i1 across c1 & c3
    expect(acme.collectionCount).toBe(4);
    expect(acme.collections.map((n) => n.label)).toEqual(['Engineering', 'Finance']);

    const eng = acme.collections[0];
    expect(eng.collectionId).toBeNull(); // virtual intermediate parent
    expect(eng.directCount).toBe(0);
    expect(eng.totalCount).toBe(2); // i1 + i2
    expect(eng.descendantCollectionIds).toEqual(['c1', 'c3', 'c2']);
    expect(eng.children.map((n) => n.label)).toEqual(['Backend', 'Frontend']);

    const backend = eng.children[0];
    expect(backend.collectionId).toBe('c1');
    expect(backend.directCount).toBe(1);
    expect(backend.totalCount).toBe(1);
    expect(backend.children).toHaveLength(1);
    expect(backend.children[0].collectionId).toBe('c3');
    expect(backend.children[0].label).toBe('Prod');
    expect(backend.children[0].depth).toBe(2);
  });

  it('keeps organizations that have no collections', () => {
    const tree = buildOrganizationTree(
      [{ id: 'org-empty', name: 'Solo Org' }],
      [],
      [{ id: 'i1', organizationId: 'org-empty', collectionIds: [] }],
    );
    expect(tree).toHaveLength(1);
    expect(tree[0].itemCount).toBe(1);
    expect(tree[0].collections).toEqual([]);
  });
});
