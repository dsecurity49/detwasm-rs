#![deny(clippy::disallowed_types)]

use std::sync::{Arc, OnceLock};

use detwasm_types::PageHash;

pub const SNAP_PAGE_SIZE: usize = 4096;
pub const RADIX_BITS: usize = 6;
pub const RADIX_FANOUT: usize = 1 << RADIX_BITS; // 64
pub const TREE_DEPTH: usize = 4; // 64^4 * 4 KiB = 64 GiB addressable

#[derive(Clone)]
pub struct PageLeaf {
    pub hash: PageHash,
    pub data: Arc<[u8; SNAP_PAGE_SIZE]>,
}

#[derive(Clone)]
pub struct BranchNode {
    pub hash: PageHash,
    pub children: Box<[Arc<TrieNode>; RADIX_FANOUT]>,
}

pub enum TrieNode {
    Zero(u8),
    Leaf(PageLeaf),
    Branch(BranchNode),
}

fn zero_page_bytes() -> &'static [u8; SNAP_PAGE_SIZE] {
    static ZERO: [u8; SNAP_PAGE_SIZE] = [0u8; SNAP_PAGE_SIZE];
    &ZERO
}

fn zero_hashes() -> &'static [PageHash; TREE_DEPTH + 1] {
    static HASHES: OnceLock<[PageHash; TREE_DEPTH + 1]> = OnceLock::new();
    HASHES.get_or_init(|| {
        let mut h = [PageHash::ZERO; TREE_DEPTH + 1];
        // Level 0: all-zero 4 KiB leaf
        let mut hasher = blake3::Hasher::new();
        hasher.update(&[0x00]);
        hasher.update(zero_page_bytes());
        h[0] = PageHash(*hasher.finalize().as_bytes());
        // Levels 1..=TREE_DEPTH: internal zero subtrees
        for level in 1..=TREE_DEPTH {
            let mut ih = blake3::Hasher::new();
            ih.update(&[0x01, level as u8]);
            for _ in 0..RADIX_FANOUT {
                ih.update(&h[level - 1].0);
            }
            h[level] = PageHash(*ih.finalize().as_bytes());
        }
        h
    })
}

fn zero_node(level: u8) -> Arc<TrieNode> {
    static NODES: OnceLock<[Arc<TrieNode>; TREE_DEPTH + 1]> = OnceLock::new();
    let arr = NODES.get_or_init(|| std::array::from_fn(|lvl| Arc::new(TrieNode::Zero(lvl as u8))));
    Arc::clone(&arr[level as usize])
}

fn hash_leaf(data: &[u8; SNAP_PAGE_SIZE]) -> PageHash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x00]);
    hasher.update(data);
    PageHash(*hasher.finalize().as_bytes())
}

fn hash_branch(level: u8, children: &[Arc<TrieNode>; RADIX_FANOUT]) -> PageHash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x01, level]);
    for child in children {
        hasher.update(&child.hash().0);
    }
    PageHash(*hasher.finalize().as_bytes())
}

fn hash_tree_root(byte_len: usize, root_hash: PageHash) -> PageHash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x02]);
    hasher.update(&(byte_len as u64).to_le_bytes());
    hasher.update(&root_hash.0);
    PageHash(*hasher.finalize().as_bytes())
}

impl TrieNode {
    pub fn hash(&self) -> PageHash {
        match self {
            TrieNode::Zero(lvl) => zero_hashes()[*lvl as usize],
            TrieNode::Leaf(leaf) => leaf.hash,
            TrieNode::Branch(br) => br.hash,
        }
    }

    fn is_zero(&self) -> bool {
        matches!(self, TrieNode::Zero(_))
    }
}

/// Persistent CoW linear-memory snapshot for one Wasm node.
#[derive(Clone)]
pub struct PageTree {
    pub byte_len: usize,
    pub root: Arc<TrieNode>,
    pub root_hash: PageHash,
}

impl PageTree {
    pub fn empty(byte_len: usize) -> Self {
        let root = zero_node(TREE_DEPTH as u8);
        let root_hash = hash_tree_root(byte_len, root.hash());
        Self {
            byte_len,
            root,
            root_hash,
        }
    }

    /// Look up the 4 KiB slice for `page_idx` (`None` means canonically all-zero).
    pub fn get_page(&self, page_idx: usize) -> Option<&[u8; SNAP_PAGE_SIZE]> {
        if page_idx >= self.byte_len.div_ceil(SNAP_PAGE_SIZE)
            || page_idx >= (1usize << (TREE_DEPTH * RADIX_BITS))
        {
            return None;
        }
        let mut cur = self.root.as_ref();
        for level in (1..=TREE_DEPTH).rev() {
            match cur {
                TrieNode::Zero(_) => return None,
                TrieNode::Branch(br) => {
                    let shift = (level - 1) * RADIX_BITS;
                    let slot = (page_idx >> shift) & (RADIX_FANOUT - 1);
                    cur = br.children[slot].as_ref();
                }
                TrieNode::Leaf(_) => unreachable!("leaf at internal level"),
            }
        }
        match cur {
            TrieNode::Zero(_) => None,
            TrieNode::Leaf(leaf) => Some(leaf.data.as_ref()),
            TrieNode::Branch(_) => unreachable!("branch at leaf level"),
        }
    }

    /// Batched O(D) bottom-up path-copy update.
    /// `updates` MUST be sorted by `page_idx` ascending with unique `page_idx`.
    /// Each entry is `(page_idx, Some(bytes))` or `(page_idx, None)` for zeroed pages.
    pub fn apply_dirty_batch(
        &self,
        new_byte_len: usize,
        updates: &[(usize, Option<Arc<[u8; SNAP_PAGE_SIZE]>>)],
    ) -> Self {
        if updates.is_empty() && new_byte_len == self.byte_len {
            return self.clone();
        }
        let new_root = if updates.is_empty() {
            Arc::clone(&self.root)
        } else {
            apply_batch_rec(&self.root, TREE_DEPTH as u8, updates)
        };
        let root_hash = hash_tree_root(new_byte_len, new_root.hash());
        Self {
            byte_len: new_byte_len,
            root: new_root,
            root_hash,
        }
    }

    /// O(D_diff) structural diff between `self` (current) and `target`, skipping any
    /// shared `Arc` or hash-identical subtrees.
    /// Appends `(page_idx, target_data_or_none_if_zero)` to `out`.
    pub fn diff_to(
        &self,
        target: &PageTree,
        out: &mut Vec<(usize, Option<Arc<[u8; SNAP_PAGE_SIZE]>>)>,
    ) {
        let max_pages = self.byte_len.max(target.byte_len).div_ceil(SNAP_PAGE_SIZE);
        diff_rec(
            &self.root,
            &target.root,
            TREE_DEPTH as u8,
            0,
            max_pages,
            out,
        );
    }
}

fn apply_batch_rec(
    node: &Arc<TrieNode>,
    level: u8,
    updates: &[(usize, Option<Arc<[u8; SNAP_PAGE_SIZE]>>)],
) -> Arc<TrieNode> {
    debug_assert!(!updates.is_empty());
    if level == 0 {
        debug_assert_eq!(updates.len(), 1);
        return match &updates[0].1 {
            None => zero_node(0),
            Some(bytes) => {
                if bytes.as_ref() == zero_page_bytes() {
                    zero_node(0)
                } else {
                    Arc::new(TrieNode::Leaf(PageLeaf {
                        hash: hash_leaf(bytes.as_ref()),
                        data: Arc::clone(bytes),
                    }))
                }
            }
        };
    }

    let mut children: Box<[Arc<TrieNode>; RADIX_FANOUT]> = match node.as_ref() {
        TrieNode::Zero(_) => Box::new(std::array::from_fn(|_| zero_node(level - 1))),
        TrieNode::Branch(br) => br.children.clone(),
        TrieNode::Leaf(_) => unreachable!("leaf at internal level"),
    };

    let shift = ((level - 1) as usize) * RADIX_BITS;
    let mask = RADIX_FANOUT - 1;
    let mut i = 0;
    while i < updates.len() {
        let slot = (updates[i].0 >> shift) & mask;
        let start = i;
        while i < updates.len() && ((updates[i].0 >> shift) & mask) == slot {
            i += 1;
        }
        children[slot] = apply_batch_rec(&children[slot], level - 1, &updates[start..i]);
    }

    if children.iter().all(|c| c.is_zero()) {
        zero_node(level)
    } else {
        let hash = hash_branch(level, &children);
        Arc::new(TrieNode::Branch(BranchNode { hash, children }))
    }
}

fn diff_rec(
    cur: &Arc<TrieNode>,
    target: &Arc<TrieNode>,
    level: u8,
    base_page: usize,
    max_pages: usize,
    out: &mut Vec<(usize, Option<Arc<[u8; SNAP_PAGE_SIZE]>>)>,
) {
    if base_page >= max_pages {
        return;
    }
    if Arc::ptr_eq(cur, target) || cur.hash() == target.hash() {
        return;
    }
    if level == 0 {
        let val = match target.as_ref() {
            TrieNode::Zero(_) => None,
            TrieNode::Leaf(leaf) => Some(Arc::clone(&leaf.data)),
            TrieNode::Branch(_) => unreachable!(),
        };
        out.push((base_page, val));
        return;
    }

    let child_span = 1usize << (((level - 1) as usize) * RADIX_BITS);
    let zero_child = zero_node(level - 1);
    for slot in 0..RADIX_FANOUT {
        let child_base = base_page + slot * child_span;
        if child_base >= max_pages {
            break;
        }
        let c_child = match cur.as_ref() {
            TrieNode::Zero(_) => &zero_child,
            TrieNode::Branch(br) => &br.children[slot],
            TrieNode::Leaf(_) => unreachable!(),
        };
        let t_child = match target.as_ref() {
            TrieNode::Zero(_) => &zero_child,
            TrieNode::Branch(br) => &br.children[slot],
            TrieNode::Leaf(_) => unreachable!(),
        };
        diff_rec(c_child, t_child, level - 1, child_base, max_pages, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_tree_cow_sharing_and_diff() {
        let t0 = PageTree::empty(16 * 1024 * 1024); // 16 MiB (4096 pages)
        let mut p3 = [0u8; SNAP_PAGE_SIZE];
        p3[0] = 0xAA;
        p3[4095] = 0x55;
        let t1 = t0.apply_dirty_batch(16 * 1024 * 1024, &[(3, Some(Arc::new(p3)))]);
        assert_ne!(t0.root_hash, t1.root_hash);
        assert_eq!(t1.get_page(3).unwrap()[0], 0xAA);
        assert!(t1.get_page(4).is_none());

        let mut diffs = Vec::new();
        t1.diff_to(&t0, &mut diffs);
        assert_eq!(diffs.len(), 1);
        assert_eq!(diffs[0].0, 3);
        assert!(diffs[0].1.is_none());
    }

    #[test]
    fn zero_page_reverts_to_identical_merkle_root() {
        let t0 = PageTree::empty(65536);
        let mut p = [0u8; SNAP_PAGE_SIZE];
        p[10] = 99;
        let t1 = t0.apply_dirty_batch(65536, &[(1, Some(Arc::new(p)))]);
        let t2 = t1.apply_dirty_batch(65536, &[(1, Some(Arc::new([0u8; SNAP_PAGE_SIZE])))]);
        assert_eq!(t0.root_hash, t2.root_hash);
    }
}
