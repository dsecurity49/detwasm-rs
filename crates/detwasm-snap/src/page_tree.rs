#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Persistent 64-way Merkle radix tree over canonical 4 KiB memory pages.
//!
//! Unmodified subtrees are shared via `Arc` across snapshots, and all-zero pages or
//! subtrees collapse canonically to shared [`crate::page_tree::TrieNode::Zero`] sentinels so identical
//! memory contents always yield identical BLAKE3 root hashes regardless of write history.

use std::io;
use std::sync::{Arc, OnceLock};

use detwasm_types::PageHash;

/// Canonical snapshot page size in bytes (4 KiB, independent of host OS page size).
pub const SNAP_PAGE_SIZE: usize = 4096;
/// Radix bits consumed per tree level (`2^6 = 64` children per branch).
pub const RADIX_BITS: usize = 6;
/// Branching factor of each internal [`BranchNode`].
pub const RADIX_FANOUT: usize = 1 << RADIX_BITS; // 64
/// Fixed depth of the radix tree (`64^4 * 4 KiB = 64 GiB` addressable).
pub const TREE_DEPTH: usize = 4;
/// Maximum addressable byte length of a [`PageTree`] (`64^4 * 4 KiB = 64 GiB` on 64-bit targets,
/// capped to half the address space on 32-bit targets).
#[cfg(target_pointer_width = "64")]
pub const MAX_PAGE_TREE_BYTES: usize = (1usize << (TREE_DEPTH * RADIX_BITS)) * SNAP_PAGE_SIZE;
/// Maximum addressable byte length of a [`PageTree`] on non-64-bit targets.
#[cfg(not(target_pointer_width = "64"))]
pub const MAX_PAGE_TREE_BYTES: usize = (usize::MAX / 2) & !(SNAP_PAGE_SIZE - 1);

/// Non-zero 4 KiB memory leaf with its precomputed BLAKE3 digest.
#[derive(Clone)]
pub struct PageLeaf {
    /// Domain-separated (`0x00 || data`) BLAKE3 digest of `data`.
    pub hash: PageHash,
    /// Immutable 4 KiB page payload shared across snapshots.
    pub data: Arc<[u8; SNAP_PAGE_SIZE]>,
}

/// Internal 64-way Merkle branch node.
#[derive(Clone)]
pub struct BranchNode {
    /// Domain-separated (`0x01 || level || child_hashes..`) BLAKE3 digest.
    pub hash: PageHash,
    /// Fixed array of 64 child subtrees.
    pub children: Box<[Arc<TrieNode>; RADIX_FANOUT]>,
}

/// Node in the persistent Merkle page radix tree.
pub enum TrieNode {
    /// Canonical all-zero subtree at the given height (`0` = 4 KiB leaf, `TREE_DEPTH` = root).
    Zero(u8),
    /// Non-zero 4 KiB leaf page.
    Leaf(PageLeaf),
    /// Internal branch containing at least one non-zero descendant.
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
        // Level 0: canonical all-zero 4 KiB leaf.
        let mut hasher = blake3::Hasher::new();
        hasher.update(&[0x00]);
        hasher.update(zero_page_bytes());
        h[0] = PageHash(*hasher.finalize().as_bytes());
        // Levels 1..=TREE_DEPTH: internal all-zero subtrees.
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

/// Mixes `byte_len` into the final root digest so growing memory changes `root_hash`
/// even when the newly added pages are all zeros.
fn hash_tree_root(byte_len: usize, root_hash: PageHash) -> PageHash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x02]);
    hasher.update(&(byte_len as u64).to_le_bytes());
    hasher.update(&root_hash.0);
    PageHash(*hasher.finalize().as_bytes())
}

#[inline]
const fn splitmix64(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Albert Zobrist (1970) 128-bit page contribution mixing `(page_idx, page_hash)`.
///
/// Zero pages contribute `0`, so XOR-accumulating `zobrist_mix128` across all non-zero pages
/// yields a history-independent, order-independent 128-bit state digest updated in O(dirty pages).
#[inline]
pub fn zobrist_mix128(page_idx: usize, page_hash: &PageHash) -> u128 {
    let h0 = u64::from_le_bytes(page_hash.0[0..8].try_into().unwrap());
    let h1 = u64::from_le_bytes(page_hash.0[8..16].try_into().unwrap());
    let h2 = u64::from_le_bytes(page_hash.0[16..24].try_into().unwrap());
    let h3 = u64::from_le_bytes(page_hash.0[24..32].try_into().unwrap());
    let idx = page_idx as u64;
    let lo = splitmix64(h0 ^ h2.rotate_left(17) ^ idx.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let hi = splitmix64(h1 ^ h3.rotate_right(23) ^ idx.wrapping_mul(0xD6E8_FEB8_6659_FD93) ^ lo);
    u128::from(lo) | (u128::from(hi) << 64)
}

#[inline]
const fn zobrist_len_mix128(byte_len: usize) -> u128 {
    let lo = splitmix64((byte_len as u64) ^ 0x517C_C1B7_2722_0A95);
    let hi = splitmix64((byte_len as u64).wrapping_mul(0x94D0_49BB_1331_11EB) ^ lo);
    (lo as u128) | ((hi as u128) << 64)
}

impl TrieNode {
    /// Returns the precomputed BLAKE3 hash of this subtree.
    pub fn hash(&self) -> PageHash {
        match self {
            TrieNode::Zero(lvl) => {
                let idx = (*lvl as usize).min(TREE_DEPTH);
                zero_hashes()[idx]
            }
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
    /// Active linear memory length in bytes.
    pub byte_len: usize,
    /// Root of the 64-way Merkle radix tree.
    pub root: Arc<TrieNode>,
    /// Canonical BLAKE3 root digest incorporating both `byte_len` and `root.hash()`.
    pub root_hash: PageHash,
    /// History-independent 128-bit Zobrist XOR-page hash updated incrementally in O(dirty pages).
    pub zobrist_hash: u128,
    /// Incrementally maintained count of non-zero 4 KiB leaves for O(1) RAM accounting.
    non_zero_pages: usize,
}

impl PageTree {
    /// Creates an all-zero `PageTree` of `byte_len` bytes in O(1) time and memory.
    pub fn empty(byte_len: usize) -> Self {
        assert!(
            byte_len <= MAX_PAGE_TREE_BYTES,
            "PageTree byte_len {byte_len} exceeds MAX_PAGE_TREE_BYTES ({MAX_PAGE_TREE_BYTES})"
        );
        let root = zero_node(TREE_DEPTH as u8);
        let root_hash = hash_tree_root(byte_len, root.hash());
        let zobrist_hash = zobrist_len_mix128(byte_len);
        Self {
            byte_len,
            root,
            root_hash,
            zobrist_hash,
            non_zero_pages: 0,
        }
    }

    fn get_page_arc_from_root(
        root: &TrieNode,
        page_idx: usize,
    ) -> Option<&Arc<[u8; SNAP_PAGE_SIZE]>> {
        if page_idx >= (1usize << (TREE_DEPTH * RADIX_BITS)) {
            return None;
        }
        let mut cur = root;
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
            TrieNode::Leaf(leaf) => Some(&leaf.data),
            TrieNode::Branch(_) => unreachable!("branch at leaf level"),
        }
    }

    fn get_page_from_root(root: &TrieNode, page_idx: usize) -> Option<&[u8; SNAP_PAGE_SIZE]> {
        Self::get_page_arc_from_root(root, page_idx).map(|arc| arc.as_ref())
    }

    #[inline]
    fn assert_materialized(&self, op: &str) {
        assert!(
            !self.is_stripped(),
            "cannot {op} on a stripped PageTree; reconstruct via SnapshotStore::reconstruct_node_page_tree first"
        );
    }

    /// Looks up the 4 KiB slice for `page_idx` (`None` means canonically all-zero or out of bounds).
    pub fn get_page(&self, page_idx: usize) -> Option<&[u8; SNAP_PAGE_SIZE]> {
        self.assert_materialized("get_page");
        if page_idx >= self.byte_len.div_ceil(SNAP_PAGE_SIZE) {
            return None;
        }
        Self::get_page_from_root(self.root.as_ref(), page_idx)
    }

    /// Looks up the shared `Arc` for `page_idx` in O(1) without copying 4 KiB.
    pub fn get_page_arc(&self, page_idx: usize) -> Option<Arc<[u8; SNAP_PAGE_SIZE]>> {
        self.assert_materialized("get_page_arc");
        if page_idx >= self.byte_len.div_ceil(SNAP_PAGE_SIZE) {
            return None;
        }
        Self::get_page_arc_from_root(self.root.as_ref(), page_idx).map(Arc::clone)
    }

    /// Visits every non-zero 4 KiB leaf page in ascending `page_idx` order in O(non-zero pages).
    pub fn for_each_non_zero_page(&self, mut f: impl FnMut(usize, &[u8; SNAP_PAGE_SIZE])) {
        self.assert_materialized("for_each_non_zero_page");
        let max_pages = self.byte_len.div_ceil(SNAP_PAGE_SIZE);
        visit_leaves_rec(
            &self.root,
            TREE_DEPTH as u8,
            0,
            max_pages,
            &mut |idx, arc| {
                f(idx, arc.as_ref());
            },
        );
    }

    /// Visits every non-zero 4 KiB leaf `Arc` in ascending `page_idx` order in O(non-zero pages).
    pub fn for_each_non_zero_page_arc(&self, mut f: impl FnMut(usize, &Arc<[u8; SNAP_PAGE_SIZE]>)) {
        self.assert_materialized("for_each_non_zero_page_arc");
        let max_pages = self.byte_len.div_ceil(SNAP_PAGE_SIZE);
        visit_leaves_rec(&self.root, TREE_DEPTH as u8, 0, max_pages, &mut f);
    }

    /// Drops retained leaf/branch buffers while keeping hashes and metadata intact
    /// when page payloads are stored exclusively in [`crate::CasSlabArena`].
    pub(crate) fn strip_leaves_preserving_hashes(&mut self) {
        self.root = zero_node(TREE_DEPTH as u8);
    }

    /// Returns `true` if leaf buffers were stripped after offloading to [`crate::CasSlabArena`].
    #[inline]
    pub fn is_stripped(&self) -> bool {
        self.non_zero_pages > 0 && self.root.is_zero()
    }

    /// Batched O(D) bottom-up path-copy update.
    ///
    /// Panics if `new_byte_len > MAX_PAGE_TREE_BYTES`; use [`Self::try_apply_dirty_batch`] for
    /// fallible validation. `updates` should be sorted by `page_idx` ascending with unique indices.
    pub fn apply_dirty_batch(
        &self,
        new_byte_len: usize,
        updates: &[(usize, Option<Arc<[u8; SNAP_PAGE_SIZE]>>)],
    ) -> Self {
        self.try_apply_dirty_batch(new_byte_len, updates)
            .expect("PageTree byte_len exceeds MAX_PAGE_TREE_BYTES (64 GiB)")
    }

    /// Fallible batched O(D) bottom-up path-copy update rejecting `new_byte_len > MAX_PAGE_TREE_BYTES`.
    pub fn try_apply_dirty_batch(
        &self,
        new_byte_len: usize,
        updates: &[(usize, Option<Arc<[u8; SNAP_PAGE_SIZE]>>)],
    ) -> io::Result<Self> {
        if self.is_stripped() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot apply dirty batch to a stripped PageTree; reconstruct via SnapshotStore::reconstruct_node_page_tree first",
            ));
        }
        if new_byte_len > MAX_PAGE_TREE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "PageTree byte_len {new_byte_len} exceeds MAX_PAGE_TREE_BYTES ({MAX_PAGE_TREE_BYTES})"
                ),
            ));
        }
        if updates.is_empty() && new_byte_len == self.byte_len {
            return Ok(self.clone());
        }
        let new_pages = new_byte_len.div_ceil(SNAP_PAGE_SIZE);
        let mut zobrist_hash = self.zobrist_hash
            ^ zobrist_len_mix128(self.byte_len)
            ^ zobrist_len_mix128(new_byte_len);
        let mut non_zero_pages = self.non_zero_pages;
        let mut root = if new_byte_len < self.byte_len {
            prune_tail_rec(
                &self.root,
                TREE_DEPTH as u8,
                0,
                new_pages,
                &mut zobrist_hash,
                &mut non_zero_pages,
            )
        } else {
            Arc::clone(&self.root)
        };
        if !updates.is_empty() {
            let already_clean = updates.iter().all(|(idx, _)| *idx < new_pages)
                && updates.windows(2).all(|w| w[0].0 < w[1].0);
            if already_clean {
                root = apply_batch_rec(
                    &root,
                    TREE_DEPTH as u8,
                    updates,
                    &mut zobrist_hash,
                    &mut non_zero_pages,
                );
            } else {
                let mut clean: Vec<(usize, Option<Arc<[u8; SNAP_PAGE_SIZE]>>)> = updates
                    .iter()
                    .filter(|(idx, _)| *idx < new_pages)
                    .map(|(idx, data)| (*idx, data.as_ref().map(Arc::clone)))
                    .collect();
                clean.sort_by_key(|(idx, _)| *idx);
                let mut deduped: Vec<(usize, Option<Arc<[u8; SNAP_PAGE_SIZE]>>)> =
                    Vec::with_capacity(clean.len());
                for item in clean {
                    if let Some(last) = deduped.last_mut()
                        && last.0 == item.0
                    {
                        *last = item;
                        continue;
                    }
                    deduped.push(item);
                }
                if !deduped.is_empty() {
                    root = apply_batch_rec(
                        &root,
                        TREE_DEPTH as u8,
                        &deduped,
                        &mut zobrist_hash,
                        &mut non_zero_pages,
                    );
                }
            }
        }
        let rem = new_byte_len % SNAP_PAGE_SIZE;
        if rem != 0 && new_pages > 0 {
            let last_idx = new_pages - 1;
            if let Some(existing) = Self::get_page_from_root(root.as_ref(), last_idx)
                && existing[rem..].iter().any(|&b| b != 0)
            {
                let mut trimmed = *existing;
                trimmed[rem..].fill(0);
                let leaf = if trimmed.iter().all(|&b| b == 0) {
                    None
                } else {
                    Some(Arc::new(trimmed))
                };
                root = apply_batch_rec(
                    &root,
                    TREE_DEPTH as u8,
                    &[(last_idx, leaf)],
                    &mut zobrist_hash,
                    &mut non_zero_pages,
                );
            }
        }
        let root_hash = hash_tree_root(new_byte_len, root.hash());
        Ok(Self {
            byte_len: new_byte_len,
            root,
            root_hash,
            zobrist_hash,
            non_zero_pages,
        })
    }

    /// Returns the number of non-zero leaf pages stored in this tree in O(1) time.
    #[inline]
    pub fn non_zero_page_count(&self) -> usize {
        self.non_zero_pages
    }

    /// O(D_diff) structural diff between `self` (current) and `target`, skipping any
    /// shared `Arc` or hash-identical subtrees.
    ///
    /// Appends `(page_idx, target_data_or_none_if_zero)` to `out` in ascending page order.
    pub fn diff_to(
        &self,
        target: &PageTree,
        out: &mut Vec<(usize, Option<Arc<[u8; SNAP_PAGE_SIZE]>>)>,
    ) {
        self.assert_materialized("diff_to (left)");
        target.assert_materialized("diff_to (right)");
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

fn visit_leaves_rec(
    node: &TrieNode,
    level: u8,
    base_page: usize,
    max_pages: usize,
    f: &mut impl FnMut(usize, &Arc<[u8; SNAP_PAGE_SIZE]>),
) {
    if base_page >= max_pages {
        return;
    }
    match node {
        TrieNode::Zero(_) => {}
        TrieNode::Leaf(leaf) => f(base_page, &leaf.data),
        TrieNode::Branch(br) => {
            let child_span = 1usize << (((level - 1) as usize) * RADIX_BITS);
            for (slot, child) in br.children.iter().enumerate() {
                if !child.is_zero() {
                    let child_base = base_page + slot * child_span;
                    if child_base >= max_pages {
                        break;
                    }
                    visit_leaves_rec(child, level - 1, child_base, max_pages, f);
                }
            }
        }
    }
}

fn xor_subtree_zobrist(
    node: &TrieNode,
    level: u8,
    base_page: usize,
    zobrist: &mut u128,
    non_zero_pages: &mut usize,
) {
    match node {
        TrieNode::Zero(_) => {}
        TrieNode::Leaf(leaf) => {
            *zobrist ^= zobrist_mix128(base_page, &leaf.hash);
            *non_zero_pages = non_zero_pages.saturating_sub(1);
        }
        TrieNode::Branch(br) => {
            let child_span = 1usize << (((level - 1) as usize) * RADIX_BITS);
            for (slot, child) in br.children.iter().enumerate() {
                if !child.is_zero() {
                    xor_subtree_zobrist(
                        child,
                        level - 1,
                        base_page + slot * child_span,
                        zobrist,
                        non_zero_pages,
                    );
                }
            }
        }
    }
}

fn prune_tail_rec(
    node: &Arc<TrieNode>,
    level: u8,
    base_page: usize,
    keep_pages: usize,
    zobrist: &mut u128,
    non_zero_pages: &mut usize,
) -> Arc<TrieNode> {
    if node.is_zero() {
        return Arc::clone(node);
    }
    let span = 1usize << ((level as usize) * RADIX_BITS);
    if base_page >= keep_pages {
        xor_subtree_zobrist(node, level, base_page, zobrist, non_zero_pages);
        return zero_node(level);
    }
    if base_page + span <= keep_pages {
        return Arc::clone(node);
    }
    if level == 0 {
        return Arc::clone(node);
    }
    let TrieNode::Branch(br) = node.as_ref() else {
        return Arc::clone(node);
    };
    let child_span = 1usize << (((level - 1) as usize) * RADIX_BITS);
    let mut children = br.children.clone();
    let mut changed = false;
    for (slot, child) in children.iter_mut().enumerate() {
        let child_base = base_page + slot * child_span;
        if child_base >= keep_pages {
            if !child.is_zero() {
                xor_subtree_zobrist(child, level - 1, child_base, zobrist, non_zero_pages);
                *child = zero_node(level - 1);
                changed = true;
            }
        } else if child_base + child_span > keep_pages {
            let next = prune_tail_rec(
                child,
                level - 1,
                child_base,
                keep_pages,
                zobrist,
                non_zero_pages,
            );
            if !Arc::ptr_eq(&next, child) {
                *child = next;
                changed = true;
            }
        }
    }
    if !changed {
        return Arc::clone(node);
    }
    if children.iter().all(|c| c.is_zero()) {
        zero_node(level)
    } else {
        let hash = hash_branch(level, &children);
        Arc::new(TrieNode::Branch(BranchNode { hash, children }))
    }
}

fn apply_batch_rec(
    node: &Arc<TrieNode>,
    level: u8,
    updates: &[(usize, Option<Arc<[u8; SNAP_PAGE_SIZE]>>)],
    zobrist: &mut u128,
    non_zero_pages: &mut usize,
) -> Arc<TrieNode> {
    debug_assert!(!updates.is_empty());
    if level == 0 {
        debug_assert_eq!(updates.len(), 1);
        let page_idx = updates[0].0;
        if let (TrieNode::Leaf(old_leaf), Some(bytes)) = (node.as_ref(), &updates[0].1)
            && (Arc::ptr_eq(&old_leaf.data, bytes)
                || crate::delta::simd_pages_equal_4k(old_leaf.data.as_ref(), bytes.as_ref()))
        {
            return Arc::clone(node);
        }
        let was_leaf = matches!(node.as_ref(), TrieNode::Leaf(_));
        if let TrieNode::Leaf(old_leaf) = node.as_ref() {
            *zobrist ^= zobrist_mix128(page_idx, &old_leaf.hash);
        }
        return match &updates[0].1 {
            None => {
                if was_leaf {
                    *non_zero_pages = non_zero_pages.saturating_sub(1);
                }
                zero_node(0)
            }
            Some(bytes) => {
                // Canonicalize all-zero writes to the shared Zero sentinel.
                if crate::delta::simd_page_is_zero_4k(bytes.as_ref()) {
                    if was_leaf {
                        *non_zero_pages = non_zero_pages.saturating_sub(1);
                    }
                    zero_node(0)
                } else {
                    if !was_leaf {
                        *non_zero_pages += 1;
                    }
                    let hash = hash_leaf(bytes.as_ref());
                    *zobrist ^= zobrist_mix128(page_idx, &hash);
                    Arc::new(TrieNode::Leaf(PageLeaf {
                        hash,
                        data: Arc::clone(bytes),
                    }))
                }
            }
        };
    }

    // Lazily allocate a new BranchNode only when at least one child Arc actually changes.
    let zero_child = zero_node(level - 1);
    let mut owned_children: Option<Box<[Arc<TrieNode>; RADIX_FANOUT]>> = None;
    let shift = ((level - 1) as usize) * RADIX_BITS;
    let mask = RADIX_FANOUT - 1;
    let mut i = 0;
    while i < updates.len() {
        let slot = (updates[i].0 >> shift) & mask;
        let start = i;
        while i < updates.len() && ((updates[i].0 >> shift) & mask) == slot {
            i += 1;
        }
        let old_child: &Arc<TrieNode> = match owned_children.as_ref() {
            Some(ch) => &ch[slot],
            None => match node.as_ref() {
                TrieNode::Zero(_) => &zero_child,
                TrieNode::Branch(br) => &br.children[slot],
                TrieNode::Leaf(_) => unreachable!("leaf at internal level"),
            },
        };
        let next_child = apply_batch_rec(
            old_child,
            level - 1,
            &updates[start..i],
            zobrist,
            non_zero_pages,
        );
        if !Arc::ptr_eq(&next_child, old_child) {
            let ch = owned_children.get_or_insert_with(|| match node.as_ref() {
                TrieNode::Zero(_) => Box::new(std::array::from_fn(|_| zero_node(level - 1))),
                TrieNode::Branch(br) => br.children.clone(),
                TrieNode::Leaf(_) => unreachable!("leaf at internal level"),
            });
            ch[slot] = next_child;
        }
    }

    let Some(children) = owned_children else {
        return Arc::clone(node);
    };

    // Collapse branches whose descendants have all been zeroed back to canonical Zero.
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

    fn filled_page(byte: u8) -> Arc<[u8; SNAP_PAGE_SIZE]> {
        Arc::new([byte; SNAP_PAGE_SIZE])
    }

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
        assert!(matches!(*t2.root, TrieNode::Zero(_)));
    }

    #[test]
    fn empty_trees_of_different_lengths_have_distinct_root_hashes() {
        let small = PageTree::empty(65_536);
        let large = PageTree::empty(131_072);
        assert_ne!(small.root_hash, large.root_hash);
    }

    #[test]
    fn out_of_bounds_get_page_returns_none() {
        let t0 = PageTree::empty(2 * SNAP_PAGE_SIZE);
        let t1 = t0.apply_dirty_batch(2 * SNAP_PAGE_SIZE, &[(0, Some(filled_page(0x11)))]);
        assert!(t1.get_page(0).is_some());
        assert!(t1.get_page(1).is_none());
        assert!(t1.get_page(2).is_none());
        assert!(t1.get_page(usize::MAX).is_none());
    }

    #[test]
    fn noop_dirty_batch_preserves_root_arc_sharing() {
        let t0 = PageTree::empty(65_536);
        let t1 = t0.apply_dirty_batch(65_536, &[]);
        assert!(Arc::ptr_eq(&t0.root, &t1.root));
        assert_eq!(t0.root_hash, t1.root_hash);
    }

    #[test]
    fn multi_branch_dirty_batch_across_radix_boundaries() {
        let total = 5000 * SNAP_PAGE_SIZE;
        let t0 = PageTree::empty(total);
        // Pages spanning 64-way fanout boundaries at levels 1 and 2 (64, 4096).
        let indices = [0usize, 1, 63, 64, 127, 128, 4095, 4096, 4999];
        let batch: Vec<_> = indices
            .iter()
            .enumerate()
            .map(|(i, &idx)| (idx, Some(filled_page((i + 1) as u8))))
            .collect();
        let t1 = t0.apply_dirty_batch(total, &batch);

        for (i, &idx) in indices.iter().enumerate() {
            assert_eq!(t1.get_page(idx).unwrap()[0], (i + 1) as u8);
        }
        assert!(t1.get_page(2).is_none());
        assert!(t1.get_page(65).is_none());

        // Forward diff from t0 -> t1 must emit every modified page in ascending order.
        let mut forward = Vec::new();
        t0.diff_to(&t1, &mut forward);
        let diff_indices: Vec<usize> = forward.iter().map(|(idx, _)| *idx).collect();
        assert_eq!(diff_indices, indices);

        // Self-diff must be empty.
        let mut self_diff = Vec::new();
        t1.diff_to(&t1, &mut self_diff);
        assert!(self_diff.is_empty());

        // Zeroing all modified pages via `None` collapses the entire tree back to t0.
        let clears: Vec<_> = indices.iter().map(|&idx| (idx, None)).collect();
        let t2 = t1.apply_dirty_batch(total, &clears);
        assert_eq!(t2.root_hash, t0.root_hash);
        assert_eq!(t2.zobrist_hash, t0.zobrist_hash);
    }

    #[test]
    fn zobrist_hash_is_history_and_order_independent_including_shrink() {
        let p_a = filled_page(0xAA);
        let p_b = filled_page(0xBB);
        let p_c = filled_page(0xCC);
        let len = 4 * SNAP_PAGE_SIZE;

        // Path 1: write page 0, then page 2, then overwrite page 0, then shrink to 2 pages.
        let t1 = PageTree::empty(len)
            .apply_dirty_batch(len, &[(0, Some(Arc::clone(&p_a)))])
            .apply_dirty_batch(len, &[(2, Some(Arc::clone(&p_b)))])
            .apply_dirty_batch(len, &[(0, Some(Arc::clone(&p_c)))])
            .apply_dirty_batch(2 * SNAP_PAGE_SIZE, &[]);

        // Path 2: directly create 2-page tree with page 0 = p_c.
        let t2 = PageTree::empty(2 * SNAP_PAGE_SIZE)
            .apply_dirty_batch(2 * SNAP_PAGE_SIZE, &[(0, Some(p_c))]);

        assert_eq!(t1.root_hash, t2.root_hash);
        assert_eq!(t1.zobrist_hash, t2.zobrist_hash);
        assert_eq!(t1.non_zero_page_count(), 1);
    }

    #[test]
    fn try_apply_dirty_batch_rejects_above_64gib_without_clamping() {
        let t0 = PageTree::empty(SNAP_PAGE_SIZE);
        let err = t0
            .try_apply_dirty_batch(MAX_PAGE_TREE_BYTES + SNAP_PAGE_SIZE, &[])
            .err()
            .expect("must reject byte_len > MAX_PAGE_TREE_BYTES");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn noop_identical_page_and_zero_updates_preserve_root_arc() {
        let mut p = [0u8; SNAP_PAGE_SIZE];
        p[17] = 0x5A;
        let t1 = PageTree::empty(4 * SNAP_PAGE_SIZE)
            .apply_dirty_batch(4 * SNAP_PAGE_SIZE, &[(1, Some(Arc::new(p)))]);
        // Re-writing identical bytes to page 1 and None/zeros to already-zero page 2 must be a no-op.
        let t2 = t1.apply_dirty_batch(
            4 * SNAP_PAGE_SIZE,
            &[
                (1, Some(Arc::new(p))),
                (2, None),
                (3, Some(Arc::new([0u8; SNAP_PAGE_SIZE]))),
            ],
        );
        assert!(
            Arc::ptr_eq(&t1.root, &t2.root),
            "no-op updates must not allocate redundant BranchNode or PageLeaf"
        );
        assert_eq!(t1.root_hash, t2.root_hash);
        assert_eq!(t1.zobrist_hash, t2.zobrist_hash);
    }
}
