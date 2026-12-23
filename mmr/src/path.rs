use lb_poseidon2::{Digest, Fr};
use lb_utils::bounded::{BoundedError, UpperBoundedVec};
use serde::{Deserialize, Serialize};

use crate::{MAX_MERKLE_PATH_SIBLINGS, Root, assert_acceptable_height, empty_subtree_root};

/// Sibling hashes in a [`MerklePath`].
type MerklePathSiblings = UpperBoundedVec<Fr, MAX_MERKLE_PATH_SIBLINGS>;

/// A merkle inclusion proof for a leaf in an MMR.
///
/// Contains the sibling hashes along the path from leaf to root. Can be used
/// to verify that a leaf is included under a given frontier root, or to
/// recompute the root from a leaf hash.
///
/// Paths are created via [`crate::MerkleMountainRange::push_with_paths`] and
/// kept up-to-date by passing them to subsequent `push_with_paths` calls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerklePath {
    /// The 0-indexed leaf position in the tree.
    leaf_index: usize,
    /// Sibling hashes from height 1 (bottom) up to height `MAX_HEIGHT - 1`.
    /// `siblings[h - 1]` is the root of the sibling subtree at height `h`.
    #[serde(with = "serde_siblings")]
    siblings: MerklePathSiblings,
}

impl MerklePath {
    /// Construct a path whose sibling count is globally safe for supported
    /// MMRs.
    pub fn try_new(leaf_index: usize, siblings: Vec<Fr>) -> Result<Self, MerklePathError> {
        Ok(Self {
            leaf_index,
            siblings: siblings.try_into()?,
        })
    }

    /// Validate that this path has the sibling count required by an MMR height.
    pub(crate) fn validate_for_height(&self, max_height: u8) -> Result<(), MerklePathError> {
        assert_acceptable_height(max_height);

        let expected = usize::from(max_height.strict_sub(1));
        let actual = self.siblings.len();
        if actual != expected {
            return Err(MerklePathError::InvalidSiblingCount { expected, actual });
        }

        Ok(())
    }

    /// Validate that this path refers to an existing leaf.
    pub(crate) const fn validate_leaf_index(
        &self,
        leaf_count: usize,
    ) -> Result<(), MerklePathError> {
        if self.leaf_index >= leaf_count {
            return Err(MerklePathError::LeafIndexOutOfRange {
                leaf_index: self.leaf_index,
                leaf_count,
            });
        }

        Ok(())
    }

    /// Compute the merkle root from a leaf hash and this proof.
    #[must_use]
    pub fn root<Hash: Digest>(&self, leaf: Fr) -> Fr {
        let mut current = leaf;
        for (h, &sibling) in self.siblings.iter().enumerate() {
            let height = h.strict_add(1);
            if is_left_child(self.leaf_index, height) {
                current = Hash::compress(&[current, sibling]);
            } else {
                current = Hash::compress(&[sibling, current]);
            }
        }
        current
    }

    /// Verify that `leaf` is included under `expected_root`.
    #[must_use]
    pub fn verify<Hash: Digest>(&self, leaf: Fr, expected_root: Fr) -> bool {
        self.root::<Hash>(leaf) == expected_root
    }

    /// The 0-indexed leaf position this path corresponds to.
    #[must_use]
    pub const fn leaf_index(&self) -> usize {
        self.leaf_index
    }

    /// Sibling hashes from height 1 (bottom) to the MMR's maximum height.
    #[must_use]
    pub fn siblings(&self) -> &[Fr] {
        self.siblings.as_slice()
    }

    /// The sibling at `level`, 0 being the bottom, and the selector of the
    /// path there, the shape the circuits take a path in.
    ///
    /// # Panics
    ///
    /// If the path has no sibling at `level`.
    #[must_use]
    pub fn path_and_selectors(&self, level: usize) -> PathAndSelector {
        PathAndSelector {
            sibling: self.siblings[level],
            selector: !is_left_child(self.leaf_index, level.strict_add(1)),
        }
    }

    /// Whether pushing leaf `new_leaf` completes a sibling subtree of this
    /// path, which [`crate::MerkleMountainRange::push_with_settled_paths`]
    /// then has to be given.
    #[must_use]
    pub const fn is_settled_by(&self, new_leaf: usize) -> bool {
        completes_sibling(self.leaf_index, new_leaf)
    }

    /// Set the root of the sibling subtree at `height`.
    pub(crate) fn set_sibling(&mut self, height: usize, root: Fr) {
        self.siblings[height.strict_sub(1)] = root;
    }
}

/// A level of a [`MerklePath`]: the sibling hash, and the selector, set when
/// the path goes through the right child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathAndSelector {
    pub sibling: Fr,
    pub selector: bool,
}

impl From<PathAndSelector> for (Fr, bool) {
    fn from(PathAndSelector { sibling, selector }: PathAndSelector) -> Self {
        (sibling, selector)
    }
}

/// A malformed or incompatible MMR path.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MerklePathError {
    #[error(transparent)]
    SiblingCountOutOfBounds(#[from] BoundedError),
    #[error("invalid sibling count: expected {expected}, got {actual}")]
    InvalidSiblingCount { expected: usize, actual: usize },
    #[error("leaf index {leaf_index} is outside MMR with {leaf_count} leaves")]
    LeafIndexOutOfRange {
        leaf_index: usize,
        leaf_count: usize,
    },
}

mod serde_siblings {
    use lb_groth16::{Fr, serde::serde_fr_vec};
    use lb_utils::bounded::{UpperBoundedVec, deserialize_bounded_sequence};
    use serde::{Deserialize, Deserializer, Serializer};

    use super::{MAX_MERKLE_PATH_SIBLINGS, MerklePathSiblings};

    pub fn serialize<S>(siblings: &MerklePathSiblings, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serde_fr_vec::serialize(siblings.as_slice(), serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<MerklePathSiblings, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct FrWrap(#[serde(with = "lb_groth16::serde::serde_fr")] Fr);

        let siblings =
            deserialize_bounded_sequence::<FrWrap, 0, MAX_MERKLE_PATH_SIBLINGS, D>(deserializer)?;
        Ok(UpperBoundedVec::new_unchecked(
            siblings
                .into_inner()
                .into_iter()
                .map(|FrWrap(sibling)| sibling)
                .collect(),
        ))
    }
}

/// Update paths during a merge step.
///
/// `right` is the subtree being merged from the right (containing the new
/// leaf, at index `new_leaf`), and `left` is the existing peak being popped
/// from the stack. At this height, `right.root` is the sibling for any tracked
/// leaf on the left side, and `left.root` is the sibling for the new leaf's
/// path, if there's one to build.
///
/// Time complexity: O(p), where p = number of tracked paths
pub fn update_paths_at_merge(
    right: Root,
    left: Root,
    paths: &mut [MerklePath],
    new_leaf: usize,
    new_path: Option<&mut MerklePath>,
) {
    assert_eq!(
        left.height, right.height,
        "merge requires same-height peaks: left={}, right={}",
        left.height, right.height
    );
    let height = right.height as usize;

    for path in paths.iter_mut() {
        if are_siblings_at(new_leaf, path.leaf_index, height) {
            path.siblings[height.strict_sub(1)] = right.root;
        }
    }

    if let Some(new_path) = new_path {
        new_path.siblings[height.strict_sub(1)] = left.root;
    }
}

/// Update paths for heights above the merge point.
///
/// After the merge loop in [`crate::MerkleMountainRange::push_with_paths`],
/// the subtree containing the new leaf, at index `new_leaf`, may still be a
/// sibling of tracked leaves at greater heights. This function walks upward,
/// computing the growing subtree root by combining with remaining peaks (left
/// siblings) or empty subtree roots (right siblings). Building the new leaf's
/// path takes the walk up to `MAX_HEIGHT`; without one, it stops at the
/// highest height a tracked path is a sibling at.
///
/// Time complexity: O(`MAX_HEIGHT` + p), where p = number of tracked paths.
pub fn update_paths_above_merge<Hash: Digest, const MAX_HEIGHT: u8>(
    merged_root: Root,
    mut remaining_peaks: impl Iterator<Item = Root>,
    paths: &mut [MerklePath],
    new_leaf: usize,
    mut new_path: Option<&mut MerklePath>,
) {
    let merged_height = merged_root.height as usize;
    let mut subtree_hash = merged_root.root;

    // Phase 1: precompute subtree hashes at each height and update new_path.
    let top = if new_path.is_some() {
        MAX_HEIGHT as usize
    } else {
        paths
            .iter()
            .map(|path| sibling_height(new_leaf, path.leaf_index).strict_add(1))
            .max()
            .unwrap_or(merged_height)
            .clamp(merged_height, MAX_HEIGHT as usize)
    };
    let height_range = merged_height..top;
    let mut hashes = Vec::with_capacity(height_range.len());
    for height in (merged_root.height..MAX_HEIGHT).take_while(|&height| usize::from(height) < top) {
        hashes.push(subtree_hash);
        let sibling_index = usize::from(height).strict_sub(1);

        if is_left_child(new_leaf, usize::from(height)) {
            let empty = empty_subtree_root::<Hash>(height);
            if let Some(new_path) = new_path.as_deref_mut() {
                new_path.siblings[sibling_index] = empty;
            }
            subtree_hash = Hash::compress(&[subtree_hash, empty]);
        } else {
            let left = remaining_peaks.next().expect("stack underflow");
            if let Some(new_path) = new_path.as_deref_mut() {
                new_path.siblings[sibling_index] = left.root;
            }
            subtree_hash = Hash::compress(&[left.root, subtree_hash]);
        }
    }

    // Phase 2: update each path at its unique sibling height.
    for path in paths.iter_mut() {
        let h = sibling_height(new_leaf, path.leaf_index);
        if height_range.contains(&h) {
            path.siblings[h.strict_sub(1)] = hashes[h.strict_sub(merged_height)];
        }
    }
}

/// Whether `leaf` sits in the left subtree at the given tree `height`.
#[must_use]
pub const fn is_left_child(leaf: usize, height: usize) -> bool {
    (leaf >> height.strict_sub(1)) & 1 == 0
}

/// Whether leaves `a` and `b` belong to sibling subtrees at the given tree
/// `height` (i.e. they share a common ancestor at `height + 1` but fall into
/// different subtrees at `height`).
const fn are_siblings_at(a: usize, b: usize, height: usize) -> bool {
    (a >> height.strict_sub(1)) == (b >> height.strict_sub(1)) ^ 1
}

/// The unique height at which leaves `a` and `b` are siblings.
pub const fn sibling_height(a: usize, b: usize) -> usize {
    (a ^ b).bit_width() as usize
}

/// Whether pushing leaf `new_leaf` completes the sibling subtree of `leaf`.
const fn completes_sibling(leaf: usize, new_leaf: usize) -> bool {
    leaf < new_leaf && sibling_height(leaf, new_leaf) <= new_leaf.trailing_ones() as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    //       h=3
    //      /    \
    //    h=2    h=2
    //   /  \   /  \
    //  h=1 h=1 h=1 h=1
    //  0 1 2 3 4 5 6 7

    #[test]
    fn test_is_left_child() {
        assert!(is_left_child(0, 1));
        assert!(!is_left_child(1, 1));
        assert!(is_left_child(2, 1));
        assert!(!is_left_child(3, 1));

        assert!(is_left_child(0, 2));
        assert!(is_left_child(1, 2));
        assert!(!is_left_child(2, 2));
        assert!(!is_left_child(3, 2));

        assert!(is_left_child(0, 3));
        assert!(is_left_child(3, 3));
        assert!(!is_left_child(4, 3));
        assert!(!is_left_child(7, 3));
    }

    #[test]
    fn test_are_siblings_at() {
        // Leaves 0,1 are siblings at h=1
        assert!(are_siblings_at(0, 1, 1));
        assert!(are_siblings_at(1, 0, 1));
        // Leaves 2,3 are siblings at h=1
        assert!(are_siblings_at(2, 3, 1));
        // Leaves 0,1 are NOT siblings at h=2
        assert!(!are_siblings_at(0, 1, 2));
        // Leaves 0,2 are siblings at h=2 (subtrees [0,1] and [2,3])
        assert!(are_siblings_at(0, 2, 2));
        assert!(are_siblings_at(1, 3, 2));
        // Leaves 0,4 are siblings at h=3 (subtrees [0..3] and [4..7])
        assert!(are_siblings_at(0, 4, 3));
        assert!(are_siblings_at(3, 7, 3));
        assert!(!are_siblings_at(0, 4, 2));
    }

    #[test]
    fn test_sibling_height() {
        // Adjacent pairs → h=1
        assert_eq!(sibling_height(0, 1), 1);
        assert_eq!(sibling_height(6, 7), 1);
        // Across h=2 subtrees
        assert_eq!(sibling_height(0, 2), 2);
        assert_eq!(sibling_height(1, 3), 2);
        // Across h=3 subtrees
        assert_eq!(sibling_height(0, 4), 3);
        assert_eq!(sibling_height(3, 7), 3);
    }

    #[test]
    fn test_completes_sibling() {
        // Leaf 1 completes [1], the sibling of leaf 0
        assert!(completes_sibling(0, 1));
        // Leaf 2 starts a new subtree and completes nothing
        assert!(!completes_sibling(0, 2));
        assert!(!completes_sibling(1, 2));
        // Leaf 3 completes [3] for leaf 2 and [2,3] for leaves 0,1
        assert!(completes_sibling(2, 3));
        assert!(completes_sibling(0, 3));
        assert!(completes_sibling(1, 3));
        // Leaf 5 completes [5] for leaf 4, but not [4..7] for leaf 3
        assert!(completes_sibling(4, 5));
        assert!(!completes_sibling(3, 5));
        // Leaves at or after the new leaf are never completed
        assert!(!completes_sibling(3, 3));
        assert!(!completes_sibling(4, 3));
    }
}
