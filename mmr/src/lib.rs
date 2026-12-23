use std::sync::OnceLock;

use ark_ff::AdditiveGroup as _;
use lb_groth16::serde::serde_fr;
use lb_poseidon2::{Digest, Fr};
use rpds::StackSync;

mod path;

pub use path::{MerklePath, MerklePathError, PathAndSelector, is_left_child};
use path::{sibling_height, update_paths_above_merge, update_paths_at_merge};

const EMPTY_VALUE: Fr = Fr::ZERO;
/// Largest supported MMR height, including leaves at height one.
pub(crate) const ACCEPTABLE_MAX_HEIGHT: u8 = 41;
/// Default MMR height, including leaves at height one.
pub(crate) const DEFAULT_MAX_HEIGHT: u8 = 33;
/// Largest globally valid number of sibling hashes in an MMR path.
pub(crate) const MAX_MERKLE_PATH_SIBLINGS: usize = ACCEPTABLE_MAX_HEIGHT as usize - 1;

/// An append-only persistent Merkle Mountain Range (MMR), which can accept up
/// to 2^(`MAX_HEIGHT`-1) elements (leaves).
///
/// Compared to other merkle tree variants, this does not store leaves but
/// only the necessary internal nodes to update the root hash with new
/// additions. This makes it very space efficient, especially for large trees,
/// as we only need to store O(log n) nodes for n leaves.
///
/// Note on (de)serialization: serde will not preserve structural sharing since
/// it does not know which nodes are shared. This is ok if you only
/// (de)serialize one version of the tree, but if you dump multiple expect to
/// find multiple copes of the same nodes in the deserialized output. If you
/// need to preserve structural sharing, you should use a custom serialization.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MerkleMountainRange<T, Hash, const MAX_HEIGHT: u8 = DEFAULT_MAX_HEIGHT> {
    roots: StackSync<Root>,
    #[serde(skip)]
    _hash: std::marker::PhantomData<(T, Hash)>,
}

impl<T, Hash, const MAX_HEIGHT: u8> PartialEq for MerkleMountainRange<T, Hash, MAX_HEIGHT> {
    fn eq(&self, other: &Self) -> bool {
        self.roots == other.roots
    }
}

impl<T, Hash, const MAX_HEIGHT: u8> Eq for MerkleMountainRange<T, Hash, MAX_HEIGHT> {}

#[derive(serde::Deserialize)]
#[serde(rename = "MerkleMountainRange")]
struct MerkleMountainRangeSerde {
    roots: StackSync<Root>,
}

impl<'de, T, Hash, const MAX_HEIGHT: u8> serde::Deserialize<'de>
    for MerkleMountainRange<T, Hash, MAX_HEIGHT>
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        validate_supported_max_height(MAX_HEIGHT).map_err(serde::de::Error::custom)?;

        let MerkleMountainRangeSerde { roots } =
            <MerkleMountainRangeSerde as serde::Deserialize>::deserialize(deserializer)?;
        validate_peak_heights(&roots, MAX_HEIGHT).map_err(serde::de::Error::custom)?;

        Ok(Self {
            roots,
            _hash: std::marker::PhantomData,
        })
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unsupported MMR height {actual}; expected a height in 1..={maximum}")]
struct UnsupportedMmrHeight {
    actual: u8,
    maximum: u8,
}

fn validate_supported_max_height(max_height: u8) -> Result<(), UnsupportedMmrHeight> {
    if !(1..=ACCEPTABLE_MAX_HEIGHT).contains(&max_height) {
        return Err(UnsupportedMmrHeight {
            actual: max_height,
            maximum: ACCEPTABLE_MAX_HEIGHT,
        });
    }

    Ok(())
}

#[derive(Debug, thiserror::Error)]
#[error(
    "MMR peak heights must rise from the newest peak and lie in 1..={maximum}, found {heights:?}"
)]
struct InvalidPeakHeights {
    heights: Vec<u8>,
    maximum: u8,
}

/// The peaks of a range pushed one leaf at a time, newest first: their heights
/// rise strictly, as the binary digits of the number of leaves, from 1 for a
/// single leaf up to `max_height`.
fn validate_peak_heights(
    roots: &StackSync<Root>,
    max_height: u8,
) -> Result<(), InvalidPeakHeights> {
    let mut lower = 0;
    for root in roots {
        if root.height <= lower || root.height > max_height {
            return Err(InvalidPeakHeights {
                heights: roots.iter().map(|root| root.height).collect(),
                maximum: max_height,
            });
        }
        lower = root.height;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Root {
    #[serde(with = "serde_fr")]
    pub(crate) root: Fr,
    pub(crate) height: u8,
}

impl<const MAX_HEIGHT: u8, T, Hash> Default for MerkleMountainRange<T, Hash, MAX_HEIGHT>
where
    T: AsRef<Fr>,
    Hash: Digest,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_HEIGHT: u8, T, Hash> MerkleMountainRange<T, Hash, MAX_HEIGHT>
where
    T: AsRef<Fr>,
    Hash: Digest,
{
    #[must_use]
    pub fn new() -> Self {
        assert_acceptable_height(MAX_HEIGHT);
        Self {
            roots: StackSync::new_sync(),
            _hash: std::marker::PhantomData,
        }
    }

    pub fn push(&self, elem: T) -> Result<Self, MmrFull> {
        if self.roots.peek().is_some_and(|r| r.height == MAX_HEIGHT) {
            return Err(MmrFull);
        }

        let mut last_root = Root {
            root: *elem.as_ref(),
            height: 1,
        };
        let mut roots = self.roots.clone();

        while let Some(root) = roots.peek().copied() {
            if last_root.height == root.height {
                roots.pop_mut();
                last_root = Root {
                    root: Hash::compress(&[root.root, last_root.root]),
                    height: last_root.height.strict_add(1),
                };
                assert!(
                    last_root.height <= MAX_HEIGHT,
                    "Height must be less than or equal to {MAX_HEIGHT}"
                );
            } else {
                break;
            }
        }

        roots = roots.push(last_root);

        Ok(Self {
            roots,
            _hash: std::marker::PhantomData,
        })
    }

    /// Push an element, updating any tracked [`MerklePath`]s and returning
    /// a new one for the pushed element.
    ///
    /// All paths in `paths` are updated in-place so they remain valid
    /// against the new [`frontier_root`](Self::frontier_root).
    pub fn push_with_paths(
        &self,
        elem: T,
        paths: &mut [MerklePath],
    ) -> Result<(Self, MerklePath), PushWithPathsError> {
        self.push_with_paths_impl(elem, paths, true)
    }

    /// Like [`Self::push_with_paths`], for the paths the push settles only
    /// (see [`MerklePath::is_settled_by`]). The other tracked paths are left
    /// as they are, with a stale sibling over the newest leaves; call
    /// [`Self::refresh_path`] before using a path.
    pub fn push_with_settled_paths(
        &self,
        elem: T,
        paths: &mut [MerklePath],
    ) -> Result<(Self, MerklePath), PushWithPathsError> {
        self.push_with_paths_impl(elem, paths, false)
    }

    /// Bring a path kept by [`Self::push_with_settled_paths`] up to date, so
    /// that it is valid against [`Self::frontier_root`].
    pub fn refresh_path(&self, path: &mut MerklePath) -> Result<(), MerklePathError> {
        path.validate_for_height(MAX_HEIGHT)?;
        path.validate_leaf_index(self.len())?;

        // Only the sibling subtree holding the last leaf can be stale. If it is
        // incomplete, the peaks lower than it hold exactly its leaves.
        let height = sibling_height(path.leaf_index(), self.len().strict_sub(1));
        let peaks = self
            .roots
            .iter()
            .take_while(|peak| usize::from(peak.height) < height);
        if let Some(root) = fold_peaks::<Hash>(peaks, height) {
            path.set_sibling(height, root);
        }
        Ok(())
    }

    fn push_with_paths_impl(
        &self,
        elem: T,
        paths: &mut [MerklePath],
        update_above_merge: bool,
    ) -> Result<(Self, MerklePath), PushWithPathsError> {
        self.check_push(paths)?;

        // The iterator creates exactly MAX_HEIGHT - 1 siblings. Supported MMR
        // heights therefore create between 0 and 32 siblings, so this cannot
        // violate MerklePath's global sibling bound.
        let mut new_path = MerklePath::try_new(
            self.len(),
            (1..MAX_HEIGHT)
                .map(|h| empty_subtree_root::<Hash>(h))
                .collect(),
        )
        .expect("supported MMR height must produce a globally bounded internal path");

        Ok((
            self.push_updating(elem, paths, update_above_merge, Some(&mut new_path)),
            new_path,
        ))
    }

    /// Push an element, updating any tracked [`MerklePath`]s as
    /// [`push_with_paths`](Self::push_with_paths) does, but with no path for
    /// the pushed element.
    ///
    /// Only the hashes the tracked paths need are computed: a push that no
    /// tracked path is a sibling of hashes no more than [`push`](Self::push)
    /// does, where building the pushed element's path takes a hash for every
    /// level up to `MAX_HEIGHT`.
    pub fn push_updating_paths(
        &self,
        elem: T,
        paths: &mut [MerklePath],
    ) -> Result<Self, PushWithPathsError> {
        self.check_push(paths)?;
        Ok(self.push_updating(elem, paths, true, None))
    }

    /// Whether there's room for a push that updates `paths`, and they are
    /// paths of this MMR.
    fn check_push(&self, paths: &[MerklePath]) -> Result<(), PushWithPathsError> {
        if self.roots.peek().is_some_and(|r| r.height == MAX_HEIGHT) {
            return Err(PushWithPathsError::MmrFull(MmrFull));
        }

        for path in paths {
            path.validate_for_height(MAX_HEIGHT)?;
            path.validate_leaf_index(self.len())?;
        }
        Ok(())
    }

    /// Push `elem`, which [`check_push`](Self::check_push) cleared with
    /// `paths`, updating `paths`, above the merge only if
    /// `update_above_merge`, and, if given, the pushed element's `new_path`.
    fn push_updating(
        &self,
        elem: T,
        paths: &mut [MerklePath],
        update_above_merge: bool,
        mut new_path: Option<&mut MerklePath>,
    ) -> Self {
        let new_leaf = self.len();
        let mut last_root = Root {
            root: *elem.as_ref(),
            height: 1,
        };
        let mut roots = self.roots.clone();

        // Phase 1: merge same-height peaks, updating sibling hashes at each
        // merge height.
        while let Some(root) = roots.peek().copied() {
            if last_root.height == root.height {
                roots.pop_mut();
                update_paths_at_merge(last_root, root, paths, new_leaf, new_path.as_deref_mut());
                last_root = Root {
                    root: Hash::compress(&[root.root, last_root.root]),
                    height: last_root.height.strict_add(1),
                };
                assert!(
                    last_root.height <= MAX_HEIGHT,
                    "Height must be less than or equal to {MAX_HEIGHT}"
                );
            } else {
                break;
            }
        }

        // Phase 2: update sibling hashes at heights above the merge point.
        update_paths_above_merge::<Hash, MAX_HEIGHT>(
            last_root,
            roots.iter().copied(),
            if update_above_merge { paths } else { &mut [] },
            new_leaf,
            new_path,
        );

        roots = roots.push(last_root);

        Self {
            roots,
            _hash: std::marker::PhantomData,
        }
    }

    #[must_use]
    pub fn frontier_root(&self) -> Fr {
        fold_peaks::<Hash>(self.roots.iter(), MAX_HEIGHT.into())
            .unwrap_or_else(|| empty_subtree_root::<Hash>(MAX_HEIGHT))
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        Self::num_leaves(MAX_HEIGHT)
    }

    // Heights start at one, for a single leaf.
    const fn num_leaves(height: u8) -> usize {
        1 << height.strict_sub(1)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.roots.iter().map(|r| Self::num_leaves(r.height)).sum()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }
}

/// Root of the subtree of the given `height` holding `peaks` (lowest first),
/// padded on the right with empty subtrees, or `None` if there are no peaks.
fn fold_peaks<'a, Hash: Digest>(
    mut peaks: impl Iterator<Item = &'a Root>,
    height: usize,
) -> Option<Fr> {
    let first = peaks.next()?;
    let (mut root, mut root_height) = (first.root, first.height);
    for peak in peaks {
        while root_height < peak.height {
            root = Hash::compress(&[root, empty_subtree_root::<Hash>(root_height)]);
            root_height = root_height.strict_add(1);
        }
        root = Hash::compress(&[peak.root, root]);
        root_height = root_height.strict_add(1);
    }
    assert!(
        usize::from(root_height) <= height,
        "the peaks must fit in a subtree of height {height}"
    );
    while usize::from(root_height) < height {
        root = Hash::compress(&[root, empty_subtree_root::<Hash>(root_height)]);
        root_height = root_height.strict_add(1);
    }
    Some(root)
}

pub(crate) fn empty_subtree_root<Hash: Digest>(height: u8) -> Fr {
    static PRECOMPUTED_EMPTY_ROOTS: OnceLock<[Fr; ACCEPTABLE_MAX_HEIGHT as usize]> =
        OnceLock::new();
    assert_acceptable_height(height);
    PRECOMPUTED_EMPTY_ROOTS.get_or_init(|| {
        let mut hashes = [EMPTY_VALUE; ACCEPTABLE_MAX_HEIGHT as usize];
        for i in 1..ACCEPTABLE_MAX_HEIGHT as usize {
            hashes[i] = Hash::compress(&[hashes[i.strict_sub(1)], hashes[i.strict_sub(1)]]);
        }
        hashes
    })[height.strict_sub(1) as usize]
}

#[track_caller]
fn assert_acceptable_height(max_height: u8) {
    validate_supported_max_height(max_height).unwrap_or_else(|error| panic!("{error}"));
}

#[derive(Debug, thiserror::Error)]
#[error("MMR is full")]
pub struct MmrFull;

/// Failure while appending an MMR element and updating tracked paths.
#[derive(Debug, thiserror::Error)]
pub enum PushWithPathsError {
    /// The MMR cannot accept another leaf.
    #[error(transparent)]
    MmrFull(#[from] MmrFull),
    /// A caller-supplied tracked path is incompatible with this MMR.
    #[error(transparent)]
    InvalidTrackedPath(#[from] MerklePathError),
}

#[cfg(test)]
mod test {
    use ark_ff::PrimeField as _;
    use quickcheck_macros::quickcheck;
    use serde::{Deserialize, Serialize};

    use super::*;
    type ZkHasher = lb_poseidon2::Poseidon2Bn254Hasher;

    struct TestFr(Fr);
    impl AsRef<Fr> for TestFr {
        fn as_ref(&self) -> &Fr {
            &self.0
        }
    }

    impl From<&[u8]> for TestFr {
        fn from(value: &[u8]) -> Self {
            Self(b2p(value))
        }
    }

    // bytes to poseidon field element
    fn b2p(b: &[u8]) -> Fr {
        let mut repr = [0u8; 32];
        assert!(b.len() <= 32);
        let len = b.len().min(32);
        repr[..len].copy_from_slice(&b[..len]);
        Fr::from_le_bytes_mod_order(&repr)
    }

    pub fn leaf(data: &[u8]) -> Fr {
        b2p(data)
    }

    #[test]
    #[expect(clippy::clone_on_copy, reason = "for the sake of the test")]
    fn test_empty_roots() {
        let mut root = Fr::ZERO;
        for i in 1..=ACCEPTABLE_MAX_HEIGHT {
            assert_eq!(root, empty_subtree_root::<ZkHasher>(i));
            root = <ZkHasher as Digest>::compress(&[root.clone(), root]);
        }
    }

    fn padded_leaves(elements: impl IntoIterator<Item = impl AsRef<[u8]>>, height: u8) -> Vec<Fr> {
        let mut leaves = elements
            .into_iter()
            .map(|e| leaf(e.as_ref()))
            .collect::<Vec<_>>();
        let pad = (1usize << height.strict_sub(1)).strict_sub(leaves.len());
        leaves.extend(std::iter::repeat_n(EMPTY_VALUE, pad));
        leaves
    }

    fn root(elements: &[Fr]) -> Fr {
        let n = elements.len();
        assert!(n.is_power_of_two());
        let mut nodes = elements.to_vec();
        for h in (1..=n.ilog2()).rev() {
            for i in 0..2usize.pow(h.strict_sub(1)) {
                let left = i.strict_mul(2);
                nodes[i] =
                    <ZkHasher as Digest>::compress(&[nodes[left], nodes[left.strict_add(1)]]);
            }
        }

        nodes[0]
    }

    #[quickcheck]
    fn test_frontier_root_8(elems: Vec<[u8; 32]>) {
        let mut mmr = <MerkleMountainRange<TestFr, ZkHasher, 8>>::new();
        for elem in &elems {
            mmr = mmr.push(elem.as_ref().into()).unwrap();
        }
        assert_eq!(mmr.frontier_root(), root(&padded_leaves(elems, 8)));
    }

    #[ignore = "very slow"]
    #[quickcheck]
    fn test_frontier_root_16(elems: Vec<[u8; 32]>) {
        let mut mmr = <MerkleMountainRange<TestFr, ZkHasher, 16>>::new();
        for elem in &elems {
            mmr = mmr.push(elem.as_ref().into()).unwrap();
        }
        assert_eq!(mmr.frontier_root(), root(&padded_leaves(elems, 16)));
    }

    #[test]
    fn test_empty_tree() {
        let mmr = <MerkleMountainRange<TestFr, ZkHasher, 3>>::new();
        assert_eq!(mmr.len(), 0);
        assert!(mmr.is_empty());
        assert_eq!(mmr.frontier_root(), empty_subtree_root::<ZkHasher>(3));
    }

    #[test]
    fn test_depth_40_empty_root_matches_naive() {
        let mmr = <MerkleMountainRange<TestFr, ZkHasher, 41>>::new();
        let mut root = Fr::ZERO;
        for _ in 0..40 {
            root = <ZkHasher as Digest>::compress(&[root, root]);
        }
        assert_eq!(mmr.frontier_root(), root);
    }

    #[test]
    fn path_and_selectors_set_the_selector_on_a_right_child() {
        // leaf 5 = 0b101: right child at levels 0 and 2, left child at level 1
        let siblings: Vec<Fr> = (1..=4u64).map(Fr::from).collect();
        let path = MerklePath::try_new(5, siblings).unwrap();
        let levels: Vec<(Fr, bool)> = (0..4)
            .map(|level| path.path_and_selectors(level).into())
            .collect();
        assert_eq!(
            levels,
            vec![
                (Fr::from(1u64), true),
                (Fr::from(2u64), false),
                (Fr::from(3u64), true),
                (Fr::from(4u64), false),
            ]
        );
    }

    #[test]
    fn test_depth_40_path_has_40_siblings() {
        let (mmr, path) = <MerkleMountainRange<TestFr, ZkHasher, 41>>::new()
            .push_with_paths(TestFr::from(b"a".as_ref()), &mut [])
            .unwrap();
        assert_eq!(path.siblings().len(), 40);
        assert!(path.verify::<ZkHasher>(leaf(b"a"), mmr.frontier_root()));
    }

    #[test]
    #[should_panic(expected = "unsupported MMR height 0; expected a height in 1..=41")]
    fn test_zero_height_is_rejected() {
        drop(<MerkleMountainRange<TestFr, ZkHasher, 0>>::new());
    }

    #[test]
    fn test_merkle_path_accepts_all_globally_valid_lengths() {
        for sibling_count in 0..=MAX_MERKLE_PATH_SIBLINGS {
            let path = MerklePath::try_new(0, vec![Fr::ZERO; sibling_count]).unwrap();
            assert_eq!(path.siblings().len(), sibling_count);
        }
    }

    #[test]
    fn test_merkle_path_rejects_too_many_siblings() {
        let error =
            MerklePath::try_new(0, vec![Fr::ZERO; MAX_MERKLE_PATH_SIBLINGS + 1]).unwrap_err();
        assert!(matches!(
            error,
            MerklePathError::SiblingCountOutOfBounds(
                lb_utils::bounded::BoundedError::TooManyItems { .. }
            )
        ));
    }

    #[test]
    fn test_merkle_path_validates_supported_height_range() {
        let minimum = MerklePath::try_new(0, vec![]).unwrap();
        assert!(minimum.validate_for_height(1).is_ok());

        let maximum = MerklePath::try_new(0, vec![Fr::ZERO; MAX_MERKLE_PATH_SIBLINGS]).unwrap();
        assert!(maximum.validate_for_height(ACCEPTABLE_MAX_HEIGHT).is_ok());
    }

    #[test]
    fn test_merkle_path_deserialization_rejects_too_many_siblings() {
        #[derive(Serialize)]
        struct UnboundedPath {
            leaf_index: usize,
            #[serde(with = "lb_groth16::serde::serde_fr_vec")]
            siblings: Vec<Fr>,
        }

        let unbounded = UnboundedPath {
            leaf_index: 0,
            siblings: vec![Fr::ZERO; MAX_MERKLE_PATH_SIBLINGS + 1],
        };
        assert!(
            serde_json::from_str::<MerklePath>(&serde_json::to_string(&unbounded).unwrap())
                .is_err()
        );
        assert!(
            bincode::deserialize::<MerklePath>(&bincode::serialize(&unbounded).unwrap()).is_err()
        );
    }

    #[test]
    fn test_merkle_path_wire_shape_is_preserved() {
        #[derive(Serialize, Deserialize)]
        struct LegacyPath {
            leaf_index: usize,
            #[serde(with = "lb_groth16::serde::serde_fr_vec")]
            siblings: Vec<Fr>,
        }

        let legacy = LegacyPath {
            leaf_index: 3,
            siblings: vec![Fr::from(1u64), Fr::from(2u64)],
        };
        let path = MerklePath::try_new(legacy.leaf_index, legacy.siblings.clone()).unwrap();

        assert_eq!(
            serde_json::to_string(&path).unwrap(),
            serde_json::to_string(&legacy).unwrap()
        );
        assert_eq!(
            bincode::serialize(&path).unwrap(),
            bincode::serialize(&legacy).unwrap()
        );
    }

    #[test]
    #[expect(clippy::cognitive_complexity, reason = "test continuity")]
    fn test_mmr_push() {
        const HEIGHT: u8 = 3; // max 2^(3-1) = 4 leaves
        let mut mmr = <MerkleMountainRange<TestFr, ZkHasher, HEIGHT>>::new();
        assert_eq!(mmr.capacity(), 4);
        assert_eq!(mmr.len(), 0);
        let frontier_root0 = mmr.frontier_root();
        assert_eq!(frontier_root0, empty_subtree_root::<ZkHasher>(HEIGHT));

        mmr = mmr.push(b"hello".as_ref().into()).unwrap();
        assert_eq!(mmr.len(), 1);
        assert_eq!(mmr.roots.size(), 1);
        assert_eq!(mmr.roots.peek().unwrap().height, 1);
        assert_eq!(mmr.roots.peek().unwrap().root, leaf(b"hello"));
        let frontier_root1 = mmr.frontier_root();
        assert_ne!(frontier_root1, frontier_root0);

        mmr = mmr.push(b"world".as_ref().into()).unwrap();
        assert_eq!(mmr.len(), 2);
        assert_eq!(mmr.roots.size(), 1);
        assert_eq!(mmr.roots.peek().unwrap().height, 2);
        assert_eq!(
            mmr.roots.peek().unwrap().root,
            <ZkHasher as Digest>::compress(&[leaf(b"hello"), leaf(b"world")])
        );
        let frontier_root2 = mmr.frontier_root();
        assert_ne!(frontier_root2, frontier_root1);

        mmr = mmr.push(b"!".as_ref().into()).unwrap();
        assert_eq!(mmr.len(), 3);
        assert_eq!(mmr.roots.size(), 2);
        let top_root = mmr.roots.iter().last().unwrap();
        assert_eq!(top_root.height, 2);
        assert_eq!(
            top_root.root,
            <ZkHasher as Digest>::compress(&[leaf(b"hello"), leaf(b"world")])
        );
        assert_eq!(mmr.roots.peek().unwrap().height, 1);
        assert_eq!(mmr.roots.peek().unwrap().root, leaf(b"!"));
        let frontier_root3 = mmr.frontier_root();
        assert_ne!(frontier_root3, frontier_root2);

        mmr = mmr.push(b"!".as_ref().into()).unwrap();
        assert_eq!(mmr.len(), 4);
        assert_eq!(mmr.roots.size(), 1);
        assert_eq!(mmr.roots.peek().unwrap().height, 3);
        assert_eq!(
            mmr.roots.peek().unwrap().root,
            <ZkHasher as Digest>::compress(&[
                <ZkHasher as Digest>::compress(&[leaf(b"hello"), leaf(b"world")]),
                <ZkHasher as Digest>::compress(&[leaf(b"!"), leaf(b"!")])
            ])
        );
        let frontier_root4 = mmr.frontier_root();
        assert_ne!(frontier_root4, frontier_root3);

        assert!(matches!(
            mmr.push(b"already full".as_ref().into()),
            Err(MmrFull)
        ));
    }

    #[test]
    fn test_merkle_path_track_all() {
        const HEIGHT: u8 = 4; // max 8 leaves
        let elements: &[&[u8]] = &[b"a", b"b", b"c", b"d", b"e", b"f", b"g", b"h"];
        let leaf_hashes: Vec<Fr> = elements.iter().map(|e| leaf(e)).collect();

        let mut mmr = <MerkleMountainRange<TestFr, ZkHasher, HEIGHT>>::new();
        let mut paths: Vec<MerklePath> = Vec::new();

        for (i, elem) in elements.iter().enumerate() {
            let (new_mmr, new_path) = mmr
                .push_with_paths(TestFr::from(*elem), &mut paths)
                .unwrap();
            mmr = new_mmr;
            paths.push(new_path);

            let frontier = mmr.frontier_root();
            for (j, path) in paths.iter().enumerate() {
                assert!(
                    path.verify::<ZkHasher>(leaf_hashes[j], frontier),
                    "path {j} invalid after pushing element {i}"
                );
            }
        }
    }

    #[test]
    fn test_merkle_path_track_some() {
        const HEIGHT: u8 = 4;
        let elements: &[&[u8]] = &[b"a", b"b", b"c", b"d", b"e", b"f", b"g", b"h"];

        let mut mmr = <MerkleMountainRange<TestFr, ZkHasher, HEIGHT>>::new();
        let mut paths: Vec<MerklePath> = Vec::new();
        let mut tracked_indices: Vec<usize> = Vec::new();

        for (i, elem) in elements.iter().enumerate() {
            let (new_mmr, new_path) = mmr
                .push_with_paths(TestFr::from(*elem), &mut paths)
                .unwrap();
            mmr = new_mmr;
            // Keep only even-indexed elements.
            if i % 2 == 0 {
                tracked_indices.push(i);
                paths.push(new_path);
            }

            let frontier = mmr.frontier_root();
            for (k, path) in paths.iter().enumerate() {
                let idx = tracked_indices[k];
                assert!(
                    path.verify::<ZkHasher>(leaf(elements[idx]), frontier),
                    "path for leaf {idx} invalid after pushing element {i}"
                );
            }
        }
    }

    #[test]
    fn test_push_with_paths_rejects_wrong_sibling_count() {
        let mmr = <MerkleMountainRange<TestFr, ZkHasher, 3>>::new();
        let mut paths = vec![MerklePath::try_new(0, vec![Fr::ZERO]).unwrap()];

        assert!(matches!(
            mmr.push_with_paths(TestFr::from(b"a".as_ref()), &mut paths),
            Err(PushWithPathsError::InvalidTrackedPath(
                MerklePathError::InvalidSiblingCount {
                    expected: 2,
                    actual: 1
                }
            ))
        ));
    }

    #[test]
    fn test_push_with_paths_rejects_out_of_range_leaf_index() {
        let mmr = <MerkleMountainRange<TestFr, ZkHasher, 3>>::new()
            .push(TestFr::from(b"a".as_ref()))
            .unwrap();
        let mut paths = vec![MerklePath::try_new(1, vec![Fr::ZERO; 2]).unwrap()];

        assert!(matches!(
            mmr.push_with_paths(TestFr::from(b"b".as_ref()), &mut paths),
            Err(PushWithPathsError::InvalidTrackedPath(
                MerklePathError::LeafIndexOutOfRange {
                    leaf_index: 1,
                    leaf_count: 1
                }
            ))
        ));
    }

    #[test]
    fn test_push_with_paths_validates_all_paths_before_mutation() {
        let mmr = <MerkleMountainRange<TestFr, ZkHasher, 3>>::new();
        let (mmr, valid_path) = mmr
            .push_with_paths(TestFr::from(b"a".as_ref()), &mut [])
            .unwrap();
        let original_root = mmr.frontier_root();
        let original_len = mmr.len();
        let invalid_path = MerklePath::try_new(0, vec![Fr::ZERO]).unwrap();
        let mut paths = vec![valid_path, invalid_path];
        let original_paths = paths.clone();

        assert!(matches!(
            mmr.push_with_paths(TestFr::from(b"b".as_ref()), &mut paths),
            Err(PushWithPathsError::InvalidTrackedPath(
                MerklePathError::InvalidSiblingCount {
                    expected: 2,
                    actual: 1,
                }
            ))
        ));
        assert_eq!(paths, original_paths);
        assert_eq!(mmr.frontier_root(), original_root);
        assert_eq!(mmr.len(), original_len);
    }

    #[test]
    fn test_merkle_path_single_element() {
        const HEIGHT: u8 = 3;
        let mut mmr = <MerkleMountainRange<TestFr, ZkHasher, HEIGHT>>::new();
        let (new_mmr, path) = mmr
            .push_with_paths(TestFr::from(b"only".as_ref()), &mut [])
            .unwrap();
        mmr = new_mmr;
        assert_eq!(path.leaf_index(), 0);
        assert!(path.verify::<ZkHasher>(leaf(b"only"), mmr.frontier_root()));
    }

    #[test]
    fn test_merkle_path_full_tree() {
        const HEIGHT: u8 = 3; // 4 leaves
        let mut mmr = <MerkleMountainRange<TestFr, ZkHasher, HEIGHT>>::new();
        let mut paths: Vec<MerklePath> = Vec::new();
        let elems: &[&[u8]] = &[b"w", b"x", b"y", b"z"];

        for elem in elems {
            let (new_mmr, new_path) = mmr
                .push_with_paths(TestFr::from(*elem), &mut paths)
                .unwrap();
            mmr = new_mmr;
            paths.push(new_path);
        }

        // All paths should produce the same root as frontier_root.
        let frontier = mmr.frontier_root();
        let expected = root(&padded_leaves(elems.iter(), HEIGHT));
        assert_eq!(frontier, expected);
        for (i, path) in paths.iter().enumerate() {
            assert_eq!(path.root::<ZkHasher>(leaf(elems[i])), frontier);
        }

        // Tree is full — next push should fail.
        assert!(
            mmr.push_with_paths(TestFr::from(b"overflow".as_ref()), &mut paths)
                .is_err()
        );
    }

    #[test]
    fn test_push_with_paths_matches_push() {
        const HEIGHT: u8 = 8;
        let mut mmr_a = <MerkleMountainRange<TestFr, ZkHasher, HEIGHT>>::new();
        let mut mmr_b = <MerkleMountainRange<TestFr, ZkHasher, HEIGHT>>::new();

        for i in 0u64..50 {
            let bytes = i.to_le_bytes();
            mmr_a = mmr_a.push(TestFr::from(bytes.as_ref())).unwrap();
            let (new_b, _) = mmr_b
                .push_with_paths(TestFr::from(bytes.as_ref()), &mut [])
                .unwrap();
            mmr_b = new_b;
            assert_eq!(mmr_a.frontier_root(), mmr_b.frontier_root());
        }
    }

    /// Pushing without a path of the pushed element's own keeps the tracked
    /// paths as building it does, and the MMR as it is.
    #[test]
    fn test_push_updating_paths_matches_push_with_paths() {
        const HEIGHT: u8 = 8;
        let mut mmr = <MerkleMountainRange<TestFr, ZkHasher, HEIGHT>>::new();
        let mut with_paths = <MerkleMountainRange<TestFr, ZkHasher, HEIGHT>>::new();
        let (mut paths, mut expected_paths, mut leaves) = (Vec::new(), Vec::new(), Vec::new());

        for i in 0u64..100 {
            let bytes = i.to_le_bytes();
            let (next, new_path) = with_paths
                .push_with_paths(TestFr::from(bytes.as_ref()), &mut expected_paths)
                .unwrap();
            with_paths = next;
            // Every third element is tracked, the rest are pushed without a
            // path of their own.
            if i % 3 == 0 {
                let (next, path) = mmr
                    .push_with_paths(TestFr::from(bytes.as_ref()), &mut paths)
                    .unwrap();
                mmr = next;
                paths.push(path);
                expected_paths.push(new_path);
                leaves.push(leaf(bytes.as_ref()));
            } else {
                mmr = mmr
                    .push_updating_paths(TestFr::from(bytes.as_ref()), &mut paths)
                    .unwrap();
            }

            assert_eq!(mmr.frontier_root(), with_paths.frontier_root());
            assert_eq!(
                paths, expected_paths,
                "paths differ after pushing element {i}"
            );
            for (path, leaf_hash) in paths.iter().zip(&leaves) {
                assert!(path.verify::<ZkHasher>(*leaf_hash, mmr.frontier_root()));
            }
        }
    }

    #[test]
    fn test_settled_paths_refresh_to_push_with_paths() {
        const HEIGHT: u8 = 8;
        let mut full = <MerkleMountainRange<TestFr, ZkHasher, HEIGHT>>::new();
        let mut lazy = <MerkleMountainRange<TestFr, ZkHasher, HEIGHT>>::new();
        let mut full_paths: Vec<MerklePath> = Vec::new();
        let mut lazy_paths: Vec<MerklePath> = Vec::new();

        for i in 0u64..100 {
            let elem = || TestFr::from(i.to_le_bytes().as_ref());

            let (new_full, new_path) = full.push_with_paths(elem(), &mut full_paths).unwrap();
            full = new_full;
            full_paths.push(new_path);

            let (mut settled, mut kept): (Vec<_>, Vec<_>) = lazy_paths
                .into_iter()
                .partition(|path| path.is_settled_by(lazy.len()));
            let (new_lazy, new_path) = lazy.push_with_settled_paths(elem(), &mut settled).unwrap();
            lazy = new_lazy;
            kept.extend(settled);
            kept.push(new_path);
            kept.sort_by_key(MerklePath::leaf_index);
            lazy_paths = kept;

            assert_eq!(full.frontier_root(), lazy.frontier_root());
            for (lazy_path, full_path) in lazy_paths.iter().zip(&full_paths) {
                let mut path = lazy_path.clone();
                lazy.refresh_path(&mut path).unwrap();
                assert_eq!(&path, full_path, "leaf {}", full_path.leaf_index());
            }
        }
    }

    #[test]
    fn test_deserialization_rejects_unsupported_mmr_height() {
        type ValidMmr = MerkleMountainRange<TestFr, ZkHasher, 1>;
        type ZeroHeightMmr = MerkleMountainRange<TestFr, ZkHasher, 0>;
        type OversizedMmr = MerkleMountainRange<TestFr, ZkHasher, { ACCEPTABLE_MAX_HEIGHT + 1 }>;

        let encoded = bincode::serialize(&ValidMmr::new()).unwrap();

        assert!(bincode::deserialize::<ZeroHeightMmr>(&encoded).is_err());
        assert!(bincode::deserialize::<OversizedMmr>(&encoded).is_err());
    }

    #[test]
    fn test_deserialization_checks_peak_heights() {
        type Mmr = MerkleMountainRange<TestFr, ZkHasher, 5>;
        // Peaks listed from the bottom of the stack, the oldest, to its top.
        fn with_peaks(heights: &[u8]) -> Vec<u8> {
            let roots = heights
                .iter()
                .fold(StackSync::new_sync(), |roots, &height| {
                    roots.push(Root {
                        root: Fr::from(u64::from(height)),
                        height,
                    })
                });
            bincode::serialize(&Mmr {
                roots,
                _hash: std::marker::PhantomData,
            })
            .unwrap()
        }

        // 11 leaves: peaks of 8, 2 and 1 leaves.
        let mut mmr = Mmr::new();
        for i in 0..11u8 {
            mmr = mmr.push([i].as_ref().into()).unwrap();
        }
        let decoded: Mmr = bincode::deserialize(&bincode::serialize(&mmr).unwrap()).unwrap();
        assert!(decoded == mmr);
        assert_eq!(decoded.len(), 11);
        assert!(bincode::deserialize::<Mmr>(&with_peaks(&[5, 3, 1])).is_ok());
        assert!(bincode::deserialize::<Mmr>(&with_peaks(&[])).is_ok());

        for heights in [&[0][..], &[6], &[2, 0], &[1, 3], &[2, 2], &[255, 1]] {
            assert!(
                bincode::deserialize::<Mmr>(&with_peaks(heights)).is_err(),
                "peaks of heights {heights:?} were accepted"
            );
        }
    }
}
