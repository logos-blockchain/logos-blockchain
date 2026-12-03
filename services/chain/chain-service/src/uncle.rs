//! The uncle validity rules

use std::collections::HashSet;

use lb_core::{
    block::{HeaderError, SignedHeader, UncleHeaders},
    header::{Header, HeaderId},
    proofs::leader_proof::LeaderProof as _,
};
use lb_cryptarchia_engine::Branch;

use crate::{Cryptarchia, Error};

#[expect(
    clippy::multiple_inherent_impl,
    reason = "grouping the uncle validity rules separately from the main impl"
)]
impl Cryptarchia {
    /// Verifies that the block carries at most as many uncles as the era of its
    /// slot allows.
    fn verify_uncle_count(
        &self,
        header: &Header,
        uncle_headers: &UncleHeaders,
    ) -> Result<(), Error> {
        let max_uncles = self
            .ledger
            .era_schedule()
            .at_slot(header.slot())
            .parameters
            .consensus_config
            .max_uncles();
        let uncle_count = uncle_headers.len();
        if uncle_count > usize::from(max_uncles) {
            return Err(Error::TooManyUncles {
                count: uncle_count,
                max: max_uncles,
            });
        }
        Ok(())
    }
}

/// Uncle headers that passed the uncle validity rules that need no ledger
/// state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatelessVerifiedUncleHeaders(UncleHeaders);

impl StatelessVerifiedUncleHeaders {
    /// Checks the uncles carried by the block of `header` against the block
    /// tree of `cryptarchia`.
    ///
    /// # Rules
    /// - The block carries at most as many uncles as the era of its slot
    ///   allows.
    /// - Each uncle's slot must be older than the block's slot.
    /// - Each uncle must be of the era of the block.
    /// - Each uncle must not be on the chain that the block extends.
    /// - Each uncle's parent must be on the chain the block extends, within the
    ///   uncle reference window.
    /// - Each uncle's header signature must be valid.
    pub(crate) fn new(
        header: &Header,
        uncle_headers: UncleHeaders,
        cryptarchia: &Cryptarchia,
    ) -> Result<Self, Error> {
        if uncle_headers.is_empty() {
            return Ok(Self(uncle_headers));
        }

        cryptarchia.verify_uncle_count(header, &uncle_headers)?;

        let slot = header.slot();
        let parent = cryptarchia
            .consensus
            .branches()
            .get(&header.parent())
            .ok_or_else(|| Error::ParentMissing {
                parent: header.parent(),
                info: Box::new(cryptarchia.info()),
            })?;

        // Each uncle's slot must be older than the block's slot, and of the
        // block's era, which starts at its first slot.
        let era = cryptarchia.ledger.era_schedule().at_slot(slot);
        for uncle in uncle_headers.iter() {
            let uncle_slot = uncle.header().slot();
            if uncle_slot >= slot {
                return Err(Error::InvalidUncle {
                    uncle: uncle.header().id(),
                    reason: UncleError::NotStrictlyOlder,
                });
            }
            if uncle_slot < era.first_slot {
                return Err(Error::InvalidUncle {
                    uncle: uncle.header().id(),
                    reason: UncleError::OtherEra,
                });
            }
        }

        // Each uncle's parent must be on the chain the block extends, within
        // the uncle reference window of the block's era.
        let uncle_reference_window = era
            .parameters
            .consensus_config
            .uncle_reference_window_in_slot();
        let window_start = slot.into_inner().saturating_sub(uncle_reference_window);
        cryptarchia.verify_uncles_ancestry(&uncle_headers, parent, window_start)?;

        // Each uncle's header (including its signature) must be valid.
        for uncle in uncle_headers.iter() {
            let parent = cryptarchia
                .consensus
                .branches()
                .get(&uncle.header().parent())
                .ok_or_else(|| Error::InvalidUncle {
                    uncle: uncle.header().id(),
                    reason: UncleError::ParentNotOnChain,
                })?;
            uncle
                .verify_statelessly(parent.slot())
                .map_err(|error| Error::InvalidUncle {
                    uncle: uncle.header().id(),
                    reason: UncleError::InvalidHeader(error),
                })?;
        }

        Ok(Self(uncle_headers))
    }

    /// The blocks whose ledger states [`Self::verify`] reads.
    pub(crate) fn required_ledger_states(&self) -> impl Iterator<Item = HeaderId> {
        self.0.parents()
    }

    /// Verifies the proof of leadership of every uncle against the ledger of
    /// `cryptarchia`.
    pub(crate) fn verify(self, cryptarchia: &Cryptarchia) -> Result<VerifiedUncleHeaders, Error> {
        for uncle in self.0.iter() {
            cryptarchia
                .verify_uncle_pol(uncle)
                .map_err(|reason| Error::InvalidUncle {
                    uncle: uncle.header().id(),
                    reason,
                })?;
        }
        Ok(VerifiedUncleHeaders(self.0))
    }
}

/// Uncle headers that passed every uncle validity rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedUncleHeaders(UncleHeaders);

impl VerifiedUncleHeaders {
    pub(crate) const fn as_uncle_headers(&self) -> &UncleHeaders {
        &self.0
    }

    pub(crate) fn into_uncle_headers(self) -> UncleHeaders {
        self.0
    }
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "grouping the uncle validity rules separately from the main impl"
)]
impl Cryptarchia {
    /// Verifies the following rules:
    /// - Each uncle must not be on the chain that the block extends.
    /// - Each uncle's parent must be on the chain the block extends, within the
    ///   uncle reference window.
    fn verify_uncles_ancestry(
        &self,
        uncle_headers: &UncleHeaders,
        parent: &Branch<HeaderId>,
        window_start: u64,
    ) -> Result<(), Error> {
        let uncles: HashSet<_> = uncle_headers.ids().collect();
        let uncle_parents: HashSet<_> = uncle_headers.parents().collect();

        // Walk back the chain from the block's parent to the window boundary,
        // collecting the uncle parents that are found during the walk-back.
        let mut found_uncle_parents = HashSet::new();
        let mut current = Some(parent);
        while let Some(block) = current {
            if block.slot().into_inner() < window_start {
                break;
            }
            if uncles.contains(&block.id()) {
                return Err(Error::InvalidUncle {
                    uncle: block.id(),
                    reason: UncleError::OnChain,
                });
            }
            if uncle_parents.contains(&block.id()) {
                found_uncle_parents.insert(block.id());
            }
            if block.parent() == block.id() {
                break; // Reached the oldest block in the tree.
            }
            current = self.consensus.branches().get(&block.parent());
        }

        // Return an error if any uncle's parent was not found during the
        // walk-back.
        for uncle in uncle_headers.iter() {
            if !found_uncle_parents.contains(&uncle.header().parent()) {
                return Err(Error::InvalidUncle {
                    uncle: uncle.header().id(),
                    reason: UncleError::ParentNotOnChain,
                });
            }
        }
        Ok(())
    }

    /// Verifies the leadership proof carried by an uncle.
    fn verify_uncle_pol(&self, uncle: &SignedHeader) -> Result<(), UncleError> {
        // The proof of leadership must verify against the ledger state of the
        // uncle's parent, which must exist since the parent is on the chain.
        let public_inputs = self
            .ledger
            .leader_public(uncle.header().parent(), uncle.header().slot())
            .map_err(|_| UncleError::InvalidProof)?;
        uncle
            .header()
            .leader_proof()
            .verify(&public_inputs)
            .then_some(())
            .ok_or(UncleError::InvalidProof)
    }
}

/// Why an uncle carried by a block fails the uncle validity rules,
/// making the block itself invalid.
#[derive(Debug, thiserror::Error)]
pub enum UncleError {
    #[error("not strictly older than the block")]
    NotStrictlyOlder,
    #[error("of another era than the block")]
    OtherEra,
    #[error("parent not on the chain that the block is extending, within the window")]
    ParentNotOnChain,
    #[error("on the chain that the block is extending")]
    OnChain,
    #[error("invalid uncle header")]
    InvalidHeader(#[from] HeaderError),
    #[error("invalid proof of leadership")]
    InvalidProof,
}

#[cfg(test)]
mod tests {
    use lb_core::{
        block::{Block, BlockTransactions},
        header::ContentId,
        mantle::{
            SignedOps, Utxo, ledger::verification_mode::StandardMode,
            transactions::states::Preverified,
        },
        proofs::leader_proof::Groth16LeaderProof,
    };
    use lb_cryptarchia_engine::{Slot, UncleSlots};
    use lb_key_management_system_keys::keys::{Ed25519Key, ZkKey};
    use rand::thread_rng;

    use super::*;
    use crate::tests::{
        GENESIS_ID, chain_with_fork, chain_with_fork_on, genesis_cryptarchia_on, ledger_config,
        ledger_config_with_max_uncles, ledger_config_with_uncle_reference_window, schedule,
        signed_header, single_era, try_build_block, utxo,
    };

    #[test]
    fn test_accept_valid_uncle() {
        let (mut cryptarchia, _, u1, _, zk_key, utxo) = chain_with_fork();

        let (b2, _) = try_build_block(
            &cryptarchia,
            cryptarchia.tip(),
            utxo,
            &zk_key,
            u1.header().slot().strict_add(1.into()),
            UncleHeaders::try_new(vec![signed_header(&u1)], 4).unwrap(),
        )
        .unwrap();

        let b2_header_slot = b2.header().slot();
        let b2_header_id = b2.header().id();
        cryptarchia
            .try_apply_block(b2, b2_header_slot)
            .expect("a block referencing a valid uncle should be applied");
        assert_eq!(
            cryptarchia
                .consensus
                .branches()
                .get(&b2_header_id)
                .unwrap()
                .uncle_slots(),
            &UncleSlots::try_new(vec![u1.header().slot()], 4).unwrap()
        );
    }

    #[test]
    fn zero_window_rejects_any_uncle() {
        // `W = 0` disables uncle references.
        let (cryptarchia, _, u1, _, zk_key, utxo) = chain_with_fork_on(single_era(
            ledger_config_with_uncle_reference_window(3.try_into().unwrap(), 0),
        ));

        let (block, _) = try_build_block(
            &cryptarchia,
            cryptarchia.tip(),
            utxo,
            &zk_key,
            u1.header().slot().strict_add(1.into()),
            UncleHeaders::try_new(vec![signed_header(&u1)], 4).unwrap(),
        )
        .unwrap();

        let Err(err) = StatelessVerifiedUncleHeaders::new(
            block.header(),
            block.uncle_headers().clone(),
            &cryptarchia,
        ) else {
            panic!("expected the block to be rejected");
        };
        assert!(matches!(
            err,
            Error::InvalidUncle {
                reason: UncleError::ParentNotOnChain,
                ..
            }
        ));
    }

    #[test]
    fn zero_window_accepts_block_without_uncles() {
        let (mut cryptarchia, _, u1, _, zk_key, utxo) = chain_with_fork_on(single_era(
            ledger_config_with_uncle_reference_window(3.try_into().unwrap(), 0),
        ));

        let (block, _) = try_build_block(
            &cryptarchia,
            cryptarchia.tip(),
            utxo,
            &zk_key,
            u1.header().slot().strict_add(1.into()),
            UncleHeaders::empty(),
        )
        .unwrap();

        let block_header_slot = block.header().slot();
        let block_id = block.header().id();
        cryptarchia
            .try_apply_block(block, block_header_slot)
            .expect("a block without uncles should be applied");
        assert_eq!(cryptarchia.tip(), block_id);
    }

    #[test]
    fn test_reject_uncle_not_strictly_older() {
        let (cryptarchia, _, u1, u1_key, ..) = chain_with_fork();

        // The block is at the same slot as the uncle it references.
        let block = craft_block_with_uncles(
            cryptarchia.tip(),
            u1.header().slot(),
            UncleHeaders::try_new(vec![signed_header(&u1)], 4).unwrap(),
            u1.header().leader_proof(),
            &u1_key,
        );

        let Err(err) = StatelessVerifiedUncleHeaders::new(
            block.header(),
            block.uncle_headers().clone(),
            &cryptarchia,
        ) else {
            panic!("expected the block to be rejected");
        };
        assert!(matches!(
            err,
            Error::InvalidUncle {
                reason: UncleError::NotStrictlyOlder,
                ..
            }
        ));
    }

    #[test]
    fn reject_uncle_of_another_era() {
        // With k=1, an epoch lasts 100 slots and the uncle window 120. Era 1
        // starts at epoch 1, at slot 100: a block at slot 101 has `U1` (slot 1)
        // within its window, through `U1`'s parent `G` (slot 0), but `U1` is of
        // era 0.
        let config = ledger_config(1.try_into().unwrap());
        let (cryptarchia, _, u1, u1_key, ..) =
            chain_with_fork_on(schedule(config.clone(), [(1, config)]));

        let block = craft_block_with_uncles(
            cryptarchia.tip(),
            Slot::new(101),
            UncleHeaders::try_new(vec![signed_header(&u1)], 4).unwrap(),
            u1.header().leader_proof(),
            &u1_key,
        );

        let Err(err) = StatelessVerifiedUncleHeaders::new(
            block.header(),
            block.uncle_headers().clone(),
            &cryptarchia,
        ) else {
            panic!("expected the block to be rejected");
        };
        assert!(matches!(
            err,
            Error::InvalidUncle {
                reason: UncleError::OtherEra,
                ..
            }
        ));
    }

    #[test]
    fn test_reject_uncle_whose_parent_is_outside_window() {
        let (cryptarchia, _, u1, u1_key, ..) = chain_with_fork();

        // The block is more than `uncle_reference_window` slots after the
        // uncle's parent, which puts the uncle's parent outside the
        // window.
        let uncle_reference_window = cryptarchia
            .ledger
            .era_schedule()
            .genesis()
            .parameters
            .consensus_config
            .uncle_reference_window_in_slot();
        let block = craft_block_with_uncles(
            cryptarchia.tip(),
            u1.header()
                .slot()
                .strict_add((uncle_reference_window + 1).into()),
            UncleHeaders::try_new(vec![signed_header(&u1)], 4).unwrap(),
            u1.header().leader_proof(),
            &u1_key,
        );

        let Err(err) = StatelessVerifiedUncleHeaders::new(
            block.header(),
            block.uncle_headers().clone(),
            &cryptarchia,
        ) else {
            panic!("expected the block to be rejected");
        };
        assert!(matches!(
            err,
            Error::InvalidUncle {
                reason: UncleError::ParentNotOnChain,
                ..
            }
        ));
    }

    #[test]
    fn test_reject_uncle_on_the_chain() {
        let (cryptarchia, b1, u1, u1_key, ..) = chain_with_fork();

        // The block references its own parent `B1` as an uncle.
        let block = craft_block_with_uncles(
            cryptarchia.tip(),
            b1.header().slot().strict_add(1.into()),
            UncleHeaders::try_new(vec![signed_header(&b1)], 4).unwrap(),
            u1.header().leader_proof(),
            &u1_key,
        );

        let Err(err) = StatelessVerifiedUncleHeaders::new(
            block.header(),
            block.uncle_headers().clone(),
            &cryptarchia,
        ) else {
            panic!("expected the block to be rejected");
        };
        assert!(matches!(
            err,
            Error::InvalidUncle {
                reason: UncleError::OnChain,
                ..
            }
        ));
    }

    #[test]
    fn reject_uncle_whose_parent_is_not_on_the_chain() {
        let (cryptarchia, _, u1, u1_key, ..) = chain_with_fork();

        // An uncle whose parent is unknown to the chain.
        let header = Header::new(
            HeaderId::from([9u8; 32]),
            ContentId::from([0u8; 32]),
            u1.header().slot(),
            u1.header().leader_proof().clone(),
        );
        let signature = header.sign(&u1_key).unwrap();
        let block = craft_block_with_uncles(
            cryptarchia.tip(),
            u1.header().slot().strict_add(1.into()),
            UncleHeaders::try_new(vec![SignedHeader::new(header, signature)], 4).unwrap(),
            u1.header().leader_proof(),
            &u1_key,
        );

        let Err(err) = StatelessVerifiedUncleHeaders::new(
            block.header(),
            block.uncle_headers().clone(),
            &cryptarchia,
        ) else {
            panic!("expected the block to be rejected");
        };
        assert!(matches!(
            err,
            Error::InvalidUncle {
                reason: UncleError::ParentNotOnChain,
                ..
            }
        ));
    }

    #[test]
    fn reject_uncle_not_newer_than_its_parent() {
        let (cryptarchia, b1, u1, u1_key, ..) = chain_with_fork();

        // The uncle extends `B1` at the slot of `B1`.
        let header = Header::new(
            b1.header().id(),
            ContentId::from([0u8; 32]),
            b1.header().slot(),
            u1.header().leader_proof().clone(),
        );
        let signature = header.sign(&u1_key).unwrap();
        let block = craft_block_with_uncles(
            cryptarchia.tip(),
            b1.header().slot().strict_add(1.into()),
            UncleHeaders::try_new(vec![SignedHeader::new(header, signature)], 4).unwrap(),
            u1.header().leader_proof(),
            &u1_key,
        );

        let Err(err) = StatelessVerifiedUncleHeaders::new(
            block.header(),
            block.uncle_headers().clone(),
            &cryptarchia,
        ) else {
            panic!("expected the block to be rejected");
        };
        assert!(matches!(
            err,
            Error::InvalidUncle {
                reason: UncleError::InvalidHeader(HeaderError::SlotNotAfterParent),
                ..
            }
        ));
    }

    #[test]
    fn reject_uncle_with_invalid_signature() {
        let (cryptarchia, _, u1, u1_key, ..) = chain_with_fork();

        // The uncle's header is intact, but signed by a key that is not its
        // leader.
        let signature = u1
            .header()
            .sign(&Ed25519Key::generate(&mut thread_rng()))
            .unwrap();
        let block = craft_block_with_uncles(
            cryptarchia.tip(),
            u1.header().slot().strict_add(1.into()),
            UncleHeaders::try_new(vec![SignedHeader::new(u1.header().clone(), signature)], 4)
                .unwrap(),
            u1.header().leader_proof(),
            &u1_key,
        );

        let Err(err) = StatelessVerifiedUncleHeaders::new(
            block.header(),
            block.uncle_headers().clone(),
            &cryptarchia,
        ) else {
            panic!("expected the block to be rejected");
        };
        assert!(matches!(
            err,
            Error::InvalidUncle {
                reason: UncleError::InvalidHeader(HeaderError::Signature),
                ..
            }
        ));
    }

    #[test]
    fn reject_uncle_with_invalid_pol() {
        let (cryptarchia, _, u1, u1_key, ..) = chain_with_fork();

        // The uncle carries `U1`'s proof at a different slot, against which
        // the proof was not proven. The signature itself is valid.
        let wrong_uncle_slot = u1.header().slot().strict_add(1.into());
        let header = Header::new(
            HeaderId::from([0u8; 32]),
            ContentId::from([0u8; 32]),
            wrong_uncle_slot,
            u1.header().leader_proof().clone(),
        );
        let signature = header.sign(&u1_key).unwrap();
        let block = craft_block_with_uncles(
            cryptarchia.tip(),
            u1.header().slot().strict_add(2.into()),
            UncleHeaders::try_new(vec![SignedHeader::new(header, signature)], 4).unwrap(),
            u1.header().leader_proof(),
            &u1_key,
        );

        let uncle_headers = StatelessVerifiedUncleHeaders::new(
            block.header(),
            block.uncle_headers().clone(),
            &cryptarchia,
        )
        .expect("the uncle should pass the rules that need no ledger state");
        let Err(err) = uncle_headers.verify(&cryptarchia) else {
            panic!("expected the block to be rejected");
        };
        assert!(matches!(
            err,
            Error::InvalidUncle {
                reason: UncleError::InvalidProof,
                ..
            }
        ));
    }

    #[test]
    fn reject_block_with_more_uncles_than_its_era_allows() {
        let (cryptarchia, [x1, x2, x3], zk_key, utxo) = era_1_fork();

        // Two valid uncles, built under the bound of era 0 rather than of the
        // block's own era, which allows one.
        let (block, _) = try_build_block(
            &cryptarchia,
            x1.header().id(),
            utxo,
            &zk_key,
            x1.header().slot().strict_add(1.into()),
            UncleHeaders::try_new(vec![signed_header(&x2), signed_header(&x3)], 2).unwrap(),
        )
        .unwrap();

        let Err(err) = StatelessVerifiedUncleHeaders::new(
            block.header(),
            block.uncle_headers().clone(),
            &cryptarchia,
        ) else {
            panic!("expected the block to be rejected");
        };
        assert!(matches!(err, Error::TooManyUncles { count: 2, max: 1 }));
    }

    #[test]
    fn accept_block_with_as_many_uncles_as_its_era_allows() {
        let (mut cryptarchia, [x1, x2, _], zk_key, utxo) = era_1_fork();

        let (block, _) = try_build_block(
            &cryptarchia,
            x1.header().id(),
            utxo,
            &zk_key,
            x1.header().slot().strict_add(1.into()),
            UncleHeaders::try_new(vec![signed_header(&x2)], 1).unwrap(),
        )
        .unwrap();

        let block_header_slot = block.header().slot();
        cryptarchia
            .try_apply_block(block, block_header_slot)
            .expect("a block with as many uncles as its era allows should be applied");
    }

    #[test]
    fn accept_earlier_era_block_with_more_uncles_than_a_later_era_allows() {
        let (zk_key, utxo) = utxo();
        let mut cryptarchia = genesis_lowering_max_uncles(utxo);
        let era_1_start = era_1_first_slot(&cryptarchia);

        // `B1`, `U1` and `U2` extend `G` at the same slot of era 0.
        let [b1, u1, u2] = siblings(&cryptarchia, GENESIS_ID.into(), &zk_key, utxo, Slot::new(1));
        let b1_id = b1.header().id();
        let b1_slot = b1.header().slot();
        cryptarchia.try_apply_block(b1, b1_slot).unwrap();

        let (block, _) = try_build_block(
            &cryptarchia,
            b1_id,
            utxo,
            &zk_key,
            b1_slot.strict_add(1.into()),
            UncleHeaders::try_new(vec![signed_header(&u1), signed_header(&u2)], 2).unwrap(),
        )
        .unwrap();
        assert!(block.header().slot() < era_1_start, "a block of era 0");

        // Applied once era 1, which allows a single uncle, is in force: the
        // block is held to the limit of its own era.
        cryptarchia
            .try_apply_block(block, era_1_start)
            .expect("a block with as many uncles as its own era allows should be applied");
    }

    /// A chain with only the genesis block, holding `utxo`, whose era 0 lets a
    /// block carry two uncles and whose era 1, from epoch 1, only one.
    fn genesis_lowering_max_uncles(utxo: Utxo) -> Cryptarchia {
        let security_param = 1.try_into().unwrap();
        genesis_cryptarchia_on(
            utxo,
            schedule(
                ledger_config_with_max_uncles(security_param, 2),
                [(1, ledger_config_with_max_uncles(security_param, 1))],
            ),
        )
    }

    fn era_1_first_slot(cryptarchia: &Cryptarchia) -> Slot {
        cryptarchia
            .ledger
            .era_schedule()
            .iter()
            .nth(1)
            .expect("the schedule has an era 1")
            .first_slot
    }

    /// Under [`genesis_lowering_max_uncles`], the chain `G --- P --- X1` with
    /// `P` and `X1` of era 1, and `X2` and `X3` also extending `P` at the slot
    /// of `X1`: two valid uncles of era 1 for a block extending `X1`. They
    /// extend `P` rather than `G` so that their parent stays within that
    /// block's uncle reference window.
    #[expect(clippy::type_complexity, reason = "a test helper")]
    fn era_1_fork() -> (
        Cryptarchia,
        [Block<SignedOps<Preverified, StandardMode>>; 3],
        ZkKey,
        Utxo,
    ) {
        let (zk_key, utxo) = utxo();
        let mut cryptarchia = genesis_lowering_max_uncles(utxo);

        let (p, _) = try_build_block(
            &cryptarchia,
            GENESIS_ID.into(),
            utxo,
            &zk_key,
            era_1_first_slot(&cryptarchia),
            UncleHeaders::empty(),
        )
        .unwrap();
        let p_id = p.header().id();
        let p_slot = p.header().slot();
        cryptarchia.try_apply_block(p, p_slot).unwrap();

        let [x1, x2, x3] = siblings(
            &cryptarchia,
            p_id,
            &zk_key,
            utxo,
            p_slot.strict_add(1.into()),
        );
        let x1_slot = x1.header().slot();
        cryptarchia.try_apply_block(x1.clone(), x1_slot).unwrap();

        (cryptarchia, [x1, x2, x3], zk_key, utxo)
    }

    /// `N` blocks extending `parent`, each at the first slot from `start_slot`
    /// that the key wins, so all at the same slot: they differ only in their
    /// (randomly generated) block leaders. `parent` must be the tip, since
    /// blocks are built against its state.
    fn siblings<const N: usize>(
        cryptarchia: &Cryptarchia,
        parent: HeaderId,
        zk_key: &ZkKey,
        utxo: Utxo,
        start_slot: Slot,
    ) -> [Block<SignedOps<Preverified, StandardMode>>; N] {
        core::array::from_fn(|_| {
            try_build_block(
                cryptarchia,
                parent,
                utxo,
                zk_key,
                start_slot,
                UncleHeaders::empty(),
            )
            .expect("the key wins a slot")
            .0
        })
    }

    /// Crafts a block carrying the uncles, without a winning `PoL` for `slot`,
    /// which is fine because the tests check the uncle rules alone.
    fn craft_block_with_uncles(
        parent: HeaderId,
        slot: Slot,
        uncle_headers: UncleHeaders,
        proof: &Groth16LeaderProof,
        key: &Ed25519Key,
    ) -> Block<SignedOps<Preverified, StandardMode>> {
        Block::create(
            parent,
            slot,
            uncle_headers,
            proof.clone(),
            BlockTransactions::empty(),
            u32::MAX,
            key,
        )
        .unwrap()
    }
}
