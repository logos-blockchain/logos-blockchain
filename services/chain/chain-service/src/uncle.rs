//! The uncle count rule. Whether an entry names a valid uncle is not a rule
//! of block validity.

use lb_core::{block::Uncles, header::Header};

use crate::{Cryptarchia, Error};

#[expect(
    clippy::multiple_inherent_impl,
    reason = "grouping the uncle rules separately from the main impl"
)]
impl Cryptarchia {
    /// Verifies that the block carries at most as many uncles as the era of its
    /// slot allows.
    pub(crate) fn verify_uncle_count(&self, header: &Header, uncles: &Uncles) -> Result<(), Error> {
        let max_uncles = self
            .ledger
            .era_schedule()
            .at_slot(header.slot())
            .parameters
            .consensus_config
            .max_uncles();
        let uncle_count = uncles.len();
        if uncle_count > usize::from(max_uncles) {
            return Err(Error::TooManyUncles {
                count: uncle_count,
                max: max_uncles,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use lb_core::{
        block::{Block, UncleReference},
        header::HeaderId,
        mantle::{
            Note, SignedOps, ledger::verification_mode::StandardMode,
            transactions::states::Preverified,
        },
    };
    use lb_cryptarchia_engine::{Slot, UncleEntry, UncleStatus};
    use lb_groth16::Fr;

    use super::*;
    use crate::tests::{
        GENESIS_ID, chain_with_fork, genesis_cryptarchia_on, ledger_config_with_max_uncles, note,
        schedule, try_build_block, uncle_entry,
    };

    #[test]
    fn accept_block_referencing_a_fork_block() {
        let (mut cryptarchia, _, u1, _, secret_key, note) = chain_with_fork();

        let (b2, _) = try_build_block(
            &cryptarchia,
            cryptarchia.tip(),
            &note,
            secret_key,
            u1.header().slot().strict_add(1.into()),
            Uncles::try_new(vec![uncle_entry(&u1)], 4).unwrap(),
        )
        .unwrap();

        let b2_header_slot = b2.header().slot();
        let b2_header_id = b2.header().id();
        cryptarchia
            .try_apply_block(b2, b2_header_slot)
            .expect("a block referencing a fork block should be applied");
        let entry = UncleEntry {
            id: u1.header().id(),
            slot: u1.header().slot(),
        };
        let uncles = |cryptarchia: &Cryptarchia| {
            cryptarchia
                .consensus
                .branches()
                .get(&b2_header_id)
                .unwrap()
                .uncles()
                .collect::<Vec<_>>()
        };
        // The entry waits for u1, which the tree does not hold yet.
        assert_eq!(uncles(&cryptarchia), [(entry, UncleStatus::Missing)]);

        let u1_slot = u1.header().slot();
        cryptarchia.try_apply_block(u1, u1_slot).unwrap();
        assert_eq!(uncles(&cryptarchia), [(entry, UncleStatus::Valid)]);
    }

    /// Entry validity is not a rule of block validity: a block is applied
    /// whatever its entries name, and its chain is not adopted while they are
    /// not valid.
    #[test]
    fn accept_block_whatever_its_entries_name() {
        let (mut cryptarchia, b1, u1, _, secret_key, note) = chain_with_fork();
        let slot = u1.header().slot().strict_add(1.into());

        let entries = vec![
            // A block the node does not hold.
            UncleReference::new(HeaderId::from([0xee; 32]), Slot::new(1)),
            // A block on the chain the block extends.
            uncle_entry(&b1),
            // A slot that is not that of the block it names.
            UncleReference::new(u1.header().id(), u1.header().slot().strict_add(1.into())),
        ];
        let (b2, _) = try_build_block(
            &cryptarchia,
            cryptarchia.tip(),
            &note,
            secret_key,
            slot,
            Uncles::try_new(entries, 4).unwrap(),
        )
        .unwrap();

        let b2_header_slot = b2.header().slot();
        let b2_header_id = b2.header().id();
        cryptarchia
            .try_apply_block(b2, b2_header_slot)
            .expect("entries do not decide block validity");
        assert!(cryptarchia.has_block(&b2_header_id));
        assert_eq!(cryptarchia.tip(), b1.header().id());
    }

    #[test]
    fn reject_block_with_more_uncles_than_its_era_allows() {
        let (cryptarchia, [x1, x2, x3], secret_key, note) = era_1_fork();

        // Two valid uncles, built under the bound of era 0 rather than of the
        // block's own era, which allows one.
        let (block, _) = try_build_block(
            &cryptarchia,
            x1.header().id(),
            &note,
            secret_key,
            x1.header().slot().strict_add(1.into()),
            Uncles::try_new(vec![uncle_entry(&x2), uncle_entry(&x3)], 2).unwrap(),
        )
        .unwrap();

        let Err(err) = cryptarchia.verify_uncle_count(block.header(), block.uncles()) else {
            panic!("expected the block to be rejected");
        };
        assert!(matches!(err, Error::TooManyUncles { count: 2, max: 1 }));
    }

    #[test]
    fn accept_block_with_as_many_uncles_as_its_era_allows() {
        let (mut cryptarchia, [x1, x2, _], secret_key, note) = era_1_fork();

        let (block, _) = try_build_block(
            &cryptarchia,
            x1.header().id(),
            &note,
            secret_key,
            x1.header().slot().strict_add(1.into()),
            Uncles::try_new(vec![uncle_entry(&x2)], 1).unwrap(),
        )
        .unwrap();

        let block_header_slot = block.header().slot();
        cryptarchia
            .try_apply_block(block, block_header_slot)
            .expect("a block with as many uncles as its era allows should be applied");
    }

    #[test]
    fn accept_earlier_era_block_with_more_uncles_than_a_later_era_allows() {
        let (secret_key, note) = note();
        let mut cryptarchia = genesis_lowering_max_uncles(&note);
        let era_1_start = era_1_first_slot(&cryptarchia);

        // `B1`, `U1` and `U2` extend `G` at the same slot of era 0.
        let [b1, u1, u2] = siblings(
            &cryptarchia,
            GENESIS_ID.into(),
            secret_key,
            &note,
            Slot::new(1),
        );
        let b1_id = b1.header().id();
        let b1_slot = b1.header().slot();
        cryptarchia.try_apply_block(b1, b1_slot).unwrap();

        let (block, _) = try_build_block(
            &cryptarchia,
            b1_id,
            &note,
            secret_key,
            b1_slot.strict_add(1.into()),
            Uncles::try_new(vec![uncle_entry(&u1), uncle_entry(&u2)], 2).unwrap(),
        )
        .unwrap();
        assert!(block.header().slot() < era_1_start, "a block of era 0");

        // Applied once era 1, which allows a single uncle, is in force: the
        // block is held to the limit of its own era.
        cryptarchia
            .try_apply_block(block, era_1_start)
            .expect("a block with as many uncles as its own era allows should be applied");
    }

    /// A chain with only the genesis block, holding `note`, whose era 0 lets a
    /// block carry two uncles and whose era 1, from epoch 1, only one.
    fn genesis_lowering_max_uncles(note: &Note) -> Cryptarchia {
        let security_param = 1.try_into().unwrap();
        genesis_cryptarchia_on(
            *note,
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
        Fr,
        Note,
    ) {
        let (secret_key, note) = note();
        let mut cryptarchia = genesis_lowering_max_uncles(&note);

        let (p, _) = try_build_block(
            &cryptarchia,
            GENESIS_ID.into(),
            &note,
            secret_key,
            era_1_first_slot(&cryptarchia),
            Uncles::empty(),
        )
        .unwrap();
        let p_id = p.header().id();
        let p_slot = p.header().slot();
        cryptarchia.try_apply_block(p, p_slot).unwrap();

        let [x1, x2, x3] = siblings(
            &cryptarchia,
            p_id,
            secret_key,
            &note,
            p_slot.strict_add(1.into()),
        );
        let x1_slot = x1.header().slot();
        cryptarchia.try_apply_block(x1.clone(), x1_slot).unwrap();

        (cryptarchia, [x1, x2, x3], secret_key, note)
    }

    /// `N` blocks extending `parent`, each at the first slot from `start_slot`
    /// that the key wins, so all at the same slot: they differ only in their
    /// (randomly generated) reward commitments. `parent` must be the tip, since
    /// blocks are built against its state.
    fn siblings<const N: usize>(
        cryptarchia: &Cryptarchia,
        parent: HeaderId,
        secret_key: Fr,
        note: &Note,
        start_slot: Slot,
    ) -> [Block<SignedOps<Preverified, StandardMode>>; N] {
        core::array::from_fn(|_| {
            try_build_block(
                cryptarchia,
                parent,
                note,
                secret_key,
                start_slot,
                Uncles::empty(),
            )
            .expect("the key wins a slot")
            .0
        })
    }
}
