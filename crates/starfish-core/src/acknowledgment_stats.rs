// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Which pending acknowledgments, and whether its own transactions, a
//! StarfishSpeed leader block carries.
//!
//! Our leader block at round `t` commits optimistically only if 2f+1
//! certifying blocks at round `t + 2` each reference strong votes from 2f+1
//! round-`t + 1` voters. A voter strong-votes only if it already holds the
//! transactions of our block and of every block we acknowledge; otherwise it
//! blames the authors it lacks. Its vote counts only if the next round's
//! blocks reference it, which they do when its block reaches them within a
//! round.
//!
//! So the leader block keeps its own transactions and each acknowledgment only
//! while the voters expected to hold everything kept still weigh a quorum. A
//! voter weighs its stake times how often our own blocks referenced its
//! previous-round block, and is expected to hold a block if it acknowledged
//! that author's recent blocks soon enough nearly every time; our own block
//! counts as one more block of ours at depth 1. Both counts come from the
//! blocks this node accepts. What is left out goes into our next block, which
//! is not a leader block and carries everything.

use std::collections::BTreeSet;

use crate::{
    committee::Committee,
    types::{AuthorityIndex, AuthoritySet, BlockReference, RoundNumber, VerifiedBlock},
};

/// Acknowledgment depths counted separately; deeper ones share the last
/// bucket.
const ACK_DEPTH_BUCKETS: usize = 12;
/// Rounds between halvings of the statistics.
const ACK_STATS_HALVING_ROUNDS: RoundNumber = 400;
/// Below this many samples a voter counts as on time.
const ACK_STATS_MIN_SAMPLES: u32 = 8;
/// Share of samples, in percent, that must be on time.
const ACK_STATS_ON_TIME_PERCENT: u32 = 95;

/// What our leader block leaves out for our next block.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Deferred {
    /// Pending acknowledgments left out; they stay pending.
    pub(crate) acknowledgments: BTreeSet<BlockReference>,
    /// Whether our own transactions are left out.
    pub(crate) own_transactions: bool,
}

/// How soon each voter acknowledges each author's blocks, and how often our
/// blocks reference each voter's block of the previous round.
pub(crate) struct AcknowledgmentStats {
    own_authority: AuthorityIndex,
    /// Per voter and author: how many of the voter's acknowledgments of the
    /// author's blocks came `i + 1` rounds after the block, in bucket `i`.
    depth_counts: Vec<Vec<[u16; ACK_DEPTH_BUCKETS]>>,
    /// Per voter: our blocks that referenced its block of the previous round.
    referenced: Vec<u16>,
    /// Our blocks counted in `referenced`.
    own_blocks: u16,
    halved_at_round: RoundNumber,
}

impl AcknowledgmentStats {
    pub(crate) fn new(own_authority: AuthorityIndex, committee_size: usize) -> Self {
        Self {
            own_authority,
            depth_counts: vec![vec![[0; ACK_DEPTH_BUCKETS]; committee_size]; committee_size],
            referenced: vec![0; committee_size],
            own_blocks: 0,
            halved_at_round: 0,
        }
    }

    /// Halves every count once per `ACK_STATS_HALVING_ROUNDS` rounds.
    pub(crate) fn halve_if_due(&mut self, round: RoundNumber) {
        if round < self.halved_at_round + ACK_STATS_HALVING_ROUNDS {
            return;
        }
        self.depth_counts
            .iter_mut()
            .flatten()
            .flatten()
            .chain(&mut self.referenced)
            .for_each(|count| *count /= 2);
        self.own_blocks /= 2;
        self.halved_at_round = round;
    }

    /// Counts an accepted `block`: our own block for the voters it
    /// references, another voter's block for how soon it acknowledges each
    /// author. Other authors' leader blocks choose their acknowledgments, so
    /// they add no samples.
    pub(crate) fn record_block(&mut self, committee: &Committee, block: &VerifiedBlock) {
        let voter = block.authority();
        let round = block.round();
        if voter == self.own_authority {
            self.own_blocks = self.own_blocks.saturating_add(1);
            for reference in block.block_references() {
                if reference.round + 1 == round {
                    let count = &mut self.referenced[reference.authority as usize];
                    *count = count.saturating_add(1);
                }
            }
            return;
        }
        // A block after a skipped round acknowledges some refs later than
        // their data arrived.
        let follows_previous_round = block
            .block_references()
            .first()
            .is_some_and(|own_previous| own_previous.round + 1 == round);
        if committee.elect_leader(round) == voter || !follows_previous_round {
            return;
        }
        for ack in block
            .acknowledgments()
            .iter()
            .filter(|ack| ack.authority != voter)
        {
            let depth = round
                .saturating_sub(ack.round)
                .clamp(1, ACK_DEPTH_BUCKETS as RoundNumber);
            let count =
                &mut self.depth_counts[voter as usize][ack.authority as usize][depth as usize - 1];
            *count = count.saturating_add(1);
        }
    }

    /// Whether at least `ACK_STATS_ON_TIME_PERCENT` of `voter`'s
    /// acknowledgments of `author`'s blocks came within `depth` rounds, or
    /// there are fewer than `ACK_STATS_MIN_SAMPLES` of them. Samples in the
    /// last bucket count against it at every depth.
    fn acknowledges_within(
        &self,
        voter: AuthorityIndex,
        author: AuthorityIndex,
        depth: RoundNumber,
    ) -> bool {
        let counts = &self.depth_counts[voter as usize][author as usize];
        let total: u32 = counts.iter().map(|&count| u32::from(count)).sum();
        // The last bucket has no upper depth, so age alone must not make its
        // samples count as on time.
        let within: u32 = counts
            .iter()
            .take((depth as usize).min(ACK_DEPTH_BUCKETS - 1))
            .map(|&count| u32::from(count))
            .sum();
        total < ACK_STATS_MIN_SAMPLES || within * 100 >= total * ACK_STATS_ON_TIME_PERCENT
    }

    /// Per voter, its stake times the number of our blocks that referenced its
    /// block of the previous round, and the weight of a quorum of stake in the
    /// same units. With too few samples every voter counts as referenced.
    fn voter_weights(&self, committee: &Committee) -> (Vec<u64>, u64) {
        let own_blocks = u64::from(self.own_blocks).max(1);
        let few_samples = u32::from(self.own_blocks) < ACK_STATS_MIN_SAMPLES;
        let weights = committee
            .authorities()
            .map(|voter| {
                let referenced = if few_samples || voter == self.own_authority {
                    own_blocks
                } else {
                    u64::from(self.referenced[voter as usize])
                };
                committee.get_stake(voter).unwrap_or_default() * referenced
            })
            .collect();
        (weights, committee.quorum_threshold() * own_blocks)
    }

    /// What our leader block at `clock_round` leaves out of `pending` and,
    /// if it has any, of its own transactions: as little as possible, while
    /// the voters expected to hold everything it keeps still weigh a quorum.
    pub(crate) fn to_defer(
        &self,
        committee: &Committee,
        clock_round: RoundNumber,
        own_transactions: bool,
        pending: &[BlockReference],
    ) -> Deferred {
        let (weights, quorum) = self.voter_weights(committee);
        let weight_of = |voters: &AuthoritySet| -> u64 {
            voters.present().map(|voter| weights[voter as usize]).sum()
        };
        let holders = |holds: &dyn Fn(AuthorityIndex) -> bool| {
            let mut holders = AuthoritySet::default();
            for voter in committee.authorities() {
                if voter == self.own_authority || holds(voter) {
                    holders.insert(voter);
                }
            }
            holders
        };
        let mut voters = holders(&|_| true);
        let total = weight_of(&voters);
        let mut deferred = Deferred::default();
        // Each of our blocks references a quorum of the previous round, so
        // this fails only just after the counts are halved.
        if total < quorum {
            return deferred;
        }
        // `None` stands for our own transactions: voters at `clock_round + 1`
        // need them at depth 1.
        let own = own_transactions.then(|| {
            let holders = holders(&|voter| self.acknowledges_within(voter, self.own_authority, 1));
            (total - weight_of(&holders), None, holders)
        });
        let mut candidates: Vec<(u64, Option<BlockReference>, AuthoritySet)> = pending
            .iter()
            .map(|ack| {
                let depth = (clock_round + 1).saturating_sub(ack.round);
                let holders = holders(&|voter| {
                    voter == ack.authority || self.acknowledges_within(voter, ack.authority, depth)
                });
                (total - weight_of(&holders), Some(*ack), holders)
            })
            .chain(own)
            .collect();
        // What the least weight would lack is kept first; among equals our own
        // transactions, then refs by digest, so no author is always the one
        // left out.
        candidates.sort_unstable_by_key(|(lost, ack, _)| {
            (*lost, ack.map(|ack| (ack.round, ack.digest, ack.authority)))
        });
        for (_, ack, holders) in candidates {
            let kept = voters.intersection(&holders);
            if weight_of(&kept) >= quorum {
                voters = kept;
            } else if let Some(ack) = ack {
                deferred.acknowledgments.insert(ack);
            } else {
                deferred.own_transactions = true;
            }
        }
        deferred
    }

    /// Replaces the samples of `voter` acknowledging `author` with
    /// `ACK_STATS_MIN_SAMPLES` samples at `depth`.
    #[cfg(test)]
    pub(crate) fn set_acknowledgment_depth(
        &mut self,
        voter: AuthorityIndex,
        author: AuthorityIndex,
        depth: RoundNumber,
    ) {
        let mut counts = [0; ACK_DEPTH_BUCKETS];
        counts[depth as usize - 1] = ACK_STATS_MIN_SAMPLES as u16;
        self.depth_counts[voter as usize][author as usize] = counts;
    }

    /// Number of samples of `voter` acknowledging `author`.
    #[cfg(test)]
    pub(crate) fn samples(&self, voter: AuthorityIndex, author: AuthorityIndex) -> u32 {
        self.depth_counts[voter as usize][author as usize]
            .iter()
            .map(|&count| u32::from(count))
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::{block_authentication::BlockAuthentication, types::Stake};

    /// Our authority in every test.
    const OWN: AuthorityIndex = 0;

    fn committee() -> Arc<Committee> {
        Committee::new_test(vec![1; 4])
    }

    /// 1000-stake committee where voter 1 holds `voter_stake`, voter 2 holds 3
    /// and author 3 holds 300.
    fn weighted_committee(voter_stake: Stake) -> Arc<Committee> {
        Committee::new_test(vec![1000 - 300 - 3 - voter_stake, voter_stake, 3, 300])
    }

    fn block_ref(round: RoundNumber, author: AuthorityIndex) -> BlockReference {
        BlockReference::new_test(author, round)
    }

    /// Block of `author` at `round` that follows its own block of the previous
    /// round, also references `parents` of the previous round, and
    /// acknowledges `acknowledgments`.
    fn block_with_acknowledgments(
        round: RoundNumber,
        author: AuthorityIndex,
        parents: &[AuthorityIndex],
        acknowledgments: Vec<BlockReference>,
    ) -> VerifiedBlock {
        let references = std::iter::once(author)
            .chain(parents.iter().copied().filter(|&parent| parent != author))
            .map(|parent| block_ref(round - 1, parent))
            .collect();
        block(round, author, references, acknowledgments)
    }

    fn block(
        round: RoundNumber,
        author: AuthorityIndex,
        references: Vec<BlockReference>,
        acknowledgments: Vec<BlockReference>,
    ) -> VerifiedBlock {
        VerifiedBlock::new(
            author,
            round,
            references,
            acknowledgments,
            0,
            BlockAuthentication::None,
            Vec::new(),
            None,
            None,
            None,
            None,
        )
    }

    /// The refs our leader block at round 10, without transactions of its
    /// own, defers from `pending`.
    fn deferred_at_round_10(
        stats: &AcknowledgmentStats,
        committee: &Committee,
        pending: Vec<BlockReference>,
    ) -> BTreeSet<BlockReference> {
        let deferred = stats.to_defer(committee, 10, false, &pending);
        assert!(!deferred.own_transactions);
        deferred.acknowledgments
    }

    #[test]
    fn acknowledgment_stats_record_depths_and_references() {
        let committee = committee();
        let mut stats = AcknowledgmentStats::new(OWN, 4);

        // Voter 1 acknowledges author 2 at depth 2, author 3 at depth 1,
        // author 0 at depth 15 (shares the last bucket) and its own block (not
        // counted).
        let acknowledgments = vec![
            block_ref(5, 0),
            block_ref(18, 2),
            block_ref(19, 3),
            block_ref(19, 1),
        ];
        stats.record_block(
            &committee,
            &block_with_acknowledgments(20, 1, &[], acknowledgments),
        );
        assert_eq!(stats.depth_counts[1][2][1], 1);
        assert_eq!(stats.depth_counts[1][3][0], 1);
        assert_eq!(stats.depth_counts[1][0][ACK_DEPTH_BUCKETS - 1], 1);
        assert_eq!(stats.depth_counts[1][1], [0; ACK_DEPTH_BUCKETS]);

        // A block after a skipped round adds nothing.
        let after_skipped_round = block(20, 3, vec![block_ref(18, 3)], vec![block_ref(19, 1)]);
        stats.record_block(&committee, &after_skipped_round);
        assert_eq!(stats.depth_counts[3][1], [0; ACK_DEPTH_BUCKETS]);

        // Our own block references voters 1 and 2 of the previous round, not
        // 3, and its acknowledgments are not counted.
        let own_block = block_with_acknowledgments(20, OWN, &[1, 2], vec![block_ref(19, 3)]);
        stats.record_block(&committee, &own_block);
        assert_eq!(stats.referenced, vec![1, 1, 1, 0]);
        assert_eq!(stats.own_blocks, 1);
        assert_eq!(stats.depth_counts[0][3], [0; ACK_DEPTH_BUCKETS]);

        // A leader block chooses its acknowledgments, so it adds no samples:
        // authority 2 leads round 22.
        stats.record_block(
            &committee,
            &block_with_acknowledgments(22, 2, &[0], vec![block_ref(21, 3)]),
        );
        assert_eq!(stats.depth_counts[2][3], [0; ACK_DEPTH_BUCKETS]);
    }

    #[test]
    fn acknowledgment_stats_halve_once_per_period() {
        let mut stats = AcknowledgmentStats::new(OWN, 4);
        stats.depth_counts[1][3] = [8; ACK_DEPTH_BUCKETS];
        stats.referenced[1] = 8;
        stats.own_blocks = 8;
        stats.halve_if_due(ACK_STATS_HALVING_ROUNDS - 1);
        assert_eq!(stats.depth_counts[1][3], [8; ACK_DEPTH_BUCKETS]);
        stats.halve_if_due(ACK_STATS_HALVING_ROUNDS);
        assert_eq!(stats.depth_counts[1][3], [4; ACK_DEPTH_BUCKETS]);
        assert_eq!((stats.referenced[1], stats.own_blocks), (4, 4));
        stats.halve_if_due(2 * ACK_STATS_HALVING_ROUNDS - 1);
        assert_eq!(stats.depth_counts[1][3], [4; ACK_DEPTH_BUCKETS]);
    }

    #[test]
    fn acknowledgment_stats_count_ninety_five_percent_as_on_time() {
        let mut stats = AcknowledgmentStats::new(OWN, 4);
        let set = |stats: &mut AcknowledgmentStats, counts: [u16; 4]| {
            let mut all = [0; ACK_DEPTH_BUCKETS];
            all[..4].copy_from_slice(&counts);
            stats.depth_counts[1][3] = all;
        };

        // Too few samples: on time.
        set(&mut stats, [0, 0, 0, 7]);
        assert!(stats.acknowledges_within(1, 3, 1));
        // 19 of 20 samples at depth 1.
        set(&mut stats, [19, 0, 0, 1]);
        assert!(stats.acknowledges_within(1, 3, 1));
        // 19 of 21 samples at depth 1, all within depth 4.
        set(&mut stats, [19, 0, 0, 2]);
        assert!(!stats.acknowledges_within(1, 3, 1));
        assert!(!stats.acknowledges_within(1, 3, 3));
        assert!(stats.acknowledges_within(1, 3, 4));
        assert!(stats.acknowledges_within(1, 3, 60));
        // Samples in the last bucket are never on time, however old the ref.
        let mut late = [0; ACK_DEPTH_BUCKETS];
        late[0] = 19;
        late[ACK_DEPTH_BUCKETS - 1] = 2;
        stats.depth_counts[1][3] = late;
        assert!(!stats.acknowledges_within(1, 3, ACK_DEPTH_BUCKETS as RoundNumber));
        assert!(!stats.acknowledges_within(1, 3, 60));
    }

    #[test]
    fn leader_defers_refs_most_voters_would_lack() {
        let committee = committee();
        let mut stats = AcknowledgmentStats::new(OWN, 4);
        let pending = vec![
            block_ref(7, 3),
            block_ref(9, 0),
            block_ref(9, 2),
            block_ref(9, 3),
        ];
        // Without history every voter counts as on time.
        assert!(deferred_at_round_10(&stats, &committee, pending.clone()).is_empty());

        // Voters 1 and 2 get author 3's data 4 rounds late. Voting at round 11,
        // they lack its round-9 block but hold its round-7 block.
        stats.set_acknowledgment_depth(1, 3, 4);
        stats.set_acknowledgment_depth(2, 3, 4);
        assert_eq!(
            deferred_at_round_10(&stats, &committee, pending),
            BTreeSet::from([block_ref(9, 3)])
        );
    }

    #[test]
    fn leader_keeps_one_of_two_refs_lacked_by_different_voters() {
        let committee = committee();
        let mut stats = AcknowledgmentStats::new(OWN, 4);
        // A real block's digest sorts after the zero digest of `block_ref`.
        let late_digest = *block(9, 2, vec![block_ref(8, 2)], Vec::new()).reference();
        let low_digest = block_ref(9, 3);
        assert!(low_digest.digest < late_digest.digest);
        stats.set_acknowledgment_depth(1, 2, 4);
        stats.set_acknowledgment_depth(2, 3, 4);
        // Each ref alone leaves 3 of 4 stake; both together leave 2. The tie
        // goes by digest, not by author.
        assert_eq!(
            deferred_at_round_10(&stats, &committee, vec![late_digest, low_digest]),
            BTreeSet::from([late_digest])
        );
    }

    #[test]
    fn leader_keeps_everything_when_halved_counts_fall_below_a_quorum() {
        let committee = committee();
        let mut stats = AcknowledgmentStats::new(OWN, 4);
        // 16 own blocks referencing [16, 11, 11, 11] halve to 8 and
        // [8, 5, 5, 5]: 23 against a quorum of 3 * 8.
        stats.own_blocks = 8;
        stats.referenced = vec![8, 5, 5, 5];
        stats.set_acknowledgment_depth(1, 2, 4);
        stats.set_acknowledgment_depth(3, 2, 4);
        assert!(deferred_at_round_10(&stats, &committee, vec![block_ref(9, 2)]).is_empty());
    }

    #[test]
    fn leader_counts_a_voter_lacking_several_refs_once() {
        let committee = committee();
        let mut stats = AcknowledgmentStats::new(OWN, 4);
        stats.set_acknowledgment_depth(1, 2, 4);
        stats.set_acknowledgment_depth(1, 3, 4);
        assert!(
            deferred_at_round_10(&stats, &committee, vec![block_ref(9, 2), block_ref(9, 3)])
                .is_empty()
        );
    }

    #[test]
    fn leader_weighs_voters_by_how_often_our_blocks_reference_them() {
        let committee = committee();
        let mut stats = AcknowledgmentStats::new(OWN, 4);
        // Our blocks reference voter 3 half the time: the voters weigh
        // 8 + 8 + 8 + 4 against a quorum of 3 * 8.
        stats.own_blocks = 8;
        stats.referenced = vec![8, 8, 8, 4];

        stats.set_acknowledgment_depth(3, 2, 4);
        assert!(deferred_at_round_10(&stats, &committee, vec![block_ref(9, 2)]).is_empty());

        stats.set_acknowledgment_depth(1, 2, 4);
        stats.set_acknowledgment_depth(3, 2, 1);
        assert_eq!(
            deferred_at_round_10(&stats, &committee, vec![block_ref(9, 2)]),
            BTreeSet::from([block_ref(9, 2)])
        );
    }

    #[test]
    fn leader_keeps_a_quorum_of_stake() {
        // Total stake 1000, quorum threshold 667: voter 1 lacking author 3's
        // block leaves 1000 minus its stake.
        for (voter_stake, deferred) in [(333, false), (334, true)] {
            let committee = weighted_committee(voter_stake);
            let mut stats = AcknowledgmentStats::new(OWN, 4);
            stats.set_acknowledgment_depth(1, 3, 4);
            assert_eq!(
                deferred_at_round_10(&stats, &committee, vec![block_ref(9, 3)])
                    .contains(&block_ref(9, 3)),
                deferred,
                "voter stake {voter_stake}"
            );
        }
    }

    #[test]
    fn leader_defers_own_transactions_voters_lack() {
        let committee = committee();
        let mut stats = AcknowledgmentStats::new(OWN, 4);
        assert_eq!(
            stats.to_defer(&committee, 10, true, &[]),
            Deferred::default()
        );

        // Voters 1 and 2 get our data 4 rounds late, so voting at round 11
        // they would lack our round-10 transactions.
        stats.set_acknowledgment_depth(1, OWN, 4);
        stats.set_acknowledgment_depth(2, OWN, 4);
        let deferred = stats.to_defer(&committee, 10, true, &[block_ref(9, 3)]);
        assert!(deferred.own_transactions);
        assert!(deferred.acknowledgments.is_empty());
        // Without transactions there is nothing of ours to leave out.
        assert_eq!(
            stats.to_defer(&committee, 10, false, &[block_ref(9, 3)]),
            Deferred::default()
        );
    }

    #[test]
    fn leader_keeps_own_transactions_before_an_equally_lacked_ref() {
        let committee = committee();
        let mut stats = AcknowledgmentStats::new(OWN, 4);
        // Each alone leaves 3 of 4 stake; both together leave 2.
        stats.set_acknowledgment_depth(1, OWN, 4);
        stats.set_acknowledgment_depth(2, 3, 4);
        assert_eq!(
            stats.to_defer(&committee, 10, true, &[block_ref(9, 3)]),
            Deferred {
                acknowledgments: BTreeSet::from([block_ref(9, 3)]),
                own_transactions: false,
            }
        );
    }
}
