// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::{
    crypto::AsBytes,
    encoder::ShardEncoder,
    types::{AuthoritySet, Encoder, Transaction},
};

const VALIDATORS: usize = 20;
const ROUNDS: RoundNumber = 24;

#[derive(Default)]
struct PayloadHandler {
    next_transaction: u32,
}

impl BlockHandler for PayloadHandler {
    fn handle_proposal(&mut self, _number_transactions: usize) {}

    fn handle_blocks(&mut self, require_response: bool) -> Vec<BaseTransaction> {
        if !require_response {
            return Vec::new();
        }
        let mut bytes = vec![7; 64];
        bytes[..4].copy_from_slice(&self.next_transaction.to_le_bytes());
        self.next_transaction += 1;
        vec![BaseTransaction::Share(Transaction::new(bytes))]
    }
}

type TestSyncer = Syncer<PayloadHandler, TestSignals, NoopCommitObserver>;

fn open_syncer(
    committee: &Arc<Committee>,
    authority: AuthorityIndex,
    protocol: &str,
) -> (TestSyncer, TempDir) {
    let registry = Registry::new();
    let (metrics, _reporter) =
        Metrics::new(&registry, Some(committee.as_ref()), Some(protocol), None);
    let dir = TempDir::new().unwrap();
    let recovered = DagState::open(
        authority,
        dir.path(),
        metrics.clone(),
        committee.clone(),
        "honest".to_string(),
        protocol.to_string(),
        BlockAuthenticationScheme::Ed25519,
        &StorageBackend::Rocksdb,
        false,
        DisseminationMode::ProtocolDefault,
    );
    let mut private_config = NodePrivateConfig::new_for_tests(authority);
    private_config.keypair = Signer::new_for_test(committee.len()).swap_remove(authority as usize);
    let (mut core, _) = Core::open(
        PayloadHandler::default(),
        authority,
        committee.clone(),
        private_config,
        metrics.clone(),
        recovered,
        None,
    );
    // Put a small payload in the first block too.
    core.add_blocks(Vec::new(), DataSource::BlockBundleStreaming);
    let mut syncer = Syncer::new(
        core,
        TestSignals::default(),
        NoopCommitObserver,
        metrics,
        None,
        None,
    );
    let peers = (0..committee.len() as AuthorityIndex).filter(|peer| *peer != authority);
    syncer.connected_authorities.extend(peers.clone());
    syncer.subscribed_by_authorities.extend(peers);
    syncer.recompute_subscriber_stake();
    (syncer, dir)
}

/// The pre-C3 proposal rule, retained only as a regression baseline.
fn legacy_try_new_block(syncer: &mut TestSyncer) -> bool {
    syncer.maybe_update_proposal_wait();
    if !syncer.core.committee().is_quorum(syncer.subscriber_stake) {
        return false;
    }
    let round = syncer.core.next_block_round();
    let reason = if syncer.forced_block_rounds.contains(&round) {
        BlockCreationReason::ForceTimeout
    } else if syncer.core.ready_new_block(&syncer.connected_authorities) {
        BlockCreationReason::NewBlocks
    } else {
        return false;
    };
    syncer.create_new_block(reason)
}

#[derive(Debug, PartialEq, Eq)]
struct BlockShape {
    round: RoundNumber,
    parents: Vec<(AuthorityIndex, RoundNumber)>,
    acknowledgments: Vec<(AuthorityIndex, RoundNumber)>,
    transactions: Vec<Vec<u8>>,
}

fn block_shape(block: &VerifiedBlock) -> BlockShape {
    // Timestamps (and therefore hashes) differ between runs. Compare the
    // logical DAG and payloads; these all-honest runs have no equivocations.
    let mut parents: Vec<_> = block
        .block_references()
        .iter()
        .map(|r| (r.authority, r.round))
        .collect();
    parents.sort_unstable();
    let mut acknowledgments: Vec<_> = block
        .acknowledgments()
        .iter()
        .map(|r| (r.authority, r.round))
        .collect();
    acknowledgments.sort_unstable();
    let transactions = block
        .transactions()
        .unwrap()
        .iter()
        .map(|BaseTransaction::Share(tx)| tx.as_bytes().to_vec())
        .collect();
    BlockShape {
        round: block.round(),
        parents,
        acknowledgments,
        transactions,
    }
}

#[derive(Debug, PartialEq, Eq)]
struct HappyRun {
    // The own round after each delivery checks exactly when proposals fire.
    proposal_trace: Vec<RoundNumber>,
    blocks: Vec<Vec<BlockShape>>,
    committed_leaders: Vec<Vec<(AuthorityIndex, RoundNumber)>>,
    round_signals: Vec<Vec<RoundNumber>>,
}

fn happy_run(protocol: &str, one_at_a_time: bool, legacy: bool) -> HappyRun {
    let committee = Committee::new_for_benchmarks(VALIDATORS);
    assert_eq!(committee.quorum_threshold(), 14);
    let (mut nodes, _directories): (Vec<_>, Vec<_>) = (0..VALIDATORS as AuthorityIndex)
        .map(|authority| open_syncer(&committee, authority, protocol))
        .unzip();
    let mut result = HappyRun {
        proposal_trace: Vec::new(),
        blocks: (0..VALIDATORS).map(|_| Vec::new()).collect(),
        committed_leaders: vec![Vec::new(); VALIDATORS],
        round_signals: Vec::new(),
    };
    for node in &mut nodes {
        assert!(if legacy {
            legacy_try_new_block(node)
        } else {
            node.try_new_block(BlockCreationReason::NewBlocks)
        });
    }
    let mut encoder = Encoder::new(2, 4, 2).unwrap();
    for round in 1..=ROUNDS {
        // Freeze a complete round before delivering any of it, so both
        // policies receive the same schedule regardless of execution speed.
        let blocks: Vec<_> = nodes
            .iter()
            .map(|node| node.core.last_own_block().clone())
            .collect();
        for (author, block) in blocks.iter().enumerate() {
            assert_eq!(block.round(), round);
            let mut verified = (**block).clone();
            verified
                .verify(
                    &committee,
                    0,
                    author,
                    &mut encoder,
                    nodes[0].core.dag_state().consensus_protocol,
                )
                .unwrap();
            assert!(!block.transactions().unwrap().is_empty());
            result.blocks[author].push(block_shape(block));
        }
        for (recipient, node) in nodes.iter_mut().enumerate() {
            let mut deliveries: Vec<_> = (0..VALIDATORS)
                .map(|offset| (recipient + round as usize + offset) % VALIDATORS)
                .filter(|author| *author != recipient)
                .collect();
            // Exercise readiness when the previous-round leader arrives last.
            let leader = committee.elect_leader(round) as usize;
            deliveries.sort_by_key(|author| *author == leader);
            let batch_size = if one_at_a_time { 1 } else { deliveries.len() };
            for batch in deliveries.chunks(batch_size) {
                let incoming = batch.iter().map(|a| (blocks[*a].clone(), None)).collect();
                if legacy {
                    let previous_rounds = node.capture_rounds();
                    let (success, _, missing, _, _) = node
                        .core
                        .add_blocks(incoming, DataSource::BlockBundleStreaming);
                    assert!(missing.is_empty());
                    node.maybe_update_proposal_wait();
                    node.maybe_signal_proposal_round_advance(previous_rounds);
                    if success {
                        legacy_try_new_block(node);
                    }
                } else {
                    let (_, missing, _) =
                        node.add_blocks(incoming, DataSource::BlockBundleStreaming);
                    assert!(missing.is_empty());
                }
                result.proposal_trace.push(node.core.last_proposed());
            }
            assert_eq!(node.core.last_proposed(), round + 1);
            assert_eq!(node.signals.new_block_ready_count, (round + 1) as usize);
            assert!(node.forced_block_rounds.is_empty());
            let (committed, _) = node.core.try_commit();
            result.committed_leaders[recipient]
                .extend(committed.iter().map(|(b, _)| (b.authority(), b.round())));
        }
    }
    let expected: Vec<_> = (1..=ROUNDS - 2)
        .map(|round| (committee.elect_leader(round), round))
        .collect();
    for (authority, node) in nodes.iter().enumerate() {
        assert_eq!(result.committed_leaders[authority], expected);
        assert_eq!(node.metrics.leader_timeout_total.get(), 0);
        result.blocks[authority].push(block_shape(node.core.last_own_block()));
        result
            .round_signals
            .push(node.signals.proposal_round_advances.clone());
    }
    if protocol == "starfish" {
        assert!(
            result
                .blocks
                .iter()
                .flatten()
                .any(|b| !b.acknowledgments.is_empty())
        );
    }
    result
}

fn compare_happy_case(protocol: &str) {
    for one_at_a_time in [false, true] {
        let old = happy_run(protocol, one_at_a_time, true);
        let current = happy_run(protocol, one_at_a_time, false);
        assert_eq!(old, current);
        println!(
            "{protocol}: 20 validators, 24 delivery rounds, individual={one_at_a_time}: \
             identical proposals, DAG, payloads, acknowledgments, signals and 22 committed leaders"
        );
    }
}

#[test]
fn happy_case_20_validators_mysticeti() {
    compare_happy_case("mysticeti");
}

#[test]
fn happy_case_20_validators_starfish() {
    compare_happy_case("starfish");
}

fn make_block(
    committee: &Committee,
    protocol: ConsensusProtocol,
    author: AuthorityIndex,
    round: RoundNumber,
    parents: Vec<BlockReference>,
) -> Data<VerifiedBlock> {
    make_block_with_acknowledgments(committee, protocol, author, round, parents, Vec::new())
}

fn make_block_with_acknowledgments(
    committee: &Committee,
    protocol: ConsensusProtocol,
    author: AuthorityIndex,
    round: RoundNumber,
    parents: Vec<BlockReference>,
    acknowledgments: Vec<BlockReference>,
) -> Data<VerifiedBlock> {
    let transactions = vec![BaseTransaction::Share(Transaction::new(vec![7; 64]))];
    let mut encoder = Encoder::new(2, 4, 2).unwrap();
    let encoded = protocol.supports_acknowledgments().then(|| {
        encoder.encode_transactions(
            &transactions,
            committee.info_length(),
            committee.len() - committee.info_length(),
        )
    });
    let signers = Signer::new_for_test(committee.len());
    let mut block = VerifiedBlock::new_with_signer(
        author,
        round,
        parents,
        None,
        acknowledgments,
        0,
        &signers[author as usize],
        None,
        None,
        Vec::new(),
        transactions,
        encoded,
        protocol,
        None,
        None,
        None,
        None,
        None,
        None,
    );
    block
        .verify(committee, 0, author as usize, &mut encoder, protocol)
        .unwrap();
    block.preserialize();
    Data::new(block)
}

/// The local validator has proposed through r=3. Votes at r=3 split 2/2
/// about the r=2 leader, so ordinary readiness for r=4 is false. The returned
/// receive batch contains the remaining r=3 blocks and a quorum at r=4.
fn catch_up_fixture(protocol: &str) -> (TestSyncer, TempDir, Vec<Data<VerifiedBlock>>) {
    let committee = Committee::new_for_benchmarks(4);
    let (mut node, dir) = open_syncer(&committee, 0, protocol);
    let protocol = node.core.dag_state().consensus_protocol;
    let make = |author, round, parents| make_block(&committee, protocol, author, round, parents);
    for round in 1..=2 {
        let parents = node
            .core
            .dag_state()
            .get_blocks_by_round(round - 1)
            .iter()
            .map(|b| *b.reference())
            .collect::<Vec<_>>();
        node.core.add_blocks(
            (1..=3)
                .map(|a| (make(a, round, parents.clone()), None))
                .collect(),
            DataSource::BlockBundleStreaming,
        );
    }
    for round in 1..=3 {
        assert!(legacy_try_new_block(&mut node));
        assert_eq!(node.core.last_proposed(), round);
    }
    let previous = node.core.dag_state().get_blocks_by_round(2);
    let yes = previous
        .iter()
        .filter(|b| b.authority() != 0)
        .map(|b| *b.reference())
        .collect::<Vec<_>>();
    let no = previous
        .iter()
        .filter(|b| b.authority() != 2)
        .map(|b| *b.reference())
        .collect::<Vec<_>>();
    let mut batch = vec![make(1, 3, no.clone()), make(2, 3, yes), make(3, 3, no)];
    let parents = batch.iter().map(|b| *b.reference()).collect::<Vec<_>>();
    batch.extend((1..=3).map(|a| make(a, 4, parents.clone())));
    (node, dir, batch)
}

#[test]
fn c3_quorum_unblocks_catch_up_for_both_plain_protocols() {
    for protocol in ["mysticeti", "starfish"] {
        let (mut node, _dir, batch) = catch_up_fixture(protocol);
        node.core.add_blocks(
            batch.into_iter().map(|b| (b, None)).collect(),
            DataSource::BlockBundleStreaming,
        );
        assert_eq!(node.core.dag_state().proposal_round(), 5);
        assert!(!legacy_try_new_block(&mut node));
        assert!(!node.core.ready_new_block(&node.connected_authorities));
        assert!(node.try_new_block(BlockCreationReason::NewBlocks));
        assert_eq!(node.core.last_proposed(), 5);
        assert_eq!(node.signals.new_block_ready_count, 5);
        assert_eq!(node.metrics.leader_timeout_total.get(), 0);
        for round in 1..=5 {
            let blocks = node
                .core
                .dag_state()
                .get_blocks_at_authority_round(0, round);
            assert_eq!(blocks.len(), 1);
            assert_eq!(blocks[0].block_references()[0].authority, 0);
            assert_eq!(blocks[0].block_references()[0].round, round - 1);
            let mut block = (*blocks[0]).clone();
            block
                .verify(
                    node.core.committee(),
                    0,
                    0,
                    &mut Encoder::new(2, 4, 2).unwrap(),
                    node.core.dag_state().consensus_protocol,
                )
                .unwrap();
        }
        assert!(!node.try_new_block(BlockCreationReason::NewBlocks));
    }
}

#[test]
fn starfish_header_quorum_does_not_acknowledge_missing_payloads() {
    let (mut node, _dir, batch) = catch_up_fixture("starfish");
    let missing_payloads: AHashSet<_> = batch.iter().map(|b| *b.reference()).collect();
    let headers = batch
        .iter()
        .map(|b| Data::new(b.as_header_only()))
        .collect();
    let (missing_parents, _) = node.add_headers(headers, DataSource::BlockBundleStreaming);
    assert!(missing_parents.is_empty());
    assert_eq!(node.core.last_proposed(), 5);
    for round in [4, 5] {
        let blocks = node
            .core
            .dag_state()
            .get_blocks_at_authority_round(0, round);
        assert_eq!(blocks.len(), 1);
        assert!(
            blocks[0]
                .acknowledgments()
                .iter()
                .all(|r| !missing_payloads.contains(r))
        );
    }
}

#[test]
fn c3_requires_a_quorum_of_distinct_authors() {
    for protocol in ["mysticeti", "starfish"] {
        let (mut node, _dir, mut batch) = catch_up_fixture(protocol);
        batch.retain(|b| b.round() != 4 || b.authority() != 3);
        let mut parents = batch
            .iter()
            .find(|b| b.round() == 4)
            .unwrap()
            .block_references()
            .clone();
        parents.push(BlockReference::new_test(1, 0));
        batch.push(make_block(
            node.core.committee(),
            node.core.dag_state().consensus_protocol,
            1,
            4,
            parents,
        ));
        node.add_blocks(
            batch.into_iter().map(|b| (b, None)).collect(),
            DataSource::BlockBundleStreaming,
        );
        assert_eq!(node.core.dag_state().get_blocks_by_round(4).len(), 3);
        assert_eq!(node.core.last_proposed(), 3);
        assert!(!node.try_new_block(BlockCreationReason::NewBlocks));
    }
}

#[test]
fn c3_preserves_subscriber_quorum_gate() {
    for protocol in ["mysticeti", "starfish"] {
        let (mut node, _dir, batch) = catch_up_fixture(protocol);
        node.subscribed_by_authorities.clear();
        node.recompute_subscriber_stake();
        node.add_blocks(
            batch.into_iter().map(|b| (b, None)).collect(),
            DataSource::BlockBundleStreaming,
        );
        assert_eq!(node.core.dag_state().proposal_round(), 5);
        assert_eq!(node.core.last_proposed(), 3);
        node.subscribed_by_authorities.extend([1, 2]);
        node.recompute_subscriber_stake();
        assert!(node.try_new_block(BlockCreationReason::NewBlocks));
        assert_eq!(node.core.last_proposed(), 5);
    }
}

fn round_references(node: &TestSyncer, round: RoundNumber) -> Vec<BlockReference> {
    node.core
        .dag_state()
        .get_blocks_by_round(round)
        .iter()
        .map(|b| *b.reference())
        .collect()
}

/// Once the strong-vote soft timeout of a proposal round expires, the rest of
/// the round uses relaxed readiness: a block arriving after the timeout's own
/// attempt failed still triggers a proposal without a strong-vote quorum.
#[test]
fn expired_soft_timeout_relaxes_the_rest_of_the_round() {
    for expired in [false, true] {
        let committee = Committee::new_for_benchmarks(4);
        let (mut node, _dir) = open_syncer(&committee, 0, "starfish-speed");
        let protocol = node.core.dag_state().consensus_protocol;
        let make =
            |author, round, parents| make_block(&committee, protocol, author, round, parents);
        assert!(node.try_new_block(BlockCreationReason::NewBlocks));
        let parents = round_references(&node, 0);
        node.add_blocks(
            (1..=3)
                .map(|a| (make(a, 1, parents.clone()), None))
                .collect(),
            DataSource::BlockBundleStreaming,
        );
        assert_eq!(node.core.last_proposed(), 2);

        // Round 2 without its leader opens proposal round 3, but blocks from
        // `make_block` carry no strong vote, so only our own round-2 block is
        // one: no strong-vote quorum for the round-1 leader.
        let parents = round_references(&node, 1);
        let leader = committee.elect_leader(2);
        node.add_blocks(
            (1..=3)
                .filter(|a| *a != leader)
                .map(|a| (make(a, 2, parents.clone()), None))
                .collect(),
            DataSource::BlockBundleStreaming,
        );
        assert_eq!(node.core.dag_state().proposal_round(), 3);
        assert_eq!(node.core.last_proposed(), 2);
        if expired {
            // The timeout's own attempt fails: the leader is missing.
            assert!(!node.try_new_block_relaxed(3));
        }

        node.add_blocks(
            vec![(make(leader, 2, parents), None)],
            DataSource::BlockBundleStreaming,
        );
        assert_eq!(node.core.last_proposed(), if expired { 3 } else { 2 });
    }
}

/// Until the soft timeout expires, a strong-vote validator waits to hold the
/// transactions of the previous-round leader and of every block it
/// acknowledges, so its vote is strong; afterwards it proposes a blame.
#[test]
fn strong_vote_waits_for_leader_acknowledged_payloads_until_soft_timeout() {
    for expired in [false, true] {
        let committee = Committee::new_for_benchmarks(4);
        let (mut node, _dir) = open_syncer(&committee, 0, "starfish-speed");
        let protocol = node.core.dag_state().consensus_protocol;
        assert!(node.try_new_block(BlockCreationReason::NewBlocks));
        let parents = round_references(&node, 0);
        let leader = committee.elect_leader(1);
        let lacked = make_block(&committee, protocol, 3, 1, parents.clone());
        let leader_block = make_block_with_acknowledgments(
            &committee,
            protocol,
            leader,
            1,
            parents.clone(),
            vec![*lacked.reference()],
        );
        // We hold the header of author 3's block but not its transactions.
        node.add_headers(
            vec![Data::new(lacked.as_header_only())],
            DataSource::BlockBundleStreaming,
        );
        node.add_blocks(
            vec![
                (make_block(&committee, protocol, 2, 1, parents), None),
                (leader_block, None),
            ],
            DataSource::BlockBundleStreaming,
        );
        assert_eq!(node.core.dag_state().proposal_round(), 2);
        assert_eq!(node.core.last_proposed(), 1, "waits for the lacked payload");

        let expected_vote = if expired {
            assert!(node.try_new_block_relaxed(2));
            AuthoritySet::singleton(3)
        } else {
            node.add_blocks(vec![(lacked, None)], DataSource::BlockBundleStreaming);
            AuthoritySet::default()
        };
        assert_eq!(node.core.last_proposed(), 2);
        assert_eq!(
            node.core.last_own_block().strong_vote(),
            Some(expected_vote)
        );
    }
}
