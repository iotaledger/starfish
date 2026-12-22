/-
Axiom audit.  Run with `lake env lean Bluestreak/Audit.lean`.  Every line
printed must list only Lean's standard axioms (`propext`, `Classical.choice`,
`Quot.sound`), and in particular no `sorryAx`.
-/
import Bluestreak.Safety
import Bluestreak.Progress
import Bluestreak.LeaderCommit
import Bluestreak.Liveness
import Bluestreak.Synchrony
import Bluestreak.Witness

open Bluestreak Setup

-- safety
#print axioms Certified.unique
#print axioms Decides.certified
#print axioms Decides.unique
#print axioms LeaderSeq.prefix
#print axioms sequenced_agree
#print axioms safety

-- clock-free liveness lemmas
#print axioms RoundRobin.three_honest
#print axioms Decides.all_below
#print axioms output_of_commit

-- honest leaders are committed, from the block-creation rules
#print axioms votes_honest_leader
#print axioms claims_honest_leader
#print axioms honest_leader_commit
#print axioms decided_of_three_honest

-- liveness under assumed synchronization
#print axioms Synchronized.timely
#print axioms Synchronized.honestRun
#print axioms Creates.reach
#print axioms liveness_sync

-- synchronization from partial synchrony and the pull pacemaker
#print axioms Rules.honest
#print axioms Rules.disseminate
#print axioms Rules.progress
#print axioms Rules.round_le
#print axioms Rules.sync
#print axioms Rules.synchronized
#print axioms liveness

-- the witness execution satisfies all hypotheses
#print axioms Witness.honest
#print axioms Witness.view
#print axioms Witness.roundRobin
#print axioms Witness.protocol
#print axioms Witness.synchronized
#print axioms Witness.network
#print axioms Witness.rules
#print axioms Witness.live
