/-
How an honest node creates a block: referenceable blocks, the pacemaker's
block-creation conditions, and the rules that fill the references and the
certificate-claim field.

Definitions only.  Together with `Model.lean` and `Timed.lean` this is the
trusted base of the liveness proof.
-/
import Bluestreak.Model

namespace Bluestreak

namespace Setup

variable {Node Hash Payload : Type} [Fintype Node] (S : Setup Node Hash Payload)

/-- `X` is referenceable in the local DAG `D` (`IsReferenceable`): `X` is in
`D` and every certificate claim in `Hist(X)` is locally provable, that is,
`D` holds `2f + 1` votes for the claimed leader block. -/
def Referenceable (D : Set (Block Node Hash Payload)) (X : Block Node Hash Payload) : Prop :=
  X ∈ D ∧ ∀ C, S.Reach X C → ∀ L, C.cert = some (S.hash L) → S.Certified D L

/-! ### Block-creation conditions (§5, "Pull pacemaker"), for a round-`ρ` block -/

/-- L1: the local DAG has a referenceable leader block of round `ρ - 1`. -/
def CondL1 (D : Set (Block Node Hash Payload)) (ρ : ℕ) : Prop :=
  ∃ X, S.Referenceable D X ∧ X.round + 1 = ρ ∧ X.author = S.leader X.round

/-- L2: the local DAG has `2f + 1` referenceable round-`(ρ - 1)` votes for a
proposal of slot `ρ - 2`, or that slot is directly skipped.  The pseudocode
counts only referenceable non-votes for the skip; this definition also allows
the others, which only weakens the assumption on honest nodes.  Rounds below 2
have no slot to wait for. -/
def CondL2 (D : Set (Block Node Hash Payload)) (ρ : ℕ) : Prop :=
  ρ < 2 ∨
  (∃ L, L.round + 2 = ρ ∧ L.author = S.leader L.round ∧
    S.Quorum fun a => ∃ V, S.Referenceable D V ∧ V.author = a ∧
      V.round = L.round + 1 ∧ S.Votes V L) ∨
  ∃ r, r + 2 = ρ ∧ S.DirectSkipSlot D r

/-- C3: the local DAG has referenceable round-`ρ` blocks of `2f + 1` nodes. -/
def CondC3 (D : Set (Block Node Hash Payload)) (ρ : ℕ) : Prop :=
  S.Quorum fun a => ∃ X, S.Referenceable D X ∧ X.author = a ∧ X.round = ρ

/-- `lem:timely-delivery`, as a property of the local DAG `D` in which a
round-`ρ` block is created on timeout: every round-`(ρ-1)` block created by an
honest node in the execution is referenceable in `D`.  Not a rule; it is
derived in `Liveness.lean`. -/
def TimelyC2 (G D : Set (Block Node Hash Payload)) (ρ : ℕ) : Prop :=
  ∀ X ∈ G, X.author ∉ S.byz → X.round + 1 = ρ → S.Referenceable D X

/-- `C` is a candidate ancestor for the leader block `B` created in local DAG
`D` (`CreateBlock`): it is referenceable, from an earlier round, and no
earlier block of `B`'s author references it. -/
def Candidate (G D : Set (Block Node Hash Payload)) (B C : Block Node Hash Payload) : Prop :=
  S.Referenceable D C ∧ C.round < B.round ∧
    ¬ ∃ P ∈ G, P.author = B.author ∧ P.round < B.round ∧ S.Refs P C

/-- `Creates G ctime C2 D B`: block `B` was created by an honest node whose
local DAG at that moment was `D` (`TryCreateBlock`, `CreateBlock`).  `C2`
says that the round timeout had expired; `ctime X` is the instant in which
`X` was created.  A node may create several blocks in one instant. -/
structure Creates (G : Set (Block Node Hash Payload)) (ctime : Block Node Hash Payload → ℕ)
    (C2 : Prop) (D : Set (Block Node Hash Payload)) (B : Block Node Hash Payload) : Prop where
  /-- `D` is a local DAG. -/
  view : S.View G D
  /-- The new block is not yet in `D`. -/
  fresh : B ∉ D
  /-- A node holds a block of another honest node only at a later instant
  than the one in which that block was created. -/
  earlier : ∀ X ∈ D, X.author ∉ S.byz → X.author ≠ B.author → ctime X < ctime B
  /-- One of C1, C2, C3 holds. -/
  cond : (S.CondL1 D B.round ∧ S.CondL2 D B.round) ∨ C2 ∨ S.CondC3 D B.round
  /-- Only referenceable blocks of earlier rounds are referenced. -/
  refs : ∀ X, S.Refs B X → S.Referenceable D X ∧ X.round < B.round
  /-- `leader` field of a non-leader block: it is set if the local DAG has
  exactly one referenceable block of the previous-round leader. -/
  vote : B.author ≠ S.leader B.round → ∀ L, S.Referenceable D L → L.round + 1 = B.round →
    L.author = S.leader L.round →
    (∀ L', S.Referenceable D L' → L'.round = L.round → L'.author = L.author → L' = L) →
    S.Votes B L
  /-- `cert` field: if the local DAG holds `2f + 1` votes for a proposal of
  slot `B.round - 2`, the field names such a proposal. -/
  cert : ∀ L ∈ D, L.round + 2 = B.round → L.author = S.leader L.round → S.Certified D L →
    ∃ L' ∈ D, L'.round + 2 = B.round ∧ L'.author = S.leader L'.round ∧ S.Certified D L' ∧
      B.cert = some (S.hash L')
  /-- `cert` field, converse: it is set only if the local DAG holds `2f + 1`
  votes for the named block. -/
  cert_only : ∀ L, B.cert = some (S.hash L) → S.Certified D L
  /-- `ancestors` of a leader block: for every node that has a candidate, the
  block references a candidate of that node of the highest round. -/
  anc : B.author = S.leader B.round → ∀ C, S.Candidate G D B C →
    ∃ C', S.Candidate G D B C' ∧ C'.author = C.author ∧ S.Refs B C' ∧
      ∀ C'', S.Candidate G D B C'' → C''.author = C.author → C''.round ≤ C'.round

/-- Every block of an honest node, except genesis blocks, was created by the
rules above, and from round `r₀` on a block created on timeout sees all
honest blocks of the previous round as referenceable. -/
def HonestRun (G : Set (Block Node Hash Payload)) (ctime : Block Node Hash Payload → ℕ)
    (r₀ : ℕ) : Prop :=
  ∀ B ∈ G, B.author ∉ S.byz → 1 ≤ B.round →
    ∃ D, S.Creates G ctime (r₀ ≤ B.round → S.TimelyC2 G D B.round) D B

end Setup

end Bluestreak
