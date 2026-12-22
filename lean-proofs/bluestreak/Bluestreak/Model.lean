/-
Static model of Bluestreak's sparse DAG and commit rule.

This file is the trusted base of the safety proof: it contains definitions only.
Lean checks that the theorems follow from these definitions; whether the
definitions match the paper is for a human to check.  `§` references point to
the paper, function names in `code font` to its pseudocode.
-/
import Mathlib

namespace Bluestreak

/-- A block (§4, "Block Format"). References to other blocks are hashes. -/
inductive Block (Node Hash Payload : Type) where
  /-- One of the `n` predefined round-0 blocks. -/
  | genesis (author : Node)
  /-- Non-leader block `⟨r, {self, leader?}, cert, payload⟩`. -/
  | nonLeader (round : ℕ) (author : Node) (self : Hash) (lead : Option Hash)
      (cert : Option Hash) (payload : Payload)
  /-- Leader block `⟨r, ancestors, cert, payload⟩`. -/
  | leader (round : ℕ) (author : Node) (ancestors : List Hash) (cert : Option Hash)
      (payload : Payload)

namespace Block

variable {Node Hash Payload : Type}

def round : Block Node Hash Payload → ℕ
  | genesis _ => 0
  | nonLeader r _ _ _ _ _ => r
  | leader r _ _ _ _ => r

def author : Block Node Hash Payload → Node
  | genesis a => a
  | nonLeader _ a _ _ _ _ => a
  | leader _ a _ _ _ => a

/-- All hash references carried by a block (`self`, `leader`, `ancestors`).
The `cert` field is not a reference. -/
def refs : Block Node Hash Payload → List Hash
  | genesis _ => []
  | nonLeader _ _ s l _ _ => s :: l.toList
  | leader _ _ anc _ _ => anc

/-- The hash references that count as votes (`IsVote`): the optional leader
field of a non-leader block, the ancestors of a leader block.  The `self`
field of a non-leader block is not a vote. -/
def voteRefs : Block Node Hash Payload → List Hash
  | genesis _ => []
  | nonLeader _ _ _ l _ _ => l.toList
  | leader _ _ anc _ _ => anc

/-- The certificate-claim field. -/
def cert : Block Node Hash Payload → Option Hash
  | genesis _ => none
  | nonLeader _ _ _ _ c _ => c
  | leader _ _ _ c _ => c

def payload : Block Node Hash Payload → Option Payload
  | genesis _ => none
  | nonLeader _ _ _ _ _ p => some p
  | leader _ _ _ _ p => some p

end Block

/-- The fixed parameters of an execution (§2): `n = 3f + 1` nodes, at most `f`
of them Byzantine, a leader schedule, and a collision-free hash function. -/
structure Setup (Node Hash Payload : Type) [Fintype Node] where
  hash : Block Node Hash Payload → Hash
  /-- Collision resistance, idealised: distinct blocks have distinct hashes. -/
  hash_inj : Function.Injective hash
  /-- `leader r` is the leader of round `r`.  Safety needs no assumption on it. -/
  leader : ℕ → Node
  f : ℕ
  card_nodes : Fintype.card Node = 3 * f + 1
  /-- The Byzantine nodes; every other node is honest. -/
  byz : Finset Node
  byz_card : byz.card ≤ f

/-- The decision for a leader slot (§5): commit a leader block, or skip. -/
inductive Decision (Node Hash Payload : Type) where
  | commit (L : Block Node Hash Payload)
  | skip

namespace Setup

variable {Node Hash Payload : Type} [Fintype Node] (S : Setup Node Hash Payload)

/-- `B` carries a hash reference to `X`. -/
def Refs (B X : Block Node Hash Payload) : Prop := S.hash X ∈ B.refs

/-- `B` votes for `L` (`IsVote`).  Only round-`(r+1)` blocks are counted as
votes for a round-`r` leader; the round is checked where votes are counted. -/
def Votes (B L : Block Node Hash Payload) : Prop := S.hash L ∈ B.voteRefs

/-- `Reach B X` means `X ∈ Hist(B)`: `X` is `B` or is reachable from `B` by
hash references (`IsLink`). -/
def Reach : Block Node Hash Payload → Block Node Hash Payload → Prop :=
  Relation.ReflTransGen S.Refs

/-- `2f + 1` distinct nodes satisfy `P`. -/
def Quorum (P : Node → Prop) : Prop :=
  ∃ Q : Finset Node, 2 * S.f + 1 ≤ Q.card ∧ ∀ a ∈ Q, P a

/-- `L` is a proposal for the leader slot of round `r`. -/
def IsProposal (L : Block Node Hash Payload) (r : ℕ) : Prop :=
  L.round = r ∧ L.author = S.leader r

/-- Certificate pattern (§4): `V` contains votes for `L` from `2f + 1`
distinct nodes in the round after `L`.  For a local DAG `V` this is "a
certificate claim for `L` is locally provable". -/
def Certified (V : Set (Block Node Hash Payload)) (L : Block Node Hash Payload) : Prop :=
  S.Quorum fun a => ∃ B ∈ V, B.author = a ∧ B.round = L.round + 1 ∧ S.Votes B L

/-- `B` makes a certificate claim for `L` (`IsCertClaim`): its `cert` field
names `L`.  Leader and non-leader blocks claim in the same way. -/
def Claims (B L : Block Node Hash Payload) : Prop :=
  B.cert = some (S.hash L)

/-- Structural validity, checked by a receiver before it adds a block to its
local DAG (§4, "Block Format" and "Local DAG construction"). -/
def Valid : Block Node Hash Payload → Prop
  | .genesis _ => True
  | .nonLeader r a s _ _ _ =>
      -- only a non-leader of round `r` uses this format,
      a ≠ S.leader r ∧
      -- and `self` is its author's own block of round `r - 1`
      ∃ X, S.hash X = s ∧ X.author = a ∧ X.round + 1 = r
  | .leader r a anc _ _ =>
      -- only the leader of round `r` uses this format
      a = S.leader r ∧
      -- at most one reference per node
      (∀ X Y, S.hash X ∈ anc → S.hash Y ∈ anc → X.author = Y.author → X = Y) ∧
      -- the mandatory self reference
      (∃ X, S.hash X ∈ anc ∧ X.author = a ∧ X.round + 1 = r) ∧
      -- at least `2f + 1` references to round-`(r - 1)` blocks
      S.Quorum fun b => ∃ X, S.hash X ∈ anc ∧ X.author = b ∧ X.round + 1 = r

/-- `V` can be the local DAG of an honest node in an execution whose set of
created blocks is `G`: it contains only created, valid blocks and, with every
block, all blocks that block references. -/
structure View (G V : Set (Block Node Hash Payload)) : Prop where
  sub : V ⊆ G
  closed : ∀ B ∈ V, ∀ h ∈ B.refs, ∃ X ∈ V, S.hash X = h
  valid : ∀ B ∈ V, S.Valid B

/-- What the safety proof assumes about honest nodes, as properties of the set
`G` of all blocks created in the execution.  Signatures are idealised: a block
in `G` with an honest author was created by that author. -/
structure Honest (G : Set (Block Node Hash Payload)) : Prop where
  /-- An honest node creates at most one block per round. -/
  unique : ∀ B ∈ G, ∀ B' ∈ G, B.author ∉ S.byz →
    B.author = B'.author → B.round = B'.round → B = B'
  /-- Honest nodes create valid blocks. -/
  valid : ∀ B ∈ G, B.author ∉ S.byz → S.Valid B
  /-- Every certificate claim in the causal history of an honest block
  is backed by `2f + 1` votes.  For the block's own `cert` field this is "an
  honest node claims only after observing the certificate pattern"; for
  inherited claims it is "an honest node references only referenceable
  blocks" (§4). -/
  claims : ∀ B ∈ G, B.author ∉ S.byz → ∀ C, S.Reach B C →
    ∀ L, C.cert = some (S.hash L) → S.Certified G L

/-! ### Commit rule (§5) -/

/-- Direct commit rule: `2f + 1` round-`(r+2)` blocks from distinct nodes make
a certificate claim for `L`. -/
def DirectCommit (V : Set (Block Node Hash Payload)) (L : Block Node Hash Payload) : Prop :=
  S.Quorum fun a => ∃ B ∈ V, B.author = a ∧ B.round = L.round + 2 ∧ S.Claims B L

/-- Direct skip rule for a proposal: `2f + 1` round-`(r+1)` blocks from
distinct nodes are non-votes for `L`. -/
def DirectSkipProposal (V : Set (Block Node Hash Payload))
    (L : Block Node Hash Payload) : Prop :=
  S.Quorum fun a => ∃ B ∈ V, B.author = a ∧ B.round = L.round + 1 ∧ ¬ S.Votes B L

/-- Direct skip rule for a slot (`IsDirectlySkippedSlot`): the local DAG has
round-`(r+1)` blocks from `2f + 1` nodes and every proposal of the slot that
it contains is directly skipped. -/
def DirectSkipSlot (V : Set (Block Node Hash Payload)) (r : ℕ) : Prop :=
  (S.Quorum fun a => ∃ B ∈ V, B.author = a ∧ B.round = r + 1) ∧
  ∀ L ∈ V, S.IsProposal L r → S.DirectSkipProposal V L

/-- `Hist(A)` contains a certificate claim for `L` (`IsCertifiedLink`). -/
def CertLink (A L : Block Node Hash Payload) : Prop :=
  ∃ B, S.Reach A B ∧ B.round = L.round + 2 ∧ S.Claims B L

/-- `Decides V r d`: the commit rule, run on local DAG `V`, can decide the
leader slot of round `r` as `d`.  A slot with no derivation is undecided.

The pseudocode tries the direct rules first and the indirect rule second; this
relation allows any applicable rule, so every decision of the pseudocode is a
derivation here. -/
inductive Decides (S : Setup Node Hash Payload) (V : Set (Block Node Hash Payload)) :
    ℕ → Decision Node Hash Payload → Prop
  | directCommit {r : ℕ} {L : Block Node Hash Payload} :
      L ∈ V → S.IsProposal L r → S.DirectCommit V L → Decides S V r (.commit L)
  | directSkip {r : ℕ} :
      S.DirectSkipSlot V r → Decides S V r .skip
  /-- Indirect commit: the first non-skipped slot from round `r + 3` on is
  committed with anchor `A`, and `Hist(A)` contains a claim for `L`. -/
  | indirectCommit {r r' : ℕ} {A L : Block Node Hash Payload} :
      r + 3 ≤ r' → (∀ j, r + 3 ≤ j → j < r' → Decides S V j .skip) →
      Decides S V r' (.commit A) →
      L ∈ V → S.IsProposal L r → S.CertLink A L → Decides S V r (.commit L)
  /-- Indirect skip: as above, but `Hist(A)` contains no claim for any
  proposal of the slot in the local DAG. -/
  | indirectSkip {r r' : ℕ} {A : Block Node Hash Payload} :
      r + 3 ≤ r' → (∀ j, r + 3 ≤ j → j < r' → Decides S V j .skip) →
      Decides S V r' (.commit A) →
      (∀ L ∈ V, S.IsProposal L r → ¬ S.CertLink A L) → Decides S V r .skip

/-! ### Commit sequence and output (§5, "Commit sequence and output ordering") -/

/-- `LeaderSeq V k ls`: slots `1, …, k` are all decided in `V` and `ls` is the
list of their committed leader blocks, in slot order. -/
inductive LeaderSeq (S : Setup Node Hash Payload) (V : Set (Block Node Hash Payload)) :
    ℕ → List (Block Node Hash Payload) → Prop
  | zero : LeaderSeq S V 0 []
  | commit {k : ℕ} {ls : List (Block Node Hash Payload)} {L : Block Node Hash Payload} :
      LeaderSeq S V k ls → S.Decides V (k + 1) (.commit L) → LeaderSeq S V (k + 1) (ls ++ [L])
  | skip {k : ℕ} {ls : List (Block Node Hash Payload)} :
      LeaderSeq S V k ls → S.Decides V (k + 1) .skip → LeaderSeq S V (k + 1) ls

end Setup

/-- Processing one committed leader (`SequencePayload`): go through its causal
history in the fixed order `lin L` and append every block whose
`(author, round)` pair has not been sequenced yet. -/
def sequenceStep {Node Hash Payload : Type} [DecidableEq Node]
    (out todo : List (Block Node Hash Payload)) : List (Block Node Hash Payload) :=
  todo.foldl
    (fun acc B => if (B.author, B.round) ∈ acc.map (fun X => (X.author, X.round))
      then acc else acc ++ [B])
    out

/-- The sequenced blocks after processing the committed leaders `ls` in order.
`lin L` stands for `Sort(Hist(L))`. -/
def sequenced {Node Hash Payload : Type} [DecidableEq Node]
    (lin : Block Node Hash Payload → List (Block Node Hash Payload))
    (ls : List (Block Node Hash Payload)) : List (Block Node Hash Payload) :=
  ls.foldl (fun out L => sequenceStep out (lin L)) []

/-- `Output lin V o`: `o` is the output sequence of payloads that the commit
rule yields on local DAG `V` after deciding some prefix of the leader slots. -/
def Setup.Output {Node Hash Payload : Type} [Fintype Node] [DecidableEq Node]
    (S : Setup Node Hash Payload)
    (lin : Block Node Hash Payload → List (Block Node Hash Payload))
    (V : Set (Block Node Hash Payload)) (o : List Payload) : Prop :=
  ∃ k ls, S.LeaderSeq V k ls ∧ o = (sequenced lin ls).filterMap Block.payload

end Bluestreak
