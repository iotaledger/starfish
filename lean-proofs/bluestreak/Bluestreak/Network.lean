/-
Messages, the partial-synchrony assumption, and the rules of the pull
pacemaker.  Definitions only: this is the trusted base of the final liveness
theorem in `Synchrony.lean`.

Every field of `Rules` states one protocol rule (a handler of the pseudocode,
named in its comment) or one convention of the model.  The only time
constants are one message delay `Δ`, the pull delay `Δ` and the timeout `8Δ`.

Conventions of the model:

* Time is a natural number of instants.  A message sent in an instant arrives
  in a later instant.  In an instant a node first processes the messages that
  arrive and then acts, and it finishes everything it is able to do.
* `dag p t` is the local DAG of `p` at instant `t` after the messages that
  arrived up to `t` and before `p` acts in `t`; blocks that `p` creates in
  instant `t` are in `dag p t'` for `t' > t`.
* A pull response is described by what the receiver can do with it, as in the
  paper ("A response is defined by what the receiver must be able to do
  afterwards").  The sender's filter of blocks that the receiver is known to
  have is not modelled: the response contains them as well.
-/
import Bluestreak.Timed

namespace Bluestreak

/-- The messages of the protocol (`Broadcast`, `ReceiveMessages`). -/
inductive Msg (Node Hash Payload : Type) where
  /-- A block. -/
  | block (B : Block Node Hash Payload)
  /-- `(advance, r)`: the sender has entered round `r`. -/
  | advance (r : ℕ)
  /-- Pull request for the prerequisites of a block. -/
  | pullBlock (B : Block Node Hash Payload)
  /-- Pull request for the data needed to advance to round `r`. -/
  | pullRound (r : ℕ)
  /-- Pull response: a set of blocks. -/
  | response (N : Set (Block Node Hash Payload))

/-- An execution: the blocks created, the local states over time, and the
messages sent and received. -/
structure Exec (Node Hash Payload : Type) where
  /-- All blocks created in the execution. -/
  G : Set (Block Node Hash Payload)
  /-- The instant in which a block is created. -/
  ctime : Block Node Hash Payload → ℕ
  /-- The creator's local DAG at the moment it creates the block. -/
  cdag : Block Node Hash Payload → Set (Block Node Hash Payload)
  /-- The local DAG of a node at an instant. -/
  dag : Node → ℕ → Set (Block Node Hash Payload)
  /-- The verified blocks a node has received up to an instant, whether they
  are in its local DAG or still wait for referenced blocks (`Suspended`). -/
  rcv : Node → ℕ → Set (Block Node Hash Payload)
  /-- The position of a block in the order in which a node added blocks to
  its local DAG. -/
  ins : Node → Block Node Hash Payload → ℕ
  /-- `Enters p r e`: node `p` enters round `r` in instant `e`. -/
  Enters : Node → ℕ → ℕ → Prop
  /-- `Sent p q m s`: node `p` sends message `m` to node `q` in instant `s`. -/
  Sent : Node → Node → Msg Node Hash Payload → ℕ → Prop
  /-- `Recvd q p m t`: node `q` receives message `m` from node `p` in instant `t`. -/
  Recvd : Node → Node → Msg Node Hash Payload → ℕ → Prop
  /-- The known bound on message delay after GST. -/
  Δ : ℕ
  /-- The global stabilization time. -/
  GST : ℕ

namespace Setup

variable {Node Hash Payload : Type} [Fintype Node] (S : Setup Node Hash Payload)

/-- Partial synchrony (§2): a message between honest nodes arrives within `Δ`
if it is sent after GST, and by `GST + Δ` if it is sent before. -/
structure Network (E : Exec Node Hash Payload) : Prop where
  /-- The delay bound is positive. -/
  pos : 1 ≤ E.Δ
  deliver : ∀ p q, p ∉ S.byz → q ∉ S.byz → ∀ m s, E.Sent p q m s →
    ∃ t, s < t ∧ t ≤ max s E.GST + E.Δ ∧ E.Recvd q p m t

/-- A set of blocks contains, with every block, the blocks it references. -/
def Closed (N : Set (Block Node Hash Payload)) : Prop :=
  ∀ X ∈ N, ∀ Y, S.Refs X Y → Y ∈ N

/-- The protocol rules followed by honest nodes. -/
structure Rules (E : Exec Node Hash Payload) : Prop where
  -- Blocks of honest nodes
  /-- An honest node creates at most one block per round. -/
  one : ∀ B ∈ E.G, ∀ B' ∈ E.G, B.author ∉ S.byz →
    B.author = B'.author → B.round = B'.round → B = B'
  /-- Honest nodes create valid blocks. -/
  valid : ∀ B ∈ E.G, B.author ∉ S.byz → S.Valid B
  /-- `CreateBlock`, `TryCreateBlock`: an honest node creates every block,
  except genesis blocks, by the rules of `Creation.lean`.  C2: the round
  timeout of `8Δ`, started when the node entered the round, has expired. -/
  create : ∀ B ∈ E.G, B.author ∉ S.byz → 1 ≤ B.round →
    S.Creates E.G E.ctime (∃ e, E.Enters B.author B.round e ∧ e + 8 * E.Δ ≤ E.ctime B)
      (E.cdag B) B
  /-- `ExecuteRound`: a node creates its round-`r` block after it has entered
  round `r`. -/
  entered : ∀ B ∈ E.G, B.author ∉ S.byz → 1 ≤ B.round →
    ∃ e, E.Enters B.author B.round e ∧ e ≤ E.ctime B
  -- Local DAGs
  /-- Local DAGs only grow. -/
  mono : ∀ p t t', t ≤ t' → E.dag p t ⊆ E.dag p t'
  /-- `AddToDAG`, `Verify`: the local DAG of an honest node contains only
  created, valid blocks, and with every block its references. -/
  view : ∀ p, p ∉ S.byz → ∀ t, S.View E.G (E.dag p t)
  /-- `AddToDAG`: a block is added after the blocks it references. -/
  causal : ∀ p, p ∉ S.byz → ∀ t, ∀ X ∈ E.dag p t, ∀ Y, S.Refs X Y → E.ins p Y < E.ins p X
  /-- `AddToDAG`: a received block is added to the local DAG as soon as the
  blocks it references are there. -/
  add : ∀ p, p ∉ S.byz → ∀ t, ∀ X ∈ E.rcv p t, (∀ Y, S.Refs X Y → Y ∈ E.dag p t) →
    X ∈ E.dag p t
  /-- Model convention: a block of an honest node is in a local DAG only at
  instants after its creation. -/
  later : ∀ p, p ∉ S.byz → ∀ t, ∀ X ∈ E.dag p t, X.author ∉ S.byz → 1 ≤ X.round →
    E.ctime X < t
  /-- Model convention (messages first): when a node creates a block, it has
  processed the messages that arrived up to that instant. -/
  sees : ∀ B ∈ E.G, B.author ∉ S.byz → 1 ≤ B.round → E.dag B.author (E.ctime B) ⊆ E.cdag B
  /-- A node keeps its local DAG, and its own block is in it from the next
  instant on. -/
  kept : ∀ B ∈ E.G, B.author ∉ S.byz → 1 ≤ B.round → ∀ t, E.ctime B < t →
    insert B (E.cdag B) ⊆ E.dag B.author t
  -- Rounds
  /-- `Execute`: every node starts in round 1. -/
  start : ∀ p, p ∉ S.byz → E.Enters p 1 0
  /-- A node enters a round once. -/
  enters_unique : ∀ p r e e', E.Enters p r e → E.Enters p r e' → e = e'
  /-- `TryAdvanceToNextRound`: a node enters round `r + 1` from round `r`,
  when it has created its round-`r` block (A2) and holds referenceable
  round-`r` blocks of `2f + 1` nodes (A1); its own block may be one of them.
  The blocks of the others have arrived by that instant; they may be
  referenceable only together with blocks the node created in that instant,
  which are in its local DAG from the next instant on. -/
  a1a2 : ∀ p, p ∉ S.byz → ∀ r e', 1 ≤ r → E.Enters p (r + 1) e' →
    (∃ e, e ≤ e' ∧ E.Enters p r e) ∧
    (∃ B ∈ E.G, B.author = p ∧ B.round = r ∧ E.ctime B ≤ e') ∧
    S.Quorum fun a => a = p ∨ ∃ X, X ∈ E.dag p e' ∧ S.Referenceable (E.dag p (e' + 1)) X ∧
      X.author = a ∧ X.round = r
  /-- `TryAdvanceToNextRound`: a node advances as soon as A1 and A2 hold. -/
  advance : ∀ p, p ∉ S.byz → ∀ r e t, E.Enters p r e → e ≤ t →
    (∃ B ∈ E.G, B.author = p ∧ B.round = r ∧ E.ctime B ≤ t) → S.CondC3 (E.dag p t) r →
    ∃ e', e' ≤ t ∧ E.Enters p (r + 1) e'
  /-- `TryCreateBlock`, C2: a node creates its block at the latest when its
  round timeout expires. -/
  timeout : ∀ p, p ∉ S.byz → ∀ r e, 1 ≤ r → E.Enters p r e →
    ∃ B ∈ E.G, B.author = p ∧ B.round = r ∧ E.ctime B ≤ e + 8 * E.Δ
  /-- `TryCreateBlock`, C3: a node creates its block as soon as it holds
  referenceable blocks of its round from `2f + 1` nodes. -/
  catchup : ∀ p, p ∉ S.byz → ∀ r e t, 1 ≤ r → E.Enters p r e → e ≤ t →
    S.CondC3 (E.dag p t) r → ∃ B ∈ E.G, B.author = p ∧ B.round = r ∧ E.ctime B ≤ t
  -- Messages
  /-- B2: a node broadcasts every block it creates. -/
  b2 : ∀ B ∈ E.G, B.author ∉ S.byz → 1 ≤ B.round → ∀ q, q ≠ B.author →
    E.Sent B.author q (.block B) (E.ctime B)
  /-- B1: a node broadcasts `(advance, r)` when it enters round `r`. -/
  b1 : ∀ p, p ∉ S.byz → ∀ r e, E.Enters p r e → ∀ q, q ≠ p → E.Sent p q (.advance r) e
  /-- `ReceiveMessages`, `Block`: a received valid block is kept. -/
  recv_block : ∀ p, p ∉ S.byz → ∀ q B a, E.Recvd p q (.block B) a → S.Valid B → B ∈ E.rcv p a
  /-- P1, P2 for a block: if the block cannot be referenced when the pull
  delay `Δ` has passed, the node sends a pull request to the sender.  (If no
  request is sent, the block is referenceable at that moment, possibly
  together with blocks the node created in that instant; hence `+ 1`.) -/
  pull_block : ∀ p, p ∉ S.byz → ∀ q B a, E.Recvd p q (.block B) a → S.Valid B →
    S.Referenceable (E.dag p (a + E.Δ + 1)) B ∨ E.Sent p q (.pullBlock B) (a + E.Δ)
  /-- `GatherMissingPrereqs` for a block, parts (a) and (b): the response
  holds the history of the block and the voting blocks, so that the block is
  referenceable among the blocks of the response.  The sender must be able
  to reference the block when the request arrives; it is enough that it
  could at an earlier instant. -/
  resp_block : ∀ q, q ∉ S.byz → ∀ p B u, E.Recvd q p (.pullBlock B) u →
    ∀ u', u' < u → S.Referenceable (E.dag q u') B →
    ∃ N, E.Sent q p (.response N) u ∧ N ⊆ E.dag q u ∧ S.Closed N ∧ S.Referenceable N B
  /-- P1, P2 for an advance message: if the node is still below round `r`
  when the pull delay `Δ` has passed, it sends a pull request to the sender. -/
  pull_round : ∀ p, p ∉ S.byz → ∀ q r a, E.Recvd p q (.advance r) a →
    (∃ e, e ≤ a + E.Δ ∧ E.Enters p r e) ∨ E.Sent p q (.pullRound r) (a + E.Δ)
  /-- `GatherMissingPrereqs` for a round: for every round `k < r` in which the
  sender holds referenceable blocks of `2f + 1` nodes, the response holds such
  blocks with their history and voting blocks.  As for `resp_block`, what the
  sender held at an earlier instant counts. -/
  resp_round : ∀ q, q ∉ S.byz → ∀ p r u, E.Recvd q p (.pullRound r) u → ∀ u', u' < u →
    ∃ N, E.Sent q p (.response N) u ∧ N ⊆ E.dag q u ∧ S.Closed N ∧
      ∀ k, k < r → S.CondC3 (E.dag q u') k → S.CondC3 N k
  /-- `ReceiveMessages`, `PullResponse`: the valid blocks of a response are
  kept. -/
  recv_response : ∀ p, p ∉ S.byz → ∀ q N t, E.Recvd p q (.response N) t →
    ∀ X ∈ N, S.Valid X → X ∈ E.rcv p t

end Setup

end Bluestreak
