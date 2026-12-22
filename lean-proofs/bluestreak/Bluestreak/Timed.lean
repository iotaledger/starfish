/-
Executions with a clock.  Definitions only; part of the trusted base of the
liveness proof under assumed synchronization (`Liveness.lean`).

Time is a natural number of instants.  Several things can happen in one
instant; ties are broken by the rule that a node first processes the messages
that arrive in an instant and then acts.

* `ctime B` is the instant in which `B` is created;
* `cdag B` is the local DAG of the creator of `B` at the moment it creates `B`;
* `dag p t` is the local DAG of `p` at instant `t`, after it has processed
  the messages that arrived up to `t` and before it acts in `t`;
* `enter p r` is the instant in which `p` enters round `r`.

`Protocol` collects protocol rules and basic facts about local DAGs.
`Synchronized` collects the facts that `Liveness.lean` assumes; they are
derived from partial synchrony and the pull pacemaker in `Synchrony.lean`.
-/
import Bluestreak.Creation

namespace Bluestreak

namespace Setup

variable {Node Hash Payload : Type} [Fintype Node] (S : Setup Node Hash Payload)

/-- Protocol rules and model facts; no synchrony. -/
structure Protocol (G : Set (Block Node Hash Payload)) (ctime : Block Node Hash Payload → ℕ)
    (cdag : Block Node Hash Payload → Set (Block Node Hash Payload))
    (dag : Node → ℕ → Set (Block Node Hash Payload)) (enter : Node → ℕ → ℕ) (Δ : ℕ) : Prop where
  /-- Local DAGs only grow. -/
  mono : ∀ p t t', t ≤ t' → dag p t ⊆ dag p t'
  /-- The local DAG of an honest node contains only created, valid blocks,
  and with every block its references. -/
  view : ∀ p, p ∉ S.byz → ∀ t, S.View G (dag p t)
  /-- An honest node creates every block, except genesis blocks, by the rules
  of `Creation.lean`.  C2: the round timeout of `8Δ`, started when the node
  entered the round, has expired. -/
  create : ∀ B ∈ G, B.author ∉ S.byz → 1 ≤ B.round →
    S.Creates G ctime (enter B.author B.round + 8 * Δ ≤ ctime B) (cdag B) B
  /-- Messages first: when a node creates a block, it has processed the
  messages that arrived up to that instant. -/
  sees : ∀ B ∈ G, B.author ∉ S.byz → 1 ≤ B.round → dag B.author (ctime B) ⊆ cdag B

/-- The synchronization facts, from round `r₀` on. -/
structure Synchronized (G : Set (Block Node Hash Payload))
    (ctime : Block Node Hash Payload → ℕ) (dag : Node → ℕ → Set (Block Node Hash Payload))
    (enter : Node → ℕ → ℕ) (Δ r₀ : ℕ) : Prop where
  /-- Round progress (`lem:round-progress`): every honest node creates a block
  in every round and enters the next round; by A2 it enters only after it has
  created the block. -/
  progress : ∀ p, p ∉ S.byz → ∀ r, r₀ ≤ r →
    ∃ B ∈ G, B.author = p ∧ B.round = r ∧ ctime B ≤ enter p (r + 1)
  /-- Round synchronicity (`lem:round-synchronicity`): all honest nodes enter
  a round within `4Δ`. -/
  sync : ∀ r, r₀ ≤ r → ∀ p q, p ∉ S.byz → q ∉ S.byz → enter p r ≤ enter q r + 4 * Δ
  /-- Dissemination: a block of an honest node is referenceable at every
  honest node `4Δ` after its creation (delivery within `Δ`, then pull). -/
  deliver : ∀ B ∈ G, B.author ∉ S.byz → r₀ ≤ B.round → ∀ p, p ∉ S.byz →
    S.Referenceable (dag p (ctime B + 4 * Δ)) B
  /-- Time advances with rounds: by any given instant only finitely many
  rounds have started. -/
  late : ∀ T, ∃ R, ∀ B ∈ G, B.author ∉ S.byz → R ≤ B.round → T ≤ ctime B

end Setup

end Bluestreak
