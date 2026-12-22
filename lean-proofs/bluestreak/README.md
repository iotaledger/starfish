# Bluestreak in Lean 4

Machine-checked proofs for Bluestreak: safety of the commit rule, and
liveness under partial synchrony. They follow the "Full Safety Proof" and
"Full Liveness Proof" appendices of the paper.

## Build and check

```
lake exe cache get   # prebuilt Mathlib, several GB
lake build
lake env lean Bluestreak/Audit.lean
```

The last command prints the axioms each main theorem depends on. It must list
only `propext`, `Classical.choice` and `Quot.sound`.

## Files

The first four files contain definitions only. Read them to judge what the
theorems say.

| File | Content |
|---|---|
| `Bluestreak/Model.lean` | Blocks, local DAGs, the commit rule, the output sequence, and the safety assumptions on honest nodes (`Honest`). |
| `Bluestreak/Creation.lean` | Referenceable blocks, the block-creation conditions C1 to C3, and the rules for references and the `cert` field. |
| `Bluestreak/Timed.lean` | Executions with a clock, and the synchronization facts (`Synchronized`) used as an intermediate step. |
| `Bluestreak/Network.lean` | Messages, the partial-synchrony assumption (`Network`) and the protocol rules including the pull pacemaker (`Rules`). |
| `Bluestreak/Safety.lean` | Safety: two honest local DAGs decide every leader slot the same way and their outputs are prefix-consistent. |
| `Bluestreak/Progress.lean` | The part of the liveness argument that needs no clock. |
| `Bluestreak/LeaderCommit.lean` | Honest leaders are committed, from the block-creation rules. |
| `Bluestreak/Liveness.lean` | Liveness from the synchronization facts. |
| `Bluestreak/Synchrony.lean` | The synchronization facts from `Network` and `Rules`, and the final liveness theorem. |
| `Bluestreak/Witness.lean` | An infinite all-honest execution that satisfies all hypotheses, with the liveness theorem applied to it. |
| `Bluestreak/Audit.lean` | Axiom audit. |

## Status

**Safety** (`safety` in `Safety.lean`) is proved from `Honest`, and `Honest`
is derived from the protocol rules (`Rules.honest`).

**Liveness** (`liveness` in `Synchrony.lean`): the payload of every block
created by an honest node is eventually in the output of every honest node.
Its hypotheses are:

- `Network`: a message between honest nodes arrives within `Δ` if sent after
  GST, and by `GST + Δ` if sent before;
- `Rules`: the protocol rules, one field per pseudocode handler or model
  convention;
- a round-robin leader schedule and `f ≥ 1`;
- `lin L` lists the causal history of `L`.

The proof goes through the facts of `Synchronized` (round progress, round
synchronicity within `4Δ`, dissemination within `4Δ`, time advances with
rounds), which `Synchrony.lean` derives and `Liveness.lean` uses.

## What is not modelled

- The commit rule is a relation (`Decides`). That the pseudocode's
  `TryDecide` reaches every decision the relation allows is not proved.
- Time is a natural number of instants. A message sent in an instant arrives
  in a later one; within an instant a node first processes arriving messages
  and then does everything it is able to do.
- A pull response is described by what the receiver can do with it, as in the
  paper. The sender's filter of blocks the receiver is known to have is not
  modelled, and neither is part (c) of the response (the blocks behind the
  sender's own creation condition).
- Hashes are injective and signatures unforgeable by assumption.
- The witness execution is all-honest and uses neither pull nor the
  conditions C1 and C3. It shows that the hypotheses are consistent, nothing
  more.
