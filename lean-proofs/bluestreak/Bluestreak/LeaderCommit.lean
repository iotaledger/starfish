/-
Honest leaders are committed (`lem:consistent-leader-reference` and
`lem:honest-leader-commit` of the paper's "Full Liveness Proof"), from the
block-creation rules of `Creation.lean`.

Both lemmas go by induction on the creation time of the block.  In the C3
case the creator holds a referenceable block of the same round by an honest
node, created earlier, to which the induction hypothesis applies; the paper's
"first `f + 1` honest creators" argument is not needed.
-/
import Bluestreak.Creation
import Bluestreak.Progress

namespace Bluestreak

namespace Setup

variable {Node Hash Payload : Type} [Fintype Node] {S : Setup Node Hash Payload}
variable {G V D : Set (Block Node Hash Payload)} {ctime : Block Node Hash Payload → ℕ}
variable {B L X : Block Node Hash Payload} {r k r₀ : ℕ} {C2 : Prop}

/-- Every block in the history of a referenceable block is referenceable. -/
theorem Referenceable.of_reach (hX : S.Referenceable D X) (hD : S.View G D)
    (h : S.Reach X L) : S.Referenceable D L :=
  ⟨hD.mem_of_reach hX.1 h, fun C hC => hX.2 C (Relation.ReflTransGen.trans h hC)⟩

/-- A block with `2f + 1` votes in a local DAG is in that local DAG. -/
theorem Certified.mem (hD : S.View G D) (h : S.Certified D L) : L ∈ D := by
  obtain ⟨a, -, Vt, hVt, -, -, hv⟩ := Quorum.honest h
  exact hD.mem_of_refs hVt hv.refs

/-- All references of a valid leader block count as votes. -/
theorem Valid.voteRefs_eq (h : S.Valid B) (hl : B.author = S.leader B.round) :
    B.voteRefs = B.refs := by
  cases B with
  | genesis a => rfl
  | nonLeader r a s l c p => exact absurd hl h.1
  | leader r a anc c p => rfl

/-- A valid round-0 block is a genesis block and has no references. -/
theorem Valid.no_refs_of_round_zero (h : S.Valid B) (h0 : B.round = 0) : ¬ S.Refs B X := by
  cases B with
  | genesis a => simp [Refs, Block.refs]
  | nonLeader r a s l c p =>
    obtain ⟨-, Y, -, -, hY⟩ := h
    change r = 0 at h0
    exfalso
    omega
  | leader r a anc c p =>
    obtain ⟨-, -, ⟨Y, -, -, hY⟩, -⟩ := h
    change r = 0 at h0
    exfalso
    omega

/-- A block of the same round in the creator's local DAG is by another node. -/
theorem Creates.author_ne (hc : S.Creates G ctime C2 D B) (hG : S.Honest G) (hB : B ∈ G)
    (hBh : B.author ∉ S.byz) (hX : X ∈ D) (hr : X.round = B.round) : X.author ≠ B.author := by
  intro ha
  have hBX : B = X := hG.unique B hB X (hc.view.sub hX) hBh ha.symm hr.symm
  exact hc.fresh (by rw [hBX]; exact hX)

/-- An honest node that holds `2f + 1` votes for a proposal claims it. -/
theorem Creates.claims (hG : S.Honest G) (hc : S.Creates G ctime C2 D B)
    (hLr : L.round + 2 = B.round) (hLl : L.author = S.leader L.round)
    (hcert : S.Certified D L) : S.Claims B L := by
  obtain ⟨L', -, hr', hl', hcert', hB⟩ := hc.cert L (hcert.mem hc.view) hLr hLl hcert
  have hrr : L.round = L'.round := by omega
  have : L = L' := (hcert.mono hc.view.sub).unique hG (hcert'.mono hc.view.sub) hrr
    (by rw [hLl, hl', hrr])
  rw [this]
  exact hB

/-- An honest node votes for the previous-round leader block if its local DAG
has exactly one referenceable candidate.  For a non-leader block this is the
rule for the `leader` field; for a leader block it follows from the rule for
`ancestors`, because no earlier block of the node can reference a block of
the previous round. -/
theorem Creates.votes (hG : S.Honest G) (hrun : S.HonestRun G ctime r₀) (hB : B ∈ G)
    (hBh : B.author ∉ S.byz) (hc : S.Creates G ctime C2 D B) (hL : S.Referenceable D L)
    (hLr : L.round + 1 = B.round) (hLl : L.author = S.leader L.round)
    (huniq : ∀ L', S.Referenceable D L' → L'.round = L.round → L'.author = L.author → L' = L) :
    S.Votes B L := by
  by_cases hl : B.author = S.leader B.round
  · have hnot : ¬ ∃ P ∈ G, P.author = B.author ∧ P.round < B.round ∧ S.Refs P L := by
      rintro ⟨P, hP, hPa, hPr, hPL⟩
      have hPh : P.author ∉ S.byz := by rw [hPa]; exact hBh
      rcases Nat.eq_zero_or_pos P.round with h0 | h1
      · exact (hG.valid P hP hPh).no_refs_of_round_zero h0 hPL
      · obtain ⟨DP, hcP⟩ := hrun P hP hPh h1
        have := (hcP.refs L hPL).2
        omega
    have hcand : S.Candidate G D B L := ⟨hL, by omega, hnot⟩
    obtain ⟨C', hC', hC'a, hC'ref, hmax⟩ := hc.anc hl L hcand
    have h1 := hmax L hcand rfl
    have h2 := hC'.2.1
    have hC'L : C' = L := huniq C' hC'.1 (by omega) hC'a
    rw [hC'L] at hC'ref
    show S.hash L ∈ B.voteRefs
    rw [(hG.valid B hB hBh).voteRefs_eq hl]
    exact hC'ref
  · exact hc.vote hl L hL hLr hLl huniq

/-- `lem:consistent-leader-reference`: every honest block of the next round
votes for the block of an honest leader. -/
theorem votes_honest_leader (hG : S.Honest G) (hrun : S.HonestRun G ctime r₀)
    (hL : L ∈ G) (hLh : L.author ∉ S.byz) (hLl : L.author = S.leader L.round)
    (hr₀ : r₀ ≤ L.round + 1) :
    ∀ B ∈ G, B.author ∉ S.byz → B.round = L.round + 1 → S.Votes B L := by
  suffices H : ∀ n, ∀ B ∈ G, ctime B = n → B.author ∉ S.byz → B.round = L.round + 1 →
      S.Votes B L from fun B hB => H _ B hB rfl
  intro n
  induction n using Nat.strong_induction_on with
  | _ n ih =>
    intro B hB hn hBh hBr
    obtain ⟨D, hc⟩ := hrun B hB hBh (by omega)
    -- it is enough that `L` is referenceable when `B` is created
    have key : S.Referenceable D L → S.Votes B L := fun hLref =>
      hc.votes hG hrun hB hBh hLref (by omega) hLl fun L' hL' hr ha =>
        (hG.unique L hL L' (hc.view.sub hL'.1) hLh ha.symm hr.symm).symm
    rcases hc.cond with ⟨⟨X, hX, hXr, hXa⟩, -⟩ | htimely | hC3
    · -- C1: the referenceable leader block is `L`
      have hr : X.round = L.round := by omega
      have hXL : L = X := hG.unique L hL X (hc.view.sub hX.1) hLh (by rw [hLl, hXa, hr]) hr.symm
      subst hXL
      exact key hX
    · -- C2
      exact key (htimely (by omega) L hL hLh (by omega))
    · -- C3: an honest block of the same round, created earlier, votes for `L`
      obtain ⟨a, hna, X, hX, hXa, hXr⟩ := Quorum.honest hC3
      have hXh : X.author ∉ S.byz := by rw [hXa]; exact hna
      have hv : S.Votes X L := ih (ctime X)
        (by rw [← hn]; exact hc.earlier X hX.1 hXh (hc.author_ne hG hB hBh hX.1 hXr)) X
        (hc.view.sub hX.1) rfl hXh (by omega)
      exact key (hX.of_reach hc.view (Relation.ReflTransGen.single hv.refs))

/-- `lem:honest-leader-commit`, first part: every honest round-`(r+2)` block
makes a certificate claim for the round-`r` block of an honest leader. -/
theorem claims_honest_leader (hG : S.Honest G) (hrun : S.HonestRun G ctime r₀)
    (hL : L ∈ G) (hLh : L.author ∉ S.byz) (hLl : L.author = S.leader L.round)
    (hr₀ : r₀ ≤ L.round + 1)
    (hex : ∀ a, a ∉ S.byz → ∃ Vt ∈ G, Vt.author = a ∧ Vt.round = L.round + 1) :
    ∀ B ∈ G, B.author ∉ S.byz → B.round = L.round + 2 → S.Claims B L := by
  have hvote := votes_honest_leader hG hrun hL hLh hLl hr₀
  suffices H : ∀ n, ∀ B ∈ G, ctime B = n → B.author ∉ S.byz → B.round = L.round + 2 →
      S.Claims B L from fun B hB => H _ B hB rfl
  intro n
  induction n using Nat.strong_induction_on with
  | _ n ih =>
    intro B hB hn hBh hBr
    obtain ⟨D, hc⟩ := hrun B hB hBh (by omega)
    -- it is enough that the creator holds `2f + 1` votes for `L`
    have key : S.Certified D L → S.Claims B L := fun h => hc.claims hG (by omega) hLl h
    rcases hc.cond with ⟨-, hlt | ⟨L₀, hr₁, hl₀, hq⟩ | ⟨r₁, hr₁, hskip⟩⟩ | htimely | hC3
    · exact absurd hlt (by omega)
    · -- C1, vote option: the proposal with `2f + 1` votes is `L`
      have hcert : S.Certified D L₀ :=
        Quorum.mono hq fun a ⟨Vt, hVt, ha, hr, hv⟩ => ⟨Vt, hVt.1, ha, hr, hv⟩
      obtain ⟨a, hna, Vt, hVt, hVa, hVr, hv⟩ := Quorum.honest hcert
      have hVh : Vt.author ∉ S.byz := by rw [hVa]; exact hna
      have hVG := hc.view.sub hVt
      have hrr : L.round = L₀.round := by omega
      have hLL : L = L₀ := (hG.valid Vt hVG hVh).vote_unique (hvote Vt hVG hVh (by omega)) hv
        (by rw [hLl, hl₀, hrr])
      subst hLL
      exact key hcert
    · -- C1, skip option: impossible, the honest blocks all vote for `L`
      obtain ⟨hq, hall⟩ := hskip
      obtain ⟨a, hna, Vt, hVt, hVa, hVr⟩ := Quorum.honest hq
      have hvL := hvote Vt (hc.view.sub hVt) (by rw [hVa]; exact hna) (by omega)
      have hLD : L ∈ D := hc.view.mem_of_refs hVt hvL.refs
      have hLr : L.round = r₁ := by omega
      obtain ⟨a', hna', Vt', hVt', hVa', hVr', hnv⟩ :=
        Quorum.honest (hall L hLD ⟨hLr, by rw [hLl, hLr]⟩)
      exact absurd (hvote Vt' (hc.view.sub hVt') (by rw [hVa']; exact hna') hVr') hnv
    · -- C2: all honest round-`(r+1)` blocks are in the local DAG
      have ht := htimely (by omega)
      refine key (quorum_of_honest fun a ha => ?_)
      obtain ⟨Vt, hVt, hVa, hVr⟩ := hex a ha
      have hVh : Vt.author ∉ S.byz := by rw [hVa]; exact ha
      exact ⟨Vt, (ht Vt hVt hVh (by omega)).1, hVa, hVr, hvote Vt hVt hVh hVr⟩
    · -- C3: an honest block of the same round, created earlier, claims `L`,
      -- and it is referenceable, so its claim is locally provable
      obtain ⟨a, hna, X, hX, hXa, hXr⟩ := Quorum.honest hC3
      have hXh : X.author ∉ S.byz := by rw [hXa]; exact hna
      have hXc : S.Claims X L := ih (ctime X)
        (by rw [← hn]; exact hc.earlier X hX.1 hXh (hc.author_ne hG hB hBh hX.1 hXr)) X
        (hc.view.sub hX.1) rfl hXh (by omega)
      exact key (hX.2 X .refl L hXc)

/-- `lem:honest-leader-commit`: a local DAG that holds the round-`(r+2)` block
of every honest node directly commits the round-`r` block of an honest
leader. -/
theorem honest_leader_commit (hG : S.Honest G) (hrun : S.HonestRun G ctime r₀)
    (hV : S.View G V) (hL : L ∈ G) (hLh : L.author ∉ S.byz) (hp : S.IsProposal L r)
    (hr₀ : r₀ ≤ r + 1)
    (hex : ∀ a, a ∉ S.byz → ∃ Vt ∈ G, Vt.author = a ∧ Vt.round = r + 1)
    (hall : ∀ a, a ∉ S.byz → ∃ B ∈ V, B.author = a ∧ B.round = r + 2) :
    S.Decides V r (.commit L) := by
  obtain ⟨rfl, hLl⟩ := hp
  have hLl' : L.author = S.leader L.round := hLl
  have hvote := votes_honest_leader hG hrun hL hLh hLl' hr₀
  have hclaim := claims_honest_leader hG hrun hL hLh hLl' hr₀ hex
  -- `L ∈ V`: the round-`(r+1)` block of `L`'s author is in `V` and votes for `L`
  have hLV : L ∈ V := by
    obtain ⟨B, hB, hBa, hBr⟩ := hall L.author hLh
    obtain ⟨X, hX, -, hXa, hXr⟩ := hV.self_chain (k := L.round + 1) 1 hB (by omega)
    exact hV.mem_of_refs hX
      (hvote X (hV.sub hX) (by rw [hXa, hBa]; exact hLh) hXr).refs
  refine .of_honest_claims hLV ⟨rfl, hLl⟩ fun a ha => ?_
  obtain ⟨B, hB, hBa, hBr⟩ := hall a ha
  exact ⟨B, hB, hBa, hBr, hclaim B (hV.sub hB) (by rw [hBa]; exact ha) hBr⟩

/-- `lem:all-leader-slots-decided`: if rounds `k`, `k + 1`, `k + 2` have
honest leaders and the local DAG holds every honest node's blocks of rounds
`k` to `k + 4`, then every slot up to `k + 2` is decided. -/
theorem decided_of_three_honest (hG : S.Honest G) (hrun : S.HonestRun G ctime r₀)
    (hV : S.View G V) (h0 : S.leader k ∉ S.byz) (h1 : S.leader (k + 1) ∉ S.byz)
    (h2 : S.leader (k + 2) ∉ S.byz) (hr₀ : r₀ ≤ k + 1)
    (hall : ∀ a, a ∉ S.byz → ∀ ρ, k ≤ ρ → ρ ≤ k + 4 → ∃ B ∈ V, B.author = a ∧ B.round = ρ) :
    ∀ j ≤ k + 2, ∃ d, S.Decides V j d := by
  -- the slot of an honest leader of round `ρ ∈ {k, k+1, k+2}` is committed
  have commit : ∀ ρ, k ≤ ρ → ρ ≤ k + 2 → S.leader ρ ∉ S.byz →
      ∃ L, S.Decides V ρ (.commit L) := by
    intro ρ h₁ h₂ hh
    obtain ⟨L, hL, hLa, hLr⟩ := hall _ hh ρ h₁ (by omega)
    refine ⟨L, honest_leader_commit hG hrun hV (hV.sub hL) (by rw [hLa]; exact hh)
      ⟨hLr, hLa⟩ (by omega) (fun a ha => ?_)
      (fun a ha => hall a ha (ρ + 2) (by omega) (by omega))⟩
    obtain ⟨Vt, hVt, hVa, hVr⟩ := hall a ha (ρ + 1) (by omega) (by omega)
    exact ⟨Vt, hV.sub hVt, hVa, hVr⟩
  obtain ⟨L₀, hd₀⟩ := commit k le_rfl (by omega) h0
  obtain ⟨L₁, hd₁⟩ := commit (k + 1) (by omega) (by omega) h1
  obtain ⟨L₂, hd₂⟩ := commit (k + 2) (by omega) le_rfl h2
  exact Decides.all_below ⟨_, hd₀⟩ ⟨_, hd₁⟩ hd₂

end Setup

end Bluestreak
