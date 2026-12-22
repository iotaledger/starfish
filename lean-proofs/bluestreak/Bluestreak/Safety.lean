/-
Safety of Bluestreak's commit rule: any two honest local DAGs decide every
leader slot the same way, and their output sequences are prefix-consistent.

Lemma names in comments (`lem:…`, `cor:…`) are the labels of the paper's
"Full Safety Proof" appendix.
-/
import Bluestreak.Model

namespace Bluestreak

namespace Block

variable {Node Hash Payload : Type}

theorem voteRefs_subset (B : Block Node Hash Payload) : B.voteRefs ⊆ B.refs := by
  cases B <;> simp [voteRefs, refs]

end Block

namespace Setup

variable {Node Hash Payload : Type} [Fintype Node] {S : Setup Node Hash Payload}
variable {G V V₁ V₂ : Set (Block Node Hash Payload)}
variable {A B L L' X : Block Node Hash Payload} {r k k₁ k₂ : ℕ}

theorem Votes.refs (h : S.Votes B L) : S.Refs B L := B.voteRefs_subset h

/-! ### Quorums -/

/-- Two quorums share an honest node. -/
theorem Quorum.inter {P Q : Node → Prop} (hP : S.Quorum P) (hQ : S.Quorum Q) :
    ∃ a, a ∉ S.byz ∧ P a ∧ Q a := by
  classical
  obtain ⟨Q₁, hc₁, hP₁⟩ := hP
  obtain ⟨Q₂, hc₂, hP₂⟩ := hQ
  have h1 := Finset.card_inter_add_card_union Q₁ Q₂
  have h2 : (Q₁ ∪ Q₂).card ≤ Fintype.card Node := Finset.card_le_univ _
  have h3 := S.card_nodes
  have h4 := S.byz_card
  have h5 : S.byz.card < (Q₁ ∩ Q₂).card := by omega
  obtain ⟨a, ha, hna⟩ := Finset.exists_mem_notMem_of_card_lt_card h5
  exact ⟨a, hna, hP₁ a (Finset.mem_inter.mp ha).1, hP₂ a (Finset.mem_inter.mp ha).2⟩

theorem Quorum.honest {P : Node → Prop} (hP : S.Quorum P) : ∃ a, a ∉ S.byz ∧ P a := by
  obtain ⟨a, ha, hPa, -⟩ := Quorum.inter hP hP
  exact ⟨a, ha, hPa⟩

theorem Quorum.mono {P Q : Node → Prop} (hP : S.Quorum P) (h : ∀ a, P a → Q a) :
    S.Quorum Q := by
  obtain ⟨Q₁, hc, hQ⟩ := hP
  exact ⟨Q₁, hc, fun a ha => h a (hQ a ha)⟩

theorem Certified.mono (h : S.Certified V₁ L) (hsub : V₁ ⊆ V₂) : S.Certified V₂ L :=
  Quorum.mono h fun _ ⟨B, hB, h⟩ => ⟨B, hsub hB, h⟩

/-! ### Views and valid blocks -/

theorem View.mem_of_refs (hV : S.View G V) (hB : B ∈ V) (h : S.Refs B X) : X ∈ V := by
  obtain ⟨X', hX', hh⟩ := hV.closed B hB _ h
  rwa [S.hash_inj hh] at hX'

/-- A local DAG contains the causal history of each of its blocks. -/
theorem View.mem_of_reach (hV : S.View G V) (hB : B ∈ V) (h : S.Reach B X) : X ∈ V := by
  induction h with
  | refl => exact hB
  | tail _ hstep ih => exact hV.mem_of_refs ih hstep

/-- A valid block of round `≥ 1` references its author's previous block. -/
theorem Valid.self_parent (h : S.Valid B) (hr : 1 ≤ B.round) :
    ∃ P, S.Refs B P ∧ P.author = B.author ∧ P.round + 1 = B.round := by
  cases B with
  | genesis a => simp [Block.round] at hr
  | nonLeader r a s l c p =>
    obtain ⟨-, P, hP, ha, hr'⟩ := h
    exact ⟨P, by simp [Refs, Block.refs, hP], ha, hr'⟩
  | leader r a anc c p =>
    obtain ⟨-, -, ⟨P, hP, ha, hr'⟩, -⟩ := h
    exact ⟨P, hP, ha, hr'⟩

/-- A valid block votes for at most one block of any given author. -/
theorem Valid.vote_unique (h : S.Valid B) (hL : S.Votes B L) (hL' : S.Votes B L')
    (ha : L.author = L'.author) : L = L' := by
  cases B with
  | genesis a => simp [Votes, Block.voteRefs] at hL
  | nonLeader r a s l c p =>
    simp only [Votes, Block.voteRefs, Option.mem_toList] at hL hL'
    exact S.hash_inj (Option.some.inj (hL.symm.trans hL'))
  | leader r a anc c p => exact h.2.1 L L' hL hL' ha

/-- A valid leader block references round-`(r-1)` blocks of `2f + 1` nodes. -/
theorem Valid.leader_quorum (h : S.Valid B) (hl : B.author = S.leader B.round)
    (hr : 1 ≤ B.round) :
    S.Quorum fun a => ∃ X, S.Refs B X ∧ X.author = a ∧ X.round + 1 = B.round := by
  cases B with
  | genesis a => simp [Block.round] at hr
  | nonLeader r a s l c p => exact absurd hl h.1
  | leader r a anc c p => exact h.2.2.2

/-- Following self references from a block of a local DAG reaches its author's
block of every earlier round. -/
theorem View.self_chain (hV : S.View G V) :
    ∀ (d : ℕ) {B : Block Node Hash Payload}, B ∈ V → k + d = B.round →
      ∃ X ∈ V, S.Reach B X ∧ X.author = B.author ∧ X.round = k := by
  intro d
  induction d with
  | zero => intro B hB h; exact ⟨B, hB, .refl, rfl, by omega⟩
  | succ d ih =>
    intro B hB h
    obtain ⟨P, hP, ha, hr⟩ := (hV.valid B hB).self_parent (by omega)
    obtain ⟨X, hX, hreach, hXa, hXr⟩ := ih (hV.mem_of_refs hB hP) (by omega)
    exact ⟨X, hX, .head hP hreach, hXa.trans ha, hXr⟩

/-! ### Certified blocks -/

/-- `lem:unique-cert`: at most one block per leader slot is certified. -/
theorem Certified.unique (hG : S.Honest G) (h : S.Certified G L) (h' : S.Certified G L')
    (hr : L.round = L'.round) (ha : L.author = L'.author) : L = L' := by
  obtain ⟨a, hna, ⟨B, hB, hBa, hBr, hv⟩, ⟨B', hB', hB'a, hB'r, hv'⟩⟩ := Quorum.inter h h'
  have hBh : B.author ∉ S.byz := by rw [hBa]; exact hna
  have : B = B' := hG.unique B hB B' hB' hBh (hBa.trans hB'a.symm) (by omega)
  subst this
  exact (hG.valid B hB hBh).vote_unique hv hv' ha

/-- A certificate claim is backed by `2f + 1` votes if the claiming block lies
in the causal history of an honest block. -/
theorem Claims.certified (hG : S.Honest G) {H : Block Node Hash Payload} (hH : H ∈ G)
    (hHh : H.author ∉ S.byz) (hreach : S.Reach H B) (hc : S.Claims B L) :
    S.Certified G L :=
  hG.claims H hH hHh B hreach L hc

/-- `lem:direct-commit-cert`: a directly committed leader block is certified. -/
theorem DirectCommit.certified (hG : S.Honest G) (hV : S.View G V)
    (h : S.DirectCommit V L) : S.Certified G L := by
  obtain ⟨a, hna, B, hB, hBa, -, hc⟩ := Quorum.honest h
  exact hc.certified hG (hV.sub hB) (by rw [hBa]; exact hna) .refl

theorem Decides.commit_mem (h : S.Decides V r (.commit L)) : L ∈ V ∧ S.IsProposal L r := by
  cases h with
  | directCommit hL hp _ => exact ⟨hL, hp⟩
  | indirectCommit _ _ _ hL hp _ => exact ⟨hL, hp⟩

theorem Decides.certified_aux (hG : S.Honest G) (hV : S.View G V)
    {d : Decision Node Hash Payload} (h : S.Decides V r d) :
    ∀ L, d = .commit L → S.Certified G L := by
  induction h with
  | directCommit hL hp hdc =>
    intro L' hL'
    cases hL'
    exact hdc.certified hG hV
  | directSkip _ => intro L' hL'; cases hL'
  | indirectCommit hr hskip hA hL hp hlink ih_skip ih_A =>
    -- `lem:indirect-commit-cert`: an honest voter for the certified anchor
    -- has verified every claim in the anchor's history
    intro L' hL'
    cases hL'
    obtain ⟨B, hreach, -, hc⟩ := hlink
    obtain ⟨a, hna, Bv, hBv, hBva, -, hvote⟩ := Quorum.honest (ih_A _ rfl)
    exact hc.certified hG hBv (by rw [hBva]; exact hna) (.head hvote.refs hreach)
  | indirectSkip _ _ _ _ _ _ => intro L' hL'; cases hL'

/-- `lem:commit-cert`: a committed leader block is certified. -/
theorem Decides.certified (hG : S.Honest G) (hV : S.View G V)
    (h : S.Decides V r (.commit L)) : S.Certified G L :=
  h.certified_aux hG hV L rfl

/-- `cor:same-commit`: no two honest nodes commit distinct leader blocks for
the same slot. -/
theorem Decides.commit_unique (hG : S.Honest G) (hV₁ : S.View G V₁) (hV₂ : S.View G V₂)
    (h₁ : S.Decides V₁ r (.commit L)) (h₂ : S.Decides V₂ r (.commit L')) : L = L' := by
  obtain ⟨-, p₁⟩ := h₁.commit_mem
  obtain ⟨-, p₂⟩ := h₂.commit_mem
  exact (h₁.certified hG hV₁).unique hG (h₂.certified hG hV₂)
    (p₁.1.trans p₂.1.symm) (p₁.2.trans p₂.2.symm)

/-- `lem:no-direct-proposal-skip` and `lem:no-direct-slot-skip`: a slot with a
certified proposal cannot be directly skipped. -/
theorem Certified.not_directSkipSlot (hG : S.Honest G) (hV : S.View G V)
    (hc : S.Certified G L) (hp : S.IsProposal L r) : ¬ S.DirectSkipSlot V r := by
  rintro ⟨hq, hall⟩
  -- an honest voter for `L` has its round-`(r+1)` block in `V`, so `L ∈ V`
  obtain ⟨a, hna, ⟨Bv, hBv, hBva, hBvr, hvote⟩, ⟨B, hB, hBa, hBr⟩⟩ := Quorum.inter hc hq
  have : Bv = B := hG.unique Bv hBv B (hV.sub hB) (by rw [hBva]; exact hna)
    (hBva.trans hBa.symm) (by rw [hBvr, hBr, hp.1])
  subst this
  have hL : L ∈ V := hV.mem_of_refs hB hvote.refs
  -- `L` is then directly skipped, but voters and non-voters intersect
  obtain ⟨a', hna', ⟨B₁, hB₁, hB₁a, hB₁r, hv₁⟩, ⟨B₂, hB₂, hB₂a, hB₂r, hnv⟩⟩ :=
    Quorum.inter hc (hall L hL hp)
  have : B₁ = B₂ := hG.unique B₁ hB₁ B₂ (hV.sub hB₂) (by rw [hB₁a]; exact hna')
    (hB₁a.trans hB₂a.symm) (by rw [hB₁r, hB₂r])
  subst this
  exact hnv hv₁

/-! ### Anchors -/

/-- A leader block `A` of a local DAG has, in its causal history, the
round-`k` block of some honest node out of any quorum of round-`k` authors,
for every `k` below `A`'s round. -/
theorem anchor_meets_quorum (hG : S.Honest G) (hV : S.View G V) (hA : A ∈ V)
    (hAl : A.author = S.leader A.round) (hk : k + 1 ≤ A.round)
    {P : Block Node Hash Payload → Prop}
    (hq : S.Quorum fun a => ∃ B ∈ G, B.author = a ∧ B.round = k ∧ P B) :
    ∃ B ∈ V, S.Reach A B ∧ B.round = k ∧ P B := by
  have hlq := (hV.valid A hA).leader_quorum hAl (by omega)
  obtain ⟨a, hna, ⟨X, hX, hXa, hXr⟩, ⟨B, hB, hBa, hBr, hPB⟩⟩ := Quorum.inter hlq hq
  obtain ⟨Y, hY, hreach, hYa, hYr⟩ :=
    hV.self_chain (k := k) (X.round - k) (hV.mem_of_refs hA hX) (by omega)
  have : Y = B := hG.unique Y (hV.sub hY) B hB (by rw [hYa, hXa]; exact hna)
    (by rw [hYa, hXa, hBa]) (by omega)
  subst this
  exact ⟨Y, hY, .head hX hreach, hYr, hPB⟩

/-- A certified block from at least two rounds below a leader block `A` of a
local DAG is in that local DAG. -/
theorem Certified.mem_of_anchor (hG : S.Honest G) (hV : S.View G V) (hA : A ∈ V)
    (hAl : A.author = S.leader A.round) (hc : S.Certified G L)
    (hr : L.round + 2 ≤ A.round) : L ∈ V := by
  obtain ⟨B, hB, -, -, hv⟩ :=
    anchor_meets_quorum (P := fun B => S.Votes B L) hG hV hA hAl (by omega) hc
  exact hV.mem_of_refs hB hv.refs

/-- `lem:no-skip`, core step: the history of an anchor at least three rounds
above a directly committed block contains a certificate claim for it. -/
theorem DirectCommit.certLink_of_anchor (hG : S.Honest G) (hV₁ : S.View G V₁)
    (hV₂ : S.View G V₂) (hA : A ∈ V₂) (hAl : A.author = S.leader A.round)
    (hdc : S.DirectCommit V₁ L) (hr : L.round + 3 ≤ A.round) : S.CertLink A L := by
  have hq : S.Quorum fun a => ∃ B ∈ G, B.author = a ∧ B.round = L.round + 2 ∧ S.Claims B L :=
    Quorum.mono hdc fun _ ⟨B, hB, h⟩ => ⟨B, hV₁.sub hB, h⟩
  obtain ⟨B, -, hreach, hBr, hc⟩ := anchor_meets_quorum hG hV₂ hA hAl (by omega) hq
  exact ⟨B, hreach, hBr, hc⟩

theorem IsProposal.leader_eq (h : S.IsProposal A r) : A.author = S.leader A.round := by
  rw [h.1]; exact h.2

/-! ### Consistent decisions -/

/-- `lem:consistent`: two honest local DAGs never decide a leader slot
differently. -/
theorem Decides.unique (hG : S.Honest G) (hV₁ : S.View G V₁) (hV₂ : S.View G V₂)
    {d₁ : Decision Node Hash Payload} (h₁ : S.Decides V₁ r d₁) :
    ∀ {d₂ : Decision Node Hash Payload}, S.Decides V₂ r d₂ → d₁ = d₂ := by
  induction h₁ with
  | directCommit hL hp hdc =>
    intro d₂ h₂
    have h₁ := Decides.directCommit hL hp hdc
    cases h₂ with
    | directCommit hL₂ hp₂ hdc₂ =>
      rw [h₁.commit_unique hG hV₁ hV₂ (.directCommit hL₂ hp₂ hdc₂)]
    | directSkip hds => exact absurd hds ((h₁.certified hG hV₁).not_directSkipSlot hG hV₂ hp)
    | indirectCommit hr₂ hskip₂ hA₂ hL₂ hp₂ hlink₂ =>
      rw [h₁.commit_unique hG hV₁ hV₂ (.indirectCommit hr₂ hskip₂ hA₂ hL₂ hp₂ hlink₂)]
    | indirectSkip hr₂ hskip₂ hA₂ hno₂ =>
      -- `lem:no-skip`
      obtain ⟨hA₂V, pA₂⟩ := hA₂.commit_mem
      have hAr := pA₂.1
      have hLr := hp.1
      have hLV₂ := (h₁.certified hG hV₁).mem_of_anchor hG hV₂ hA₂V pA₂.leader_eq (by omega)
      exact absurd
        (hdc.certLink_of_anchor hG hV₁ hV₂ hA₂V pA₂.leader_eq (by omega)) (hno₂ _ hLV₂ hp)
  | directSkip hds =>
    intro d₂ h₂
    cases h₂ with
    | directCommit hL₂ hp₂ hdc₂ =>
      exact absurd hds ((hdc₂.certified hG hV₂).not_directSkipSlot hG hV₁ hp₂)
    | directSkip _ => rfl
    | indirectCommit hr₂ hskip₂ hA₂ hL₂ hp₂ hlink₂ =>
      have h₂ := Decides.indirectCommit hr₂ hskip₂ hA₂ hL₂ hp₂ hlink₂
      exact absurd hds ((h₂.certified hG hV₂).not_directSkipSlot hG hV₁ hp₂)
    | indirectSkip _ _ _ _ => rfl
  | @indirectCommit r r₁ A₁ L₁ hr hskip hA hL hp hlink ih_skip ih_A =>
    intro d₂ h₂
    have h₁ := Decides.indirectCommit hr hskip hA hL hp hlink
    cases h₂ with
    | directCommit hL₂ hp₂ hdc₂ =>
      rw [h₁.commit_unique hG hV₁ hV₂ (.directCommit hL₂ hp₂ hdc₂)]
    | directSkip hds => exact absurd hds ((h₁.certified hG hV₁).not_directSkipSlot hG hV₂ hp)
    | indirectCommit hr₂ hskip₂ hA₂ hL₂ hp₂ hlink₂ =>
      rw [h₁.commit_unique hG hV₁ hV₂ (.indirectCommit hr₂ hskip₂ hA₂ hL₂ hp₂ hlink₂)]
    | @indirectSkip _ r₂ A₂ hr₂ hskip₂ hA₂ hno₂ =>
      rcases lt_trichotomy r₁ r₂ with hlt | heq | hgt
      · -- `V₂` skips the slot that `V₁` uses as anchor
        cases ih_A (hskip₂ r₁ hr hlt)
      · -- same anchor round, hence the same anchor block
        subst heq
        cases ih_A hA₂
        obtain ⟨hAV, pA⟩ := hA₂.commit_mem
        have hAr := pA.1
        have hLr := hp.1
        have hLV₂ := (h₁.certified hG hV₁).mem_of_anchor hG hV₂ hAV pA.leader_eq (by omega)
        exact absurd hlink (hno₂ _ hLV₂ hp)
      · -- `V₁` skips the slot that `V₂` uses as anchor
        cases ih_skip r₂ hr₂ hgt hA₂
  | @indirectSkip r r₁ A₁ hr hskip hA hno ih_skip ih_A =>
    intro d₂ h₂
    cases h₂ with
    | directCommit hL₂ hp₂ hdc₂ =>
      obtain ⟨hAV, pA⟩ := hA.commit_mem
      have hAr := pA.1
      have hLr := hp₂.1
      have hLV₁ := (hdc₂.certified hG hV₂).mem_of_anchor hG hV₁ hAV pA.leader_eq (by omega)
      exact absurd
        (hdc₂.certLink_of_anchor hG hV₂ hV₁ hAV pA.leader_eq (by omega)) (hno _ hLV₁ hp₂)
    | directSkip _ => rfl
    | @indirectCommit _ r₂ A₂ L₂ hr₂ hskip₂ hA₂ hL₂ hp₂ hlink₂ =>
      have h₂ := Decides.indirectCommit hr₂ hskip₂ hA₂ hL₂ hp₂ hlink₂
      rcases lt_trichotomy r₁ r₂ with hlt | heq | hgt
      · cases ih_A (hskip₂ r₁ hr hlt)
      · subst heq
        cases ih_A hA₂
        obtain ⟨hAV, pA⟩ := hA.commit_mem
        have hAr := pA.1
        have hLr := hp₂.1
        have hLV₁ := (h₂.certified hG hV₂).mem_of_anchor hG hV₁ hAV pA.leader_eq (by omega)
        exact absurd hlink₂ (hno _ hLV₁ hp₂)
      · cases ih_skip r₂ hr₂ hgt hA₂
    | indirectSkip _ _ _ _ => rfl

/-! ### Commit sequence -/

theorem LeaderSeq.unique (hG : S.Honest G) (hV₁ : S.View G V₁) (hV₂ : S.View G V₂)
    {ls₁ : List (Block Node Hash Payload)} (h₁ : S.LeaderSeq V₁ k ls₁) :
    ∀ {ls₂ : List (Block Node Hash Payload)}, S.LeaderSeq V₂ k ls₂ → ls₁ = ls₂ := by
  induction h₁ with
  | zero => intro ls₂ h₂; cases h₂; rfl
  | commit hs hd ih =>
    intro ls₂ h₂
    cases h₂ with
    | commit hs' hd' =>
      cases Decides.unique hG hV₁ hV₂ hd hd'
      rw [ih hs']
    | skip hs' hd' => cases Decides.unique hG hV₁ hV₂ hd hd'
  | skip hs hd ih =>
    intro ls₂ h₂
    cases h₂ with
    | commit hs' hd' => cases Decides.unique hG hV₁ hV₂ hd hd'
    | skip hs' hd' => exact ih hs'

theorem LeaderSeq.prefix_of_le {ls₂ : List (Block Node Hash Payload)}
    (h₂ : S.LeaderSeq V k₂ ls₂) :
    ∀ k₁ ≤ k₂, ∃ ls₁, S.LeaderSeq V k₁ ls₁ ∧ ls₁ <+: ls₂ := by
  induction h₂ with
  | zero =>
    intro k₁ hk
    obtain rfl : k₁ = 0 := by omega
    exact ⟨[], .zero, List.prefix_refl _⟩
  | @commit k ls L hs hd ih =>
    intro k₁ hk
    rcases Nat.eq_or_lt_of_le hk with rfl | hlt
    · exact ⟨_, .commit hs hd, List.prefix_refl _⟩
    · obtain ⟨ls₁, h, hpre⟩ := ih k₁ (by omega)
      exact ⟨ls₁, h, hpre.trans (List.prefix_append _ _)⟩
  | @skip k ls hs hd ih =>
    intro k₁ hk
    rcases Nat.eq_or_lt_of_le hk with rfl | hlt
    · exact ⟨_, .skip hs hd, List.prefix_refl _⟩
    · exact ih k₁ (by omega)

/-- `cor:same-sequence`: the committed-leader sequence of one honest node is a
prefix of the other's. -/
theorem LeaderSeq.prefix (hG : S.Honest G) (hV₁ : S.View G V₁) (hV₂ : S.View G V₂)
    {ls₁ ls₂ : List (Block Node Hash Payload)} (h₁ : S.LeaderSeq V₁ k₁ ls₁)
    (h₂ : S.LeaderSeq V₂ k₂ ls₂) (hk : k₁ ≤ k₂) : ls₁ <+: ls₂ := by
  obtain ⟨ls, hls, hpre⟩ := h₂.prefix_of_le k₁ hk
  rw [LeaderSeq.unique hG hV₁ hV₂ h₁ hls]
  exact hpre

end Setup

/-! ### Output sequence -/

section Output

variable {Node Hash Payload : Type} [DecidableEq Node]
variable {lin : Block Node Hash Payload → List (Block Node Hash Payload)}

theorem prefix_sequenceStep (todo out : List (Block Node Hash Payload)) :
    out <+: sequenceStep out todo := by
  induction todo generalizing out with
  | nil => exact List.prefix_refl _
  | cons B todo ih =>
    simp only [sequenceStep, List.foldl_cons]
    split
    · exact ih out
    · exact (List.prefix_append _ _).trans (ih _)

theorem sequenceStep_keys_nodup (todo out : List (Block Node Hash Payload))
    (h : (out.map fun X => (X.author, X.round)).Nodup) :
    ((sequenceStep out todo).map fun X => (X.author, X.round)).Nodup := by
  induction todo generalizing out with
  | nil => exact h
  | cons B todo ih =>
    simp only [sequenceStep, List.foldl_cons]
    split
    · exact ih out h
    · rename_i hB
      refine ih _ ?_
      rw [List.map_append, List.nodup_append]
      refine ⟨h, by simp, ?_⟩
      intro x hx y hy
      simp only [List.map_cons, List.map_nil, List.mem_singleton] at hy
      subst hy
      rintro rfl
      exact hB hx

theorem sequenced_append (ls ls' : List (Block Node Hash Payload)) :
    sequenced lin ls <+: sequenced lin (ls ++ ls') := by
  simp only [sequenced, List.foldl_append]
  generalize List.foldl (fun out L => sequenceStep out (lin L)) [] ls = out
  induction ls' generalizing out with
  | nil => exact List.prefix_refl _
  | cons L ls' ih => exact (prefix_sequenceStep _ _).trans (ih _)

theorem sequenced_keys_nodup (ls : List (Block Node Hash Payload)) :
    ((sequenced lin ls).map fun X => (X.author, X.round)).Nodup := by
  have : ∀ out : List (Block Node Hash Payload),
      (out.map fun X => (X.author, X.round)).Nodup →
      ((ls.foldl (fun out L => sequenceStep out (lin L)) out).map
        fun X => (X.author, X.round)).Nodup := by
    induction ls with
    | nil => intro out h; exact h
    | cons L ls ih => intro out h; exact ih _ (sequenceStep_keys_nodup _ _ h)
  exact this [] (by simp)

end Output

namespace Setup

variable {Node Hash Payload : Type} [Fintype Node] [DecidableEq Node]
variable {S : Setup Node Hash Payload} {G V₁ V₂ : Set (Block Node Hash Payload)}
variable {lin : Block Node Hash Payload → List (Block Node Hash Payload)}

/-- `lem:total-order`: the sequenced blocks of one honest node are a prefix of
the other's. -/
theorem sequenced_prefix (hG : S.Honest G) (hV₁ : S.View G V₁) (hV₂ : S.View G V₂)
    {k₁ k₂ : ℕ} {ls₁ ls₂ : List (Block Node Hash Payload)}
    (h₁ : S.LeaderSeq V₁ k₁ ls₁) (h₂ : S.LeaderSeq V₂ k₂ ls₂) :
    sequenced lin ls₁ <+: sequenced lin ls₂ ∨ sequenced lin ls₂ <+: sequenced lin ls₁ := by
  rcases le_total k₁ k₂ with hk | hk
  · obtain ⟨t, rfl⟩ := LeaderSeq.prefix hG hV₁ hV₂ h₁ h₂ hk
    exact .inl (sequenced_append _ _)
  · obtain ⟨t, rfl⟩ := LeaderSeq.prefix hG hV₂ hV₁ h₂ h₁ hk
    exact .inr (sequenced_append _ _)

/-- `lem:agreement`: two honest nodes sequence the same block for any
author-round pair. -/
theorem sequenced_agree (hG : S.Honest G) (hV₁ : S.View G V₁) (hV₂ : S.View G V₂)
    {k₁ k₂ : ℕ} {ls₁ ls₂ : List (Block Node Hash Payload)}
    (h₁ : S.LeaderSeq V₁ k₁ ls₁) (h₂ : S.LeaderSeq V₂ k₂ ls₂)
    {B₁ B₂ : Block Node Hash Payload} (hB₁ : B₁ ∈ sequenced lin ls₁)
    (hB₂ : B₂ ∈ sequenced lin ls₂) (ha : B₁.author = B₂.author)
    (hr : B₁.round = B₂.round) : B₁ = B₂ := by
  have key : ∀ ls : List (Block Node Hash Payload), B₁ ∈ sequenced lin ls →
      B₂ ∈ sequenced lin ls → B₁ = B₂ := fun ls m₁ m₂ =>
    List.inj_on_of_nodup_map (sequenced_keys_nodup ls) m₁ m₂ (Prod.ext ha hr)
  rcases sequenced_prefix (lin := lin) hG hV₁ hV₂ h₁ h₂ with hpre | hpre
  · exact key ls₂ (hpre.subset hB₁) hB₂
  · exact key ls₁ hB₁ (hpre.subset hB₂)

/-- **Safety** (`thm:safety`): the output sequences of any two honest local
DAGs are prefix-consistent. -/
theorem safety (hG : S.Honest G) (hV₁ : S.View G V₁) (hV₂ : S.View G V₂)
    {o₁ o₂ : List Payload} (h₁ : S.Output lin V₁ o₁) (h₂ : S.Output lin V₂ o₂) :
    o₁ <+: o₂ ∨ o₂ <+: o₁ := by
  obtain ⟨k₁, ls₁, hs₁, rfl⟩ := h₁
  obtain ⟨k₂, ls₂, hs₂, rfl⟩ := h₂
  rcases sequenced_prefix (lin := lin) hG hV₁ hV₂ hs₁ hs₂ with hpre | hpre
  · exact .inl (hpre.filterMap _)
  · exact .inr (hpre.filterMap _)

end Setup

end Bluestreak
