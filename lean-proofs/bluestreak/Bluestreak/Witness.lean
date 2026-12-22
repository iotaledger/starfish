/-
An infinite execution that satisfies every hypothesis of the safety and
liveness theorems: four nodes, `f = 1`, no faults, round-robin leaders.  In
every round every node creates a block that references all it can, votes for
the previous leader's block and claims the leader block two rounds back.

It shows that the hypotheses of `Model.lean`, `Creation.lean` and `Timed.lean`
are not contradictory, and the liveness theorem is applied to it at the end.
-/
import Bluestreak.Synchrony

namespace Bluestreak.Witness

abbrev N := Fin 4
abbrev Blk := Block N ℕ Unit

/-! ### An injective hash function -/

def toSum : Blk → N ⊕ (ℕ × N × ℕ × Option ℕ × Option ℕ) ⊕ (ℕ × N × List ℕ × Option ℕ)
  | .genesis a => .inl a
  | .nonLeader r a s l c _ => .inr (.inl (r, a, s, l, c))
  | .leader r a anc c _ => .inr (.inr (r, a, anc, c))

theorem toSum_inj : Function.Injective toSum := by
  intro x y hxy
  cases x <;> cases y <;> simp_all [toSum]

instance : Countable Blk := toSum_inj.countable

noncomputable def h : Blk → ℕ := Classical.choose (exists_injective_nat Blk)

theorem h_inj : Function.Injective h := Classical.choose_spec (exists_injective_nat Blk)

/-! ### Setup: round-robin leaders, nobody Byzantine -/

def ldr (r : ℕ) : N := ⟨r % 4, Nat.mod_lt r (by norm_num)⟩

noncomputable def S : Setup N ℕ Unit where
  hash := h
  hash_inj := h_inj
  leader := ldr
  f := 1
  card_nodes := by simp
  byz := ∅
  byz_card := by simp

theorem quorum_all {P : N → Prop} (hP : ∀ a, P a) : S.Quorum P :=
  ⟨Finset.univ, by simp [S], fun a _ => hP a⟩

theorem roundRobin : S.RoundRobin := by
  intro r t t' ht ht' hl
  have hf : S.f = 1 := rfl
  have hmod : (r + t) % 4 = (r + t') % 4 := congrArg Fin.val hl
  omega

/-! ### The blocks -/

def all : List N := List.finRange 4

theorem mem_all (a : N) : a ∈ all := List.mem_finRange a

/-- The blocks of round `r`, and the `cert` field of the blocks of round
`r + 1` (the hash of the leader block of round `r - 1`). -/
noncomputable def state : ℕ → (N → Blk) × Option ℕ
  | 0 => (fun a => .genesis a, none)
  | r + 1 =>
    (fun a =>
      if a = ldr (r + 1) then
        .leader (r + 1) a (all.map fun b => h ((state r).1 b)) (state r).2 ()
      else
        .nonLeader (r + 1) a (h ((state r).1 a)) (some (h ((state r).1 (ldr r)))) (state r).2 (),
      some (h ((state r).1 (ldr r))))

/-- The round-`r` block of node `a`. -/
noncomputable def blk (r : ℕ) (a : N) : Blk := (state r).1 a

/-- The `cert` field of the round-`(r + 1)` blocks. -/
noncomputable def certAt (r : ℕ) : Option ℕ := (state r).2

theorem blk_zero (a : N) : blk 0 a = .genesis a := rfl

theorem blk_succ (r : ℕ) (a : N) : blk (r + 1) a =
    if a = ldr (r + 1) then .leader (r + 1) a (all.map fun b => h (blk r b)) (certAt r) ()
    else .nonLeader (r + 1) a (h (blk r a)) (some (h (blk r (ldr r)))) (certAt r) () := rfl

theorem certAt_zero : certAt 0 = none := rfl

theorem certAt_succ (r : ℕ) : certAt (r + 1) = some (h (blk r (ldr r))) := rfl

@[simp] theorem blk_round (r : ℕ) (a : N) : (blk r a).round = r := by
  cases r with
  | zero => rfl
  | succ r => rw [blk_succ]; split <;> rfl

@[simp] theorem blk_author (r : ℕ) (a : N) : (blk r a).author = a := by
  cases r with
  | zero => rfl
  | succ r => rw [blk_succ]; split <;> rfl

/-- All blocks of the execution. -/
def G : Set Blk := {B | ∃ r a, B = blk r a}

theorem blk_mem (r : ℕ) (a : N) : blk r a ∈ G := ⟨r, a, rfl⟩

/-- A block of the execution is determined by its round and its author. -/
theorem eq_blk {B : Blk} (hB : B ∈ G) : B = blk B.round B.author := by
  obtain ⟨r, a, rfl⟩ := hB
  rw [blk_round, blk_author]

/-- The references of a block are hashes of blocks of the previous round. -/
theorem refs_blk {r : ℕ} {a : N} {x : ℕ} (hx : x ∈ (blk r a).refs) :
    ∃ r' b, r = r' + 1 ∧ x = h (blk r' b) := by
  cases r with
  | zero => simp [blk_zero, Block.refs] at hx
  | succ r =>
    rw [blk_succ] at hx
    split at hx
    · obtain ⟨b, -, rfl⟩ := List.mem_map.mp hx
      exact ⟨r, b, rfl, rfl⟩
    · simp only [Block.refs, Option.toList_some, List.mem_cons, List.not_mem_nil,
        or_false] at hx
      rcases hx with rfl | rfl
      · exact ⟨r, a, rfl, rfl⟩
      · exact ⟨r, ldr r, rfl, rfl⟩

theorem refs_eq {r : ℕ} {a : N} {X : Blk} (hX : S.Refs (blk r a) X) :
    ∃ r' b, r = r' + 1 ∧ X = blk r' b := by
  obtain ⟨r', b, hr, hx⟩ := refs_blk hX
  exact ⟨r', b, hr, h_inj hx⟩

/-- Every reference of a block points to a block of an earlier round. -/
theorem closed {B : Blk} (hB : B ∈ G) :
    ∀ x ∈ B.refs, ∃ X ∈ G, S.hash X = x ∧ X.round < B.round := by
  intro x hx
  obtain ⟨r, a, rfl⟩ := hB
  obtain ⟨r', b, rfl, rfl⟩ := refs_blk hx
  exact ⟨blk r' b, blk_mem r' b, rfl, by simp⟩

/-! ### Validity -/

/-- A leader block that references the previous-round block of every node. -/
theorem valid_leader (r : ℕ) (a : N) (prev : N → Blk) (c : Option ℕ) (ha : a = ldr (r + 1))
    (hauth : ∀ b, (prev b).author = b) (hround : ∀ b, (prev b).round = r) :
    S.Valid (.leader (r + 1) a (all.map fun b => h (prev b)) c ()) := by
  have key : ∀ X : Blk, S.hash X ∈ all.map (fun b => h (prev b)) → ∃ b, X = prev b := by
    intro X hX
    obtain ⟨b, -, hb⟩ := List.mem_map.mp hX
    exact ⟨b, (h_inj hb).symm⟩
  refine ⟨ha, ?_, ?_, ?_⟩
  · intro X Y hX hY hXY
    obtain ⟨b, rfl⟩ := key X hX
    obtain ⟨b', rfl⟩ := key Y hY
    rw [hauth, hauth] at hXY
    rw [hXY]
  · exact ⟨prev a, List.mem_map.mpr ⟨a, mem_all a, rfl⟩, hauth a, by rw [hround]⟩
  · exact quorum_all fun b =>
      ⟨prev b, List.mem_map.mpr ⟨b, mem_all b, rfl⟩, hauth b, by rw [hround]⟩

/-- A non-leader block whose `self` field is its author's previous block. -/
theorem valid_nonLeader (r : ℕ) (a : N) (prev : N → Blk) (l c : Option ℕ)
    (ha : a ≠ ldr (r + 1)) (hauth : ∀ b, (prev b).author = b)
    (hround : ∀ b, (prev b).round = r) :
    S.Valid (.nonLeader (r + 1) a (h (prev a)) l c ()) :=
  ⟨ha, prev a, rfl, hauth a, by rw [hround]⟩

theorem valid_blk (r : ℕ) (a : N) : S.Valid (blk r a) := by
  cases r with
  | zero => rw [blk_zero]; trivial
  | succ r =>
    rw [blk_succ]
    split
    · rename_i ha
      exact valid_leader r a (blk r) _ ha (blk_author r) (blk_round r)
    · rename_i ha
      exact valid_nonLeader r a (blk r) _ _ ha (blk_author r) (blk_round r)

theorem valid_of_mem {B : Blk} (hB : B ∈ G) : S.Valid B := by
  obtain ⟨r, a, rfl⟩ := hB
  exact valid_blk r a

/-- The whole execution is a local DAG. -/
theorem view : S.View G G where
  sub := subset_rfl
  closed := fun _ hB x hx =>
    let ⟨X, hX, hh, _⟩ := closed hB x hx
    ⟨X, hX, hh⟩
  valid := fun _ hB => valid_of_mem hB

/-! ### Votes and claims -/

/-- Every block votes for the leader block of the previous round. -/
theorem blk_votes (r : ℕ) (a : N) : S.Votes (blk (r + 1) a) (blk r (ldr r)) := by
  rw [blk_succ]
  split
  · exact List.mem_map.mpr ⟨ldr r, mem_all _, rfl⟩
  · simp [Setup.Votes, Block.voteRefs, S]

theorem blk_cert (r : ℕ) (a : N) : (blk (r + 1) a).cert = certAt r := by
  rw [blk_succ]
  split <;> rfl

/-- The certificate claims of the execution: a block of round `r + 2` claims
the leader block of round `r`. -/
theorem cert_inv {B : Blk} (hB : B ∈ G) {x : ℕ} (hx : B.cert = some x) :
    ∃ r, B.round = r + 2 ∧ x = h (blk r (ldr r)) := by
  obtain ⟨r, a, rfl⟩ := hB
  cases r with
  | zero => simp [blk_zero, Block.cert] at hx
  | succ r =>
    rw [blk_cert] at hx
    cases r with
    | zero => simp [certAt_zero] at hx
    | succ r =>
      rw [certAt_succ] at hx
      exact ⟨r, blk_round _ _, (Option.some.inj hx).symm⟩

/-- A leader block is certified in any set that holds all blocks of the next
round. -/
theorem certified (r : ℕ) {V : Set Blk} (hV : ∀ a, blk (r + 1) a ∈ V) :
    S.Certified V (blk r (ldr r)) :=
  quorum_all fun a => ⟨blk (r + 1) a, hV a, blk_author _ _, by simp, blk_votes r a⟩

/-! ### The safety hypotheses hold -/

theorem honest : S.Honest G where
  unique := by
    intro B hB B' hB' _ ha hr
    calc B = blk B.round B.author := eq_blk hB
      _ = blk B'.round B'.author := by rw [ha, hr]
      _ = B' := (eq_blk hB').symm
  valid := fun _ hB _ => valid_of_mem hB
  claims := by
    intro B hB _ C hreach L hL
    obtain ⟨r, -, hx⟩ := cert_inv (view.mem_of_reach hB hreach) hL
    obtain rfl : L = blk r (ldr r) := h_inj hx
    exact certified r fun a => blk_mem _ a

/-! ### Time

A round takes 9 instants, with `Δ = 1`.  Every node enters round `r ≥ 1` at
instant `9 r - 9`, creates its block when the timeout of `8Δ` expires, at
instant `9 r - 1`, and holds the blocks of the others one instant later. -/

/-- All blocks of rounds below `m`. -/
def lev (m : ℕ) : Set Blk := {X | X ∈ G ∧ X.round < m}

def ct (B : Blk) : ℕ := 9 * B.round - 1

def cdag (B : Blk) : Set Blk := lev B.round

def dag (_ : N) (t : ℕ) : Set Blk := lev (t / 9 + 1)

def enter (_ : N) (r : ℕ) : ℕ := 9 * r - 9

theorem lev_mono {m m' : ℕ} (hm : m ≤ m') : lev m ⊆ lev m' :=
  fun _ hX => ⟨hX.1, lt_of_lt_of_le hX.2 hm⟩

theorem lev_view (m : ℕ) : S.View G (lev m) where
  sub := fun _ hX => hX.1
  closed := fun _ hX x hx =>
    let ⟨Y, hY, hh, hr⟩ := closed hX.1 x hx
    ⟨Y, ⟨hY, lt_trans hr hX.2⟩, hh⟩
  valid := fun _ hX => valid_of_mem hX.1

/-- Every block below round `m` is referenceable among the blocks below
round `m`. -/
theorem referenceable {X : Blk} {m : ℕ} (hX : X ∈ G) (hm : X.round < m) :
    S.Referenceable (lev m) X := by
  refine ⟨⟨hX, hm⟩, fun C hC L hL => ?_⟩
  have hCd : C ∈ lev m := (lev_view m).mem_of_reach ⟨hX, hm⟩ hC
  obtain ⟨r, hr, hx⟩ := cert_inv hCd.1 hL
  obtain rfl : L = blk r (ldr r) := h_inj hx
  have := hCd.2
  exact certified r fun a => ⟨blk_mem _ a, by rw [blk_round]; omega⟩

/-- A block of the execution with the round and author of a leader block is
that leader block. -/
theorem eq_leader {L : Blk} {r : ℕ} (hL : L ∈ G) (hr : L.round = r)
    (hl : L.author = S.leader L.round) : L = blk r (ldr r) := by
  have h := eq_blk hL
  rw [hl, hr] at h
  exact h

/-! ### The protocol rules hold -/

theorem creates {B : Blk} (hB : B ∈ G) (h1 : 1 ≤ B.round) :
    S.Creates G ct (enter B.author B.round + 8 * 1 ≤ ct B) (cdag B) B := by
  obtain ⟨r, a, rfl⟩ := hB
  cases r with
  | zero => simp at h1
  | succ r =>
    have hD : cdag (blk (r + 1) a) = lev (r + 1) := by
      unfold cdag
      rw [blk_round]
    rw [hD]
    refine ⟨lev_view _, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
    · -- fresh
      intro hmem
      have hlt := hmem.2
      rw [blk_round] at hlt
      omega
    · -- earlier
      intro X hX _ _
      have hlt := hX.2
      show 9 * X.round - 1 < 9 * (blk (r + 1) a).round - 1
      rw [blk_round]
      omega
    · -- cond: the timeout has expired
      refine .inr (.inl ?_)
      show 9 * (blk (r + 1) a).round - 9 + 8 * 1 ≤ 9 * (blk (r + 1) a).round - 1
      rw [blk_round]
      omega
    · -- refs
      intro X hX
      obtain ⟨r', b, hr, rfl⟩ := refs_eq hX
      have hr' : r = r' := by omega
      subst hr'
      exact ⟨referenceable (blk_mem r b) (by rw [blk_round]; omega), by simp⟩
    · -- vote
      intro _ L hL hLr hLl _
      rw [blk_round] at hLr
      rw [eq_leader hL.1.1 (r := r) (by omega) hLl]
      exact blk_votes r a
    · -- cert
      intro L hL hLr hLl hcert
      refine ⟨L, hL, hLr, hLl, hcert, ?_⟩
      rw [blk_round] at hLr
      obtain ⟨s, rfl⟩ : ∃ s, r = s + 1 := ⟨L.round, by omega⟩
      rw [eq_leader hL.1 (r := s) (by omega) hLl]
      show (blk (s + 1 + 1) a).cert = some (h (blk s (ldr s)))
      rw [blk_cert, certAt_succ]
    · -- cert_only
      intro L hL
      obtain ⟨s, hs, hx⟩ := cert_inv (blk_mem (r + 1) a) hL
      obtain rfl : L = blk s (ldr s) := h_inj hx
      rw [blk_round] at hs
      exact certified s fun b => ⟨blk_mem _ b, by rw [blk_round]; omega⟩
    · -- anc: the leader block references the previous-round block of every node
      intro hl C _
      have ha : a = ldr (r + 1) := by
        rw [blk_author, blk_round] at hl
        exact hl
      refine ⟨blk r C.author, ⟨referenceable (blk_mem _ _) (by rw [blk_round]; omega),
        by simp, ?_⟩, blk_author _ _, ?_, ?_⟩
      · rintro ⟨P, hP, -, hPr, hPC⟩
        obtain ⟨s, b, rfl⟩ := hP
        obtain ⟨s', b', rfl, hX⟩ := refs_eq hPC
        have hrs : r = s' := by
          have := congrArg Block.round hX
          rwa [blk_round, blk_round] at this
        rw [blk_round, blk_round] at hPr
        omega
      · show h (blk r C.author) ∈ (blk (r + 1) a).refs
        rw [blk_succ]
        split
        · exact List.mem_map.mpr ⟨C.author, mem_all _, rfl⟩
        · rename_i hna
          exact absurd ha hna
      · intro C'' hC'' _
        have hlt := hC''.2.1
        rw [blk_round] at hlt
        rw [blk_round]
        omega

theorem protocol : S.Protocol G ct cdag dag enter 1 where
  mono := fun _ _ _ hle => lev_mono (by omega)
  view := fun _ _ _ => lev_view _
  create := fun _ hB _ h1 => creates hB h1
  sees := fun B _ _ h1 => lev_mono (by
    show (9 * B.round - 1) / 9 + 1 ≤ B.round
    omega)

/-! ### The synchronization assumptions hold -/

theorem synchronized : S.Synchronized G ct dag enter 1 0 where
  progress := fun p _ r _ =>
    ⟨blk r p, blk_mem r p, blk_author r p, blk_round r p, by
      show 9 * (blk r p).round - 1 ≤ 9 * (r + 1) - 9
      rw [blk_round]
      omega⟩
  sync := fun r _ _ _ _ _ => by
    show 9 * r - 9 ≤ 9 * r - 9 + 4 * 1
    omega
  deliver := fun B hB _ _ _ _ =>
    referenceable hB (by
      show B.round < (9 * B.round - 1 + 4 * 1) / 9 + 1
      omega)
  late := fun T => ⟨T + 1, fun B _ _ hR => by
    show T ≤ 9 * B.round - 1
    omega⟩

/-! ### The liveness theorem applies -/

/-- The causal history of a block consists of blocks of the same or earlier
rounds. -/
theorem reach_blk {r : ℕ} {a : N} {X : Blk} (hX : S.Reach (blk r a) X) :
    ∃ s b, s ≤ r ∧ X = blk s b := by
  induction hX with
  | refl => exact ⟨r, a, le_rfl, rfl⟩
  | tail _ hstep ih =>
    obtain ⟨s, b, hs, rfl⟩ := ih
    obtain ⟨s', b', rfl, rfl⟩ := refs_eq hstep
    exact ⟨s', b', by omega, rfl⟩

/-- The causal history of a block is finite, so it can be listed. -/
theorem exists_lin (L : Blk) (hL : L ∈ G) : ∃ l : List Blk, ∀ X, X ∈ l ↔ S.Reach L X := by
  classical
  obtain ⟨r, a, rfl⟩ := hL
  have hfin : {X | S.Reach (blk r a) X}.Finite := by
    refine ((Finset.range (r + 1) ×ˢ (Finset.univ : Finset N)).image
      fun x => blk x.1 x.2).finite_toSet.subset ?_
    intro X hX
    obtain ⟨s, b, hs, rfl⟩ := reach_blk hX
    exact Finset.mem_coe.mpr (Finset.mem_image.mpr
      ⟨(s, b), Finset.mem_product.mpr ⟨Finset.mem_range.mpr (by omega), Finset.mem_univ b⟩, rfl⟩)
  exact ⟨hfin.toFinset.toList, fun X => by simp⟩

open Classical in
/-- `Sort(Hist(L))`: some list of the causal history of `L`. -/
noncomputable def lin (L : Blk) : List Blk :=
  if hL : L ∈ G then Classical.choose (exists_lin L hL) else []

theorem lin_spec {L : Blk} (hL : L ∈ G) (X : Blk) : X ∈ lin L ↔ S.Reach L X := by
  unfold lin
  split
  · exact Classical.choose_spec (exists_lin L hL) X
  · rename_i hn
    exact absurd hL hn

/-! ### Messages, the network assumption and the protocol rules

A block is sent when it is created and an advance message when a round is
entered; both arrive one instant later.  Every block can be referenced when
it arrives and no node falls behind, so nobody pulls.  `GST = 0`. -/

def SentW (p _q : N) (m : Msg N ℕ Unit) (s : ℕ) : Prop :=
  match m with
  | .block B => B ∈ G ∧ B.author = p ∧ 1 ≤ B.round ∧ s = ct B
  | .advance r => 1 ≤ r ∧ s = 9 * r - 9
  | _ => False

def RecvdW (_q p : N) (m : Msg N ℕ Unit) (t : ℕ) : Prop :=
  match m with
  | .block B => B ∈ G ∧ B.author = p ∧ 1 ≤ B.round ∧ t = ct B + 1
  | .advance r => 1 ≤ r ∧ t = 9 * r - 9 + 1
  | _ => False

/-- The execution. -/
def E : Exec N ℕ Unit where
  G := G
  ctime := ct
  cdag := cdag
  dag := dag
  rcv := dag
  ins := fun _ X => X.round
  Enters := fun _ r e => 1 ≤ r ∧ e = 9 * r - 9
  Sent := SentW
  Recvd := RecvdW
  Δ := 1
  GST := 0

theorem network : S.Network E where
  pos := le_rfl
  deliver := by
    intro p q _ _ m s hs
    refine ⟨s + 1, Nat.lt_succ_self s, ?_, ?_⟩
    · show s + 1 ≤ max s 0 + 1
      exact Nat.add_le_add_right (le_max_left s 0) 1
    · cases m with
      | block B => exact ⟨hs.1, hs.2.1, hs.2.2.1, by rw [hs.2.2.2]⟩
      | advance r => exact ⟨hs.1, by rw [hs.2]⟩
      | pullBlock B => exact False.elim hs
      | pullRound r => exact False.elim hs
      | response N => exact False.elim hs

theorem rules : S.Rules E where
  one := honest.unique
  valid := honest.valid
  create := fun B hB _ h1 =>
    (creates hB h1).imp fun hle => ⟨9 * B.round - 9, ⟨h1, rfl⟩, hle⟩
  entered := fun B _ _ h1 => ⟨9 * B.round - 9, ⟨h1, rfl⟩, by
    show 9 * B.round - 9 ≤ 9 * B.round - 1
    omega⟩
  mono := fun _ _ _ hle => lev_mono (by omega)
  view := fun _ _ _ => lev_view _
  causal := by
    intro p _ t X hX Y hXY
    obtain ⟨Y', -, hh, hr⟩ := closed hX.1 (S.hash Y) hXY
    have hYY : Y' = Y := h_inj hh
    rw [hYY] at hr
    exact hr
  add := fun _ _ _ _ hX _ => hX
  later := by
    intro p _ t X hX _ h1
    have hlt := hX.2
    show 9 * X.round - 1 < t
    omega
  sees := fun B _ _ h1 => lev_mono (by
    show (9 * B.round - 1) / 9 + 1 ≤ B.round
    omega)
  kept := by
    intro B hB _ h1 t ht X hX
    have ht' : 9 * B.round - 1 < t := ht
    rcases hX with hXB | hX
    · rw [hXB]
      exact ⟨hB, by omega⟩
    · exact ⟨hX.1, by have := hX.2; omega⟩
  start := fun _ _ => ⟨le_rfl, rfl⟩
  enters_unique := fun _ _ _ _ he he' => he.2.trans he'.2.symm
  a1a2 := by
    intro p _ r e' hr he'
    obtain ⟨-, rfl⟩ := he'
    refine ⟨⟨9 * r - 9, by omega, hr, rfl⟩,
      ⟨blk r p, blk_mem r p, blk_author r p, blk_round r p, ?_⟩, ?_⟩
    · show 9 * (blk r p).round - 1 ≤ 9 * (r + 1) - 9
      rw [blk_round]
      omega
    · exact quorum_all fun a => .inr
        ⟨blk r a, ⟨blk_mem r a, by rw [blk_round]; omega⟩,
          referenceable (blk_mem r a) (by rw [blk_round]; omega), blk_author r a, blk_round r a⟩
  advance := by
    intro p _ r e t _ _ _ hc3
    obtain ⟨a, -, X, hX, -, hXr⟩ := Setup.Quorum.honest hc3
    have hlt := hX.1.2
    exact ⟨9 * (r + 1) - 9, by omega, by omega, rfl⟩
  timeout := by
    intro p _ r e hr he
    obtain ⟨-, rfl⟩ := he
    exact ⟨blk r p, blk_mem r p, blk_author r p, blk_round r p, by
      show 9 * (blk r p).round - 1 ≤ 9 * r - 9 + 8 * 1
      rw [blk_round]
      omega⟩
  catchup := by
    intro p _ r e t hr _ _ hc3
    obtain ⟨a, -, X, hX, -, hXr⟩ := Setup.Quorum.honest hc3
    have hlt := hX.1.2
    exact ⟨blk r p, blk_mem r p, blk_author r p, blk_round r p, by
      show 9 * (blk r p).round - 1 ≤ t
      rw [blk_round]
      omega⟩
  b2 := fun _ hB _ h1 _ _ => ⟨hB, rfl, h1, rfl⟩
  b1 := fun _ _ _ _ he _ _ => he
  recv_block := by
    intro p _ q B a hrec _
    obtain ⟨hB, -, h1, rfl⟩ := hrec
    exact ⟨hB, by
      show B.round < (9 * B.round - 1 + 1) / 9 + 1
      omega⟩
  pull_block := by
    intro p _ q B a hrec _
    obtain ⟨hB, -, h1, rfl⟩ := hrec
    exact .inl (referenceable hB (by
      show B.round < (9 * B.round - 1 + 1 + 1 + 1) / 9 + 1
      omega))
  resp_block := fun _ _ _ _ _ hrec _ _ _ => False.elim hrec
  pull_round := by
    intro p _ q r a hrec
    obtain ⟨hr, rfl⟩ := hrec
    exact .inl ⟨9 * r - 9, by omega, hr, rfl⟩
  resp_round := fun _ _ _ _ _ hrec _ _ => False.elim hrec
  recv_response := fun _ _ _ _ _ hrec => False.elim hrec

/-- The liveness theorem under partial synchrony applied to this execution:
the payload of the round-1 block of node 0 reaches the output of every
node. -/
theorem live (p : N) : ∃ t o, S.Output lin (dag p t) o ∧ () ∈ o :=
  Setup.liveness (E := E) (p := p) roundRobin le_rfl network rules (by simp [S])
    (fun _ _ hL X => lin_spec hL.1 X) (blk_mem 1 0) (by simp [S])
    (by rw [blk_succ]; split <;> rfl)

end Bluestreak.Witness
