/-
The clock-free part of the liveness argument: what a local DAG must contain
for a payload to reach the output.  No time, no messages; the timed layer has
to deliver the premises of these lemmas.

Lemma names in comments are the labels of the paper's "Full Liveness Proof".
-/
import Bluestreak.Safety

namespace Bluestreak

namespace Setup

variable {Node Hash Payload : Type} [Fintype Node] {S : Setup Node Hash Payload}
variable {G V : Set (Block Node Hash Payload)}
variable {A B L X : Block Node Hash Payload} {r k : ℕ}

/-! ### Leader schedule -/

/-- Round-robin schedule: in any `n = 3f + 1` consecutive rounds no node leads
twice (so every node leads exactly once). -/
def RoundRobin (S : Setup Node Hash Payload) : Prop :=
  ∀ r t t', t < 3 * S.f + 1 → t' < 3 * S.f + 1 →
    S.leader (r + t) = S.leader (r + t') → t = t'

/-- `lem:three-consecutive-honest-leaders`: among any `n + 2` consecutive
rounds there are three consecutive rounds with honest leaders. -/
theorem RoundRobin.three_honest (hrr : S.RoundRobin) (r₀ : ℕ) :
    ∃ t < 3 * S.f + 1, S.leader (r₀ + t) ∉ S.byz ∧ S.leader (r₀ + t + 1) ∉ S.byz ∧
      S.leader (r₀ + t + 2) ∉ S.byz := by
  classical
  -- the starting offsets `t` whose `j`-th leader is Byzantine
  let bad : ℕ → Finset ℕ := fun j =>
    (Finset.range (3 * S.f + 1)).filter fun t => S.leader (r₀ + j + t) ∈ S.byz
  have hbad : ∀ j, (bad j).card ≤ S.f := by
    intro j
    refine le_trans (Finset.card_le_card_of_injOn (fun t => S.leader (r₀ + j + t)) ?_ ?_)
      S.byz_card
    · intro t ht
      exact (Finset.mem_filter.mp ht).2
    · intro t ht t' ht'
      have h := Finset.mem_range.mp (Finset.mem_filter.mp ht).1
      have h' := Finset.mem_range.mp (Finset.mem_filter.mp ht').1
      exact hrr (r₀ + j) t t' h h'
  have hcard : (bad 0 ∪ bad 1 ∪ bad 2).card < (Finset.range (3 * S.f + 1)).card := by
    have h1 := Finset.card_union_le (bad 0 ∪ bad 1) (bad 2)
    have h2 := Finset.card_union_le (bad 0) (bad 1)
    have := hbad 0
    have := hbad 1
    have := hbad 2
    rw [Finset.card_range]
    omega
  obtain ⟨t, ht, hnot⟩ := Finset.exists_mem_notMem_of_card_lt_card hcard
  have htn := Finset.mem_range.mp ht
  simp only [Finset.mem_union, not_or] at hnot
  obtain ⟨⟨h0, h1⟩, h2⟩ := hnot
  refine ⟨t, htn, ?_, ?_, ?_⟩
  · intro hb
    exact h0 (Finset.mem_filter.mpr ⟨ht, by simpa using hb⟩)
  · intro hb
    exact h1 (Finset.mem_filter.mpr ⟨ht, by rwa [show r₀ + 1 + t = r₀ + t + 1 by omega]⟩)
  · intro hb
    exact h2 (Finset.mem_filter.mpr ⟨ht, by rwa [show r₀ + 2 + t = r₀ + t + 2 by omega]⟩)

/-! ### Direct commit from honest votes and claims -/

/-- A property of all honest nodes holds for a quorum. -/
theorem quorum_of_honest {P : Node → Prop} (h : ∀ a, a ∉ S.byz → P a) : S.Quorum P := by
  classical
  refine ⟨Finset.univ \ S.byz, ?_, fun a ha => h a (Finset.mem_sdiff.mp ha).2⟩
  have h1 := Finset.card_sdiff_add_card_inter (Finset.univ : Finset Node) S.byz
  have h2 : (Finset.univ ∩ S.byz).card ≤ S.byz.card := Finset.card_le_card Finset.inter_subset_right
  have h3 := S.card_nodes
  have h4 := S.byz_card
  rw [Finset.card_univ] at h1
  omega

/-- If the local DAG holds a round-`(r+2)` block of every honest node that
claims `L`, then `L` is directly committed. -/
theorem Decides.of_honest_claims (hL : L ∈ V) (hp : S.IsProposal L r)
    (h : ∀ a, a ∉ S.byz → ∃ B ∈ V, B.author = a ∧ B.round = L.round + 2 ∧ S.Claims B L) :
    S.Decides V r (.commit L) :=
  .directCommit hL hp (quorum_of_honest h)

/-! ### Every slot below three good slots is decided -/

/-- `lem:all-leader-slots-decided`, clock-free core: if slots `k` and `k + 1`
are decided and slot `k + 2` is committed, every slot up to `k + 2` is
decided. -/
theorem Decides.all_below {A₂ : Block Node Hash Payload}
    (h0 : ∃ d, S.Decides V k d) (h1 : ∃ d, S.Decides V (k + 1) d)
    (h2 : S.Decides V (k + 2) (.commit A₂)) :
    ∀ j ≤ k + 2, ∃ d, S.Decides V j d := by
  classical
  -- downward induction on the distance to `k + 2`
  suffices H : ∀ m j, k + 2 - j = m → j ≤ k + 2 → ∃ d, S.Decides V j d from
    fun j hj => H _ j rfl hj
  intro m
  induction m using Nat.strong_induction_on with
  | _ m ih =>
    intro j hm hj
    by_cases hjk : k ≤ j
    · obtain rfl | rfl | rfl : j = k ∨ j = k + 1 ∨ j = k + 2 := by omega
      · exact h0
      · exact h1
      · exact ⟨_, h2⟩
    · -- the first committed slot from `j + 3` on is the anchor
      have hex : ∃ i, j + 3 ≤ i ∧ ∃ A, S.Decides V i (.commit A) :=
        ⟨k + 2, by omega, A₂, h2⟩
      obtain ⟨hi, A, hA⟩ := Nat.find_spec hex
      have hile : Nat.find hex ≤ k + 2 := Nat.find_min' hex ⟨by omega, A₂, h2⟩
      have hskip : ∀ i, j + 3 ≤ i → i < Nat.find hex → S.Decides V i .skip := by
        intro i hi₁ hi₂
        obtain ⟨d, hd⟩ := ih (k + 2 - i) (by omega) i rfl (by omega)
        cases d with
        | commit A' => exact absurd ⟨hi₁, A', hd⟩ (Nat.find_min hex hi₂)
        | skip => exact hd
      by_cases hlink : ∃ L ∈ V, S.IsProposal L j ∧ S.CertLink A L
      · obtain ⟨L, hL, hp, hl⟩ := hlink
        exact ⟨_, .indirectCommit hi hskip hA hL hp hl⟩
      · exact ⟨_, .indirectSkip hi hskip hA fun L hL hp hl => hlink ⟨L, hL, hp, hl⟩⟩

/-! ### From decided slots to the output -/

/-- If slots `1, …, k` are all decided, they have a committed-leader sequence. -/
theorem LeaderSeq.exists_of_decided :
    (∀ j, 1 ≤ j → j ≤ k → ∃ d, S.Decides V j d) → ∃ ls, S.LeaderSeq V k ls := by
  induction k with
  | zero => intro _; exact ⟨[], .zero⟩
  | succ k ih =>
    intro h
    obtain ⟨ls, hls⟩ := ih fun j h1 hj => h j h1 (by omega)
    obtain ⟨d, hd⟩ := h (k + 1) (by omega) le_rfl
    cases d with
    | commit L => exact ⟨_, .commit hls hd⟩
    | skip => exact ⟨_, .skip hls hd⟩

/-- A committed leader of a slot in `1, …, k` is in the committed-leader
sequence of these slots. -/
theorem LeaderSeq.mem_of_commit (hG : S.Honest G) (hV : S.View G V)
    {ls : List (Block Node Hash Payload)} (hs : S.LeaderSeq V k ls) :
    ∀ {r : ℕ}, 1 ≤ r → r ≤ k → S.Decides V r (.commit L) → L ∈ ls := by
  induction hs with
  | zero => intro r h1 h0; omega
  | @commit k ls L' hs hd ih =>
    intro r h1 hr hL
    rcases Nat.eq_or_lt_of_le hr with rfl | hlt
    · cases Decides.unique hG hV hV hd hL
      simp
    · exact List.mem_append_left _ (ih h1 (by omega) hL)
  | @skip k ls hs hd ih =>
    intro r h1 hr hL
    rcases Nat.eq_or_lt_of_le hr with rfl | hlt
    · cases Decides.unique hG hV hV hd hL
    · exact ih h1 (by omega) hL

end Setup

section Output

variable {Node Hash Payload : Type} [DecidableEq Node]
variable {lin : Block Node Hash Payload → List (Block Node Hash Payload)}

/-- `sequenceStep` sequences a block for the author-round pair of every block
it is given. -/
theorem sequenceStep_complete (todo out : List (Block Node Hash Payload)) :
    ∀ X ∈ todo, ∃ X' ∈ sequenceStep out todo, X'.author = X.author ∧ X'.round = X.round := by
  induction todo generalizing out with
  | nil => intro X hX; simp at hX
  | cons B todo ih =>
    intro X hX
    simp only [sequenceStep, List.foldl_cons]
    rcases List.mem_cons.mp hX with rfl | hX
    · split
      · rename_i hmem
        obtain ⟨X', hX', hkey⟩ := List.mem_map.mp hmem
        refine ⟨X', (prefix_sequenceStep todo out).subset hX', ?_⟩
        exact ⟨congrArg Prod.fst hkey, congrArg Prod.snd hkey⟩
      · exact ⟨X, (prefix_sequenceStep todo _).subset (by simp), rfl, rfl⟩
    · split
      · exact ih out X hX
      · exact ih _ X hX

/-- Every sequenced block comes from the linearisation of some leader. -/
theorem sequenceStep_subset (todo out : List (Block Node Hash Payload)) :
    ∀ X ∈ sequenceStep out todo, X ∈ out ∨ X ∈ todo := by
  induction todo generalizing out with
  | nil => intro X hX; exact .inl hX
  | cons B todo ih =>
    intro X hX
    simp only [sequenceStep, List.foldl_cons] at hX
    split at hX
    · rcases ih out X hX with h | h
      · exact .inl h
      · exact .inr (List.mem_cons_of_mem _ h)
    · rcases ih _ X hX with h | h
      · rcases List.mem_append.mp h with h | h
        · exact .inl h
        · exact .inr (by simp_all)
      · exact .inr (List.mem_cons_of_mem _ h)

theorem sequenced_snoc (ls : List (Block Node Hash Payload)) (L : Block Node Hash Payload) :
    sequenced lin (ls ++ [L]) = sequenceStep (sequenced lin ls) (lin L) := by
  simp [sequenced, List.foldl_append]

theorem sequenced_complete (ls : List (Block Node Hash Payload)) :
    ∀ L ∈ ls, ∀ X ∈ lin L,
      ∃ X' ∈ sequenced lin ls, X'.author = X.author ∧ X'.round = X.round := by
  induction ls using List.reverseRecOn with
  | nil => intro L hL; simp at hL
  | append_singleton ls L' ih =>
    intro L hL X hX
    rw [sequenced_snoc]
    rcases List.mem_append.mp hL with hL | hL
    · obtain ⟨X', hX', hkey⟩ := ih L hL X hX
      exact ⟨X', (prefix_sequenceStep _ _).subset hX', hkey⟩
    · obtain rfl : L = L' := by simpa using hL
      exact sequenceStep_complete _ _ X hX

theorem sequenced_subset (ls : List (Block Node Hash Payload)) :
    ∀ X ∈ sequenced lin ls, ∃ L ∈ ls, X ∈ lin L := by
  induction ls using List.reverseRecOn with
  | nil => intro X hX; simp [sequenced] at hX
  | append_singleton ls L' ih =>
    intro X hX
    rw [sequenced_snoc] at hX
    rcases sequenceStep_subset _ _ X hX with h | h
    · obtain ⟨L, hL, hXL⟩ := ih X h
      exact ⟨L, List.mem_append_left _ hL, hXL⟩
    · exact ⟨L', by simp, h⟩

end Output

namespace Setup

variable {Node Hash Payload : Type} [Fintype Node] [DecidableEq Node]
variable {S : Setup Node Hash Payload} {G V : Set (Block Node Hash Payload)}
variable {lin : Block Node Hash Payload → List (Block Node Hash Payload)}
variable {B L : Block Node Hash Payload} {r : ℕ}

omit [DecidableEq Node] in
theorem LeaderSeq.mem_view {k : ℕ} {ls : List (Block Node Hash Payload)}
    (hs : S.LeaderSeq V k ls) : ∀ L ∈ ls, L ∈ V := by
  induction hs with
  | zero => intro L hL; simp at hL
  | commit hs hd ih =>
    intro L hL
    rcases List.mem_append.mp hL with hL | hL
    · exact ih L hL
    · obtain rfl : L = _ := by simpa using hL
      exact hd.commit_mem.1
  | skip hs hd ih => exact ih

/-- Clock-free liveness: if a local DAG has committed a leader block `L` and
decided every slot below it, the payload of every honest block in `Hist(L)`
is in the output.  `hlin` says that `lin L` lists exactly `Hist(L)` for the
blocks `L` of the local DAG. -/
theorem output_of_commit (hG : S.Honest G) (hV : S.View G V)
    (hlin : ∀ L ∈ V, ∀ X, X ∈ lin L ↔ S.Reach L X)
    (hdec : ∀ j, 1 ≤ j → j ≤ r → ∃ d, S.Decides V j d)
    (hr : 1 ≤ r) (hL : S.Decides V r (.commit L))
    (hB : B ∈ G) (hBh : B.author ∉ S.byz) (hreach : S.Reach L B) :
    ∃ o, S.Output lin V o ∧ ∀ m, B.payload = some m → m ∈ o := by
  obtain ⟨ls, hls⟩ := LeaderSeq.exists_of_decided hdec
  refine ⟨_, ⟨r, ls, hls, rfl⟩, ?_⟩
  intro m hm
  have hLls : L ∈ ls := hls.mem_of_commit hG hV hr le_rfl hL
  obtain ⟨B', hB', ha, hr'⟩ :=
    sequenced_complete ls L hLls B ((hlin L hL.commit_mem.1 B).mpr hreach)
  -- the sequenced block with `B`'s author and round is `B` itself
  obtain ⟨L', hL', hB'L'⟩ := sequenced_subset ls B' hB'
  have hL'V := hls.mem_view L' hL'
  have hB'V : B' ∈ V := hV.mem_of_reach hL'V ((hlin L' hL'V B').mp hB'L')
  obtain rfl : B = B' := hG.unique B hB B' (hV.sub hB'V) hBh ha.symm hr'.symm
  exact List.mem_filterMap.mpr ⟨B, hB', hm⟩

end Setup

end Bluestreak
