/-
Liveness under assumed synchronization: if the facts of `Synchronized` hold
from some round on, every payload of an honest block reaches the output of
every honest node (`thm:liveness`).

Lemma names in comments are the labels of the paper's "Full Liveness Proof".
-/
import Bluestreak.Timed
import Bluestreak.LeaderCommit

namespace Bluestreak

namespace Setup

variable {Node Hash Payload : Type} [Fintype Node] {S : Setup Node Hash Payload}
variable {G V D D' : Set (Block Node Hash Payload)} {ctime : Block Node Hash Payload → ℕ}
variable {cdag : Block Node Hash Payload → Set (Block Node Hash Payload)}
variable {dag : Node → ℕ → Set (Block Node Hash Payload)} {enter : Node → ℕ → ℕ}
variable {B C L X : Block Node Hash Payload} {Δ r₀ : ℕ} {C2 C2' : Prop}

/-- A referenceable block stays referenceable when the local DAG grows. -/
theorem Referenceable.mono (hX : S.Referenceable D X) (h : D ⊆ D') : S.Referenceable D' X :=
  ⟨h hX.1, fun C hC L hL => (hX.2 C hC L hL).mono h⟩

theorem Creates.imp (hc : S.Creates G ctime C2 D B) (h : C2 → C2') :
    S.Creates G ctime C2' D B :=
  ⟨hc.view, hc.fresh, hc.earlier, hc.cond.imp_right (Or.imp_left h), hc.refs, hc.vote, hc.cert,
    hc.cert_only, hc.anc⟩

/-- `lem:timely-delivery`: when a round timeout expires, every block that an
honest node created in the previous round is referenceable. -/
theorem Synchronized.timely (hG : S.Honest G) (hP : S.Protocol G ctime cdag dag enter Δ)
    (hS : S.Synchronized G ctime dag enter Δ r₀) (hB : B ∈ G) (hBh : B.author ∉ S.byz)
    (hr : r₀ + 1 ≤ B.round) (ht : enter B.author B.round + 8 * Δ ≤ ctime B) :
    S.TimelyC2 G (cdag B) B.round := by
  intro X hX hXh hXr
  -- `X` was created before its author entered round `B.round`
  obtain ⟨X', hX', ha, hr', hc⟩ := hS.progress X.author hXh X.round (by omega)
  have hXX : X = X' := hG.unique X hX X' hX' hXh ha.symm hr'.symm
  rw [← hXX, hXr] at hc
  have h1 := hS.sync B.round (by omega) X.author B.author hXh hBh
  exact ((hS.deliver X hX hXh (by omega) B.author hBh).mono (hP.mono _ _ _ (by omega))).mono
    (hP.sees B hB hBh (by omega))

/-- The block-creation rules hold with timely delivery from round `r₀ + 1`. -/
theorem Synchronized.honestRun (hG : S.Honest G) (hP : S.Protocol G ctime cdag dag enter Δ)
    (hS : S.Synchronized G ctime dag enter Δ r₀) : S.HonestRun G ctime (r₀ + 1) :=
  fun B hB hBh h1 =>
    ⟨_, (hP.create B hB hBh h1).imp fun ht hr => hS.timely hG hP hB hBh hr ht⟩

/-- The history of a leader block contains every block of an honest node
that was referenceable, and from an earlier round, when the leader block was
created: either an earlier block of the leader references it, or the leader
block references a block of the same node of that round or later. -/
theorem Creates.reach (hG : S.Honest G) (hV : S.View G V) (hBV : B ∈ V)
    (hBh : B.author ∉ S.byz) (hc : S.Creates G ctime C2 D B)
    (hl : B.author = S.leader B.round) (hC : S.Referenceable D C) (hCh : C.author ∉ S.byz)
    (hCr : C.round < B.round) : S.Reach B C := by
  by_cases hprev : ∃ P ∈ G, P.author = B.author ∧ P.round < B.round ∧ S.Refs P C
  · obtain ⟨P, hP, hPa, hPr, hPC⟩ := hprev
    obtain ⟨X, hX, hreach, hXa, hXr⟩ :=
      hV.self_chain (k := P.round) (B.round - P.round) hBV (by omega)
    have hXP : X = P := (hG.unique P hP X (hV.sub hX) (by rw [hPa]; exact hBh)
      (by rw [hXa, hPa]) hXr.symm).symm
    rw [hXP] at hreach
    exact Relation.ReflTransGen.tail hreach hPC
  · have hcand : S.Candidate G D B C := ⟨hC, hCr, hprev⟩
    obtain ⟨C', hC', hC'a, hC'ref, hmax⟩ := hc.anc hl C hcand
    have h1 := hmax C hcand rfl
    obtain ⟨X, hX, hreach, hXa, hXr⟩ :=
      hc.view.self_chain (k := C.round) (C'.round - C.round) hC'.1.1 (by omega)
    have hXC : X = C := (hG.unique C (hc.view.sub hC.1) X (hc.view.sub hX) hCh
      (by rw [hXa, hC'a]) hXr.symm).symm
    rw [hXC] at hreach
    exact Relation.ReflTransGen.head hC'ref hreach

/-- Finitely many times have a common bound. -/
theorem exists_bound (f : Node → ℕ → ℕ) (N : ℕ) : ∃ T, ∀ a, ∀ ρ < N, f a ρ ≤ T :=
  ⟨(Finset.univ ×ˢ Finset.range N).sup fun x : Node × ℕ => f x.1 x.2, fun a ρ hρ =>
    Finset.le_sup (f := fun x : Node × ℕ => f x.1 x.2) (b := (a, ρ))
      (Finset.mem_product.mpr ⟨Finset.mem_univ a, Finset.mem_range.mpr hρ⟩)⟩

/-- **Liveness** (`thm:liveness`) under assumed synchronization: the payload
of every block created by an honest node is eventually in the output of every
honest node.  `lin L` stands for `Sort(Hist(L))`. -/
theorem liveness_sync [DecidableEq Node]
    {lin : Block Node Hash Payload → List (Block Node Hash Payload)}
    (hG : S.Honest G) (hrr : S.RoundRobin) (hP : S.Protocol G ctime cdag dag enter Δ)
    (hS : S.Synchronized G ctime dag enter Δ r₀) {p : Node} (hp : p ∉ S.byz)
    (hlin : ∀ t, ∀ L ∈ dag p t, ∀ X, X ∈ lin L ↔ S.Reach L X)
    (hB : B ∈ G) (hBh : B.author ∉ S.byz) {m : Payload} (hm : B.payload = some m) :
    ∃ t o, S.Output lin (dag p t) o ∧ m ∈ o := by
  have hrun := hS.honestRun hG hP
  -- a block `C` of the same node, from a round `c ≥ r₀`, with `B` in its history
  obtain ⟨c, hc₁, hc₂⟩ : ∃ c, B.round ≤ c ∧ r₀ ≤ c :=
    ⟨max B.round r₀, le_max_left _ _, le_max_right _ _⟩
  obtain ⟨C, hC, hCa, hCr, -⟩ := hS.progress B.author hBh c hc₂
  have hCh : C.author ∉ S.byz := by rw [hCa]; exact hBh
  have hCB : S.Reach C B := by
    have hCp := (hS.deliver C hC hCh (by omega) p hp).1
    obtain ⟨X, hX, hreach, hXa, hXr⟩ :=
      (hP.view p hp _).self_chain (k := B.round) (C.round - B.round) hCp (by omega)
    have hXB : X = B := (hG.unique B hB X ((hP.view p hp _).sub hX) hBh
      (by rw [hXa, hCa]) hXr.symm).symm
    rw [hXB] at hreach
    exact hreach
  -- three consecutive honest leaders, late enough for `C` to have spread
  obtain ⟨R, hR⟩ := hS.late (ctime C + 4 * Δ)
  obtain ⟨t, -, h0, h1, h2⟩ := hrr.three_honest (r₀ + R + c)
  obtain ⟨k, hk⟩ : ∃ k, k = r₀ + R + c + t := ⟨_, rfl⟩
  rw [← hk] at h0 h1 h2
  -- the leader block `L` of round `k + 2`
  obtain ⟨L, hL, hLa, hLr, -⟩ := hS.progress (S.leader (k + 2)) h2 (k + 2) (by omega)
  have hLh : L.author ∉ S.byz := by rw [hLa]; exact h2
  have hLl : L.author = S.leader L.round := by rw [hLa, hLr]
  -- `C`, hence `B`, is in the history of `L`
  have hLC : S.Reach L C := by
    have hLt : ctime C + 4 * Δ ≤ ctime L := hR L hL hLh (by omega)
    have hCref : S.Referenceable (cdag L) C :=
      ((hS.deliver C hC hCh (by omega) L.author hLh).mono (hP.mono _ _ _ hLt)).mono
        (hP.sees L hL hLh (by omega))
    exact (hP.create L hL hLh (by omega)).reach hG (hP.view p hp _)
      (hS.deliver L hL hLh (by omega) p hp).1 hLh hLl hCref hCh (by omega)
  -- a time by which `p` holds all honest blocks of rounds up to `k + 4`
  obtain ⟨T, hT⟩ := exists_bound (fun a ρ => enter a (ρ + 1)) (k + 5)
  have hV := hP.view p hp (T + 4 * Δ)
  have hall : ∀ a, a ∉ S.byz → ∀ ρ, r₀ ≤ ρ → ρ ≤ k + 4 →
      ∃ X ∈ dag p (T + 4 * Δ), X.author = a ∧ X.round = ρ := by
    intro a ha ρ h₁ h₂
    obtain ⟨X, hX, hXa, hXr, hXt⟩ := hS.progress a ha ρ h₁
    have h3 : enter a (ρ + 1) ≤ T := hT a ρ (by omega)
    have hXp := (hS.deliver X hX (by rw [hXa]; exact ha) (by omega) p hp).1
    exact ⟨X, hP.mono p _ _ (by omega) hXp, hXa, hXr⟩
  -- every slot up to `k + 2` is decided, and `L` is committed
  have hdec := decided_of_three_honest hG hrun hV h0 h1 h2 (by omega)
    fun a ha ρ h₁ h₂ => hall a ha ρ (by omega) h₂
  have hcommit : S.Decides (dag p (T + 4 * Δ)) (k + 2) (.commit L) :=
    honest_leader_commit hG hrun hV hL hLh ⟨hLr, hLa⟩ (by omega)
      (fun a ha => by
        obtain ⟨X, hX, h⟩ := hall a ha (k + 2 + 1) (by omega) (by omega)
        exact ⟨X, hV.sub hX, h⟩)
      (fun a ha => hall a ha (k + 2 + 2) (by omega) (by omega))
  obtain ⟨o, ho, hmem⟩ := output_of_commit hG hV (hlin _)
    (fun j _ hj => hdec j hj) (by omega) hcommit hB hBh (Relation.ReflTransGen.trans hLC hCB)
  exact ⟨_, o, ho, hmem m hm⟩

end Setup

end Bluestreak
