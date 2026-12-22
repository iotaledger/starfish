/-
Synchronization from partial synchrony.  The facts that `Liveness.lean`
assumes (`Synchronized`) are derived here from the network assumption
(`Network`) and the protocol rules (`Rules`), which gives the liveness
theorem under partial synchrony.

Lemma names in comments are the labels of the paper's "Full Liveness Proof".
-/
import Bluestreak.Network
import Bluestreak.Liveness

namespace Bluestreak

open Classical in
/-- The instant in which a node enters a round (0 if it never does). -/
noncomputable def Exec.entry {Node Hash Payload : Type} (E : Exec Node Hash Payload)
    (p : Node) (r : ℕ) : ℕ :=
  if h : ∃ e, E.Enters p r e then Classical.choose h else 0

namespace Setup

variable {Node Hash Payload : Type} [Fintype Node] {S : Setup Node Hash Payload}
variable {E : Exec Node Hash Payload}
variable {G D N : Set (Block Node Hash Payload)} {ctime : Block Node Hash Payload → ℕ}
variable {B C L X : Block Node Hash Payload} {C2 : Prop} {p q : Node} {r t u : ℕ}

/-! ### Blocks of honest nodes -/

/-- A block is referenceable in its creator's local DAG extended by the block
itself: its own claim is backed by votes the creator holds, and the blocks it
references are referenceable. -/
theorem Creates.self_referenceable (hc : S.Creates G ctime C2 D B) :
    S.Referenceable (insert B D) B := by
  refine ⟨Set.mem_insert _ _, fun C hC L hL => ?_⟩
  rcases Relation.ReflTransGen.cases_head hC with hBC | ⟨X, hBX, hXC⟩
  · rw [← hBC] at hL
    exact (hc.cert_only L hL).mono (Set.subset_insert _ _)
  · exact ((hc.refs X hBX).1.2 C hXC L hL).mono (Set.subset_insert _ _)

/-- A valid round-0 block is a genesis block and makes no certificate claim. -/
theorem Valid.cert_none_of_round_zero (h : S.Valid B) (h0 : B.round = 0) : B.cert = none := by
  cases B with
  | genesis a => rfl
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

/-- The safety assumptions follow from the protocol rules. -/
theorem Rules.honest (hR : S.Rules E) : S.Honest E.G where
  unique := hR.one
  valid := hR.valid
  claims := by
    intro B hB hBh C hreach L hL
    rcases Nat.eq_zero_or_pos B.round with h0 | h1
    · -- a round-0 block has no references and makes no claim
      rcases Relation.ReflTransGen.cases_head hreach with hBC | ⟨X, hBX, -⟩
      · rw [← hBC, (hR.valid B hB hBh).cert_none_of_round_zero h0] at hL
        cases hL
      · exact absurd hBX ((hR.valid B hB hBh).no_refs_of_round_zero h0)
    · have hc := hR.create B hB hBh h1
      exact (hc.self_referenceable.2 C hreach L hL).mono (Set.insert_subset hB hc.view.sub)

/-- From the instant after its creation, a block is referenceable in the
local DAG of its creator. -/
theorem Rules.own_referenceable (hR : S.Rules E) (hB : B ∈ E.G) (hBh : B.author ∉ S.byz)
    (h1 : 1 ≤ B.round) (ht : E.ctime B < t) : S.Referenceable (E.dag B.author t) B :=
  (hR.create B hB hBh h1).self_referenceable.mono (hR.kept B hB hBh h1 t ht)

/-- A set of blocks that contains all references of its blocks and is held by
an honest node is added in full to the local DAG of a node that receives
it. -/
theorem Rules.add_closed (hR : S.Rules E) (hp : p ∉ S.byz) (hq : q ∉ S.byz)
    (hNq : N ⊆ E.dag q u) (hcl : S.Closed N) (hrcv : N ⊆ E.rcv p t) : N ⊆ E.dag p t := by
  suffices H : ∀ n, ∀ X ∈ N, E.ins q X = n → X ∈ E.dag p t from fun X hX => H _ X hX rfl
  intro n
  induction n using Nat.strong_induction_on with
  | _ n ih =>
    intro X hX hn
    refine hR.add p hp t X (hrcv hX) fun Y hXY => ?_
    exact ih (E.ins q Y) (by rw [← hn]; exact hR.causal q hq u X (hNq hX) Y hXY) Y
      (hcl X hX Y hXY) rfl

/-! ### Dissemination -/

/-- A block of an honest node is referenceable at every honest node `4Δ`
after its creation, or after GST if it was created before: the block arrives
within `Δ`; if it cannot be referenced after the pull delay `Δ`, a pull
request and its response take `2Δ` more. -/
theorem Rules.disseminate (hN : S.Network E) (hR : S.Rules E) (hB : B ∈ E.G)
    (hBh : B.author ∉ S.byz) (h1 : 1 ≤ B.round) (hp : p ∉ S.byz) :
    S.Referenceable (E.dag p (max (E.ctime B) E.GST + 4 * E.Δ)) B := by
  have hΔ := hN.pos
  have hs : E.ctime B ≤ max (E.ctime B) E.GST := le_max_left _ _
  have hg : E.GST ≤ max (E.ctime B) E.GST := le_max_right _ _
  by_cases hpq : p = B.author
  · subst hpq
    exact hR.own_referenceable hB hBh h1 (by omega)
  -- the block arrives
  obtain ⟨a, ha₁, ha₂, hrec⟩ := hN.deliver B.author p hBh hp _ _ (hR.b2 B hB hBh h1 p hpq)
  rcases hR.pull_block p hp B.author B a hrec (hR.valid B hB hBh) with href | hsent
  · exact href.mono (hR.mono p _ _ (by omega))
  -- the pull request arrives at the creator, which can reference its own block
  obtain ⟨u, hu₁, hu₂, hrecq⟩ := hN.deliver p B.author hp hBh _ _ hsent
  have hm₁ : max (a + E.Δ) E.GST ≤ max (E.ctime B) E.GST + 2 * E.Δ :=
    max_le (by omega) (by omega)
  obtain ⟨N, hsentN, hNq, hcl, hNref⟩ := hR.resp_block B.author hBh p B u hrecq
    (E.ctime B + 1) (by omega) (hR.own_referenceable hB hBh h1 (by omega))
  -- the response arrives and its blocks are added
  obtain ⟨w, hw₁, hw₂, hrecN⟩ := hN.deliver B.author p hBh hp _ _ hsentN
  have hm₂ : max u E.GST ≤ max (E.ctime B) E.GST + 3 * E.Δ := max_le (by omega) (by omega)
  have hNp : N ⊆ E.dag p w := hR.add_closed hp hBh hNq hcl fun X hX =>
    hR.recv_response p hp B.author N w hrecN X hX ((hR.view B.author hBh u).valid X (hNq hX))
  exact (hNref.mono hNp).mono (hR.mono p _ _ (by omega))

/-! ### Round progress -/

/-- Finitely many facts that each hold from some instant on hold together
from some instant on. -/
theorem exists_common_time {P : Node → ℕ → Prop} (h : ∀ a, ∃ t, P a t)
    (hmono : ∀ a t t', t ≤ t' → P a t → P a t') : ∃ T, ∀ a, P a T := by
  choose f hf using h
  exact ⟨Finset.univ.sup f, fun a => hmono a _ _ (Finset.le_sup (Finset.mem_univ a)) (hf a)⟩

/-- `lem:round-progress`: every honest node enters every round.  Once all
honest nodes are in a round, each creates its block by the timeout, the
blocks spread, and every node advances. -/
theorem Rules.progress (hN : S.Network E) (hR : S.Rules E) :
    ∀ r, 1 ≤ r → ∀ p, p ∉ S.byz → ∃ e, E.Enters p r e := by
  intro r hr
  induction r, hr using Nat.le_induction with
  | base => exact fun p hp => ⟨0, hR.start p hp⟩
  | succ r hr ih =>
    intro p hp
    obtain ⟨e, he⟩ := ih p hp
    -- the round-`r` block of every honest node becomes referenceable at `p`
    have hall : ∀ a, ∃ t, a ∉ S.byz →
        ∃ X, S.Referenceable (E.dag p t) X ∧ X.author = a ∧ X.round = r := by
      intro a
      by_cases ha : a ∈ S.byz
      · exact ⟨0, fun h => absurd ha h⟩
      · obtain ⟨ea, hea⟩ := ih a ha
        obtain ⟨X, hX, hXa, hXr, -⟩ := hR.timeout a ha r ea hr hea
        exact ⟨_, fun _ =>
          ⟨X, hR.disseminate hN hX (by rw [hXa]; exact ha) (by omega) hp, hXa, hXr⟩⟩
    obtain ⟨T, hT⟩ := exists_common_time hall fun a t t' htt' h ha => by
      obtain ⟨X, hX, h'⟩ := h ha
      exact ⟨X, hX.mono (hR.mono p _ _ htt'), h'⟩
    obtain ⟨B, hB, hBa, hBr, hBt⟩ := hR.timeout p hp r e hr he
    obtain ⟨e', -, he'⟩ := hR.advance p hp r e (T + e + (e + 8 * E.Δ)) he (by omega)
      ⟨B, hB, hBa, hBr, by omega⟩
      (quorum_of_honest fun a ha => by
        obtain ⟨X, hX, h'⟩ := hT a ha
        exact ⟨X, hX.mono (hR.mono p _ _ (by omega)), h'⟩)
    exact ⟨e', he'⟩

/-- A node that is in a round has entered every earlier round before. -/
theorem Rules.entered_below (hR : S.Rules E) (hp : p ∉ S.byz) :
    ∀ r e, 1 ≤ r → E.Enters p r e → ∀ k, 1 ≤ k → k ≤ r → ∃ e', e' ≤ e ∧ E.Enters p k e' := by
  intro r
  induction r with
  | zero => intro e h; exact absurd h (by omega)
  | succ r ih =>
    intro e _ he k hk hkr
    rcases Nat.eq_or_lt_of_le hkr with rfl | hlt
    · exact ⟨e, le_rfl, he⟩
    · obtain ⟨⟨e₀, he₀, hent⟩, -, -⟩ := hR.a1a2 p hp r e (by omega) he
      obtain ⟨e', he', h⟩ := ih e₀ (by omega) hent k hk (by omega)
      exact ⟨e', by omega, h⟩

/-! ### Time advances with rounds -/

/-- Among `2f + 1` nodes there is an honest one other than a given node. -/
theorem Quorum.exists_honest_ne (hf : 1 ≤ S.f) {P : Node → Prop} (hq : S.Quorum P) (p : Node) :
    ∃ a, a ∉ S.byz ∧ a ≠ p ∧ P a := by
  classical
  obtain ⟨Q, hc, hQ⟩ := hq
  have h1 := Finset.le_card_sdiff (insert p S.byz) Q
  have h2 := Finset.card_insert_le p S.byz
  have h3 := S.byz_card
  have hpos : 0 < (Q \ insert p S.byz).card := by omega
  obtain ⟨a, ha⟩ := Finset.card_pos.mp hpos
  rw [Finset.mem_sdiff, Finset.mem_insert, not_or] at ha
  exact ⟨a, ha.2.2, ha.2.1, hQ a ha.1⟩

/-- A node enters round `r` at instant `r - 1` or later: to enter a round it
needs a block of another honest node from the round before, and that block
arrives after its creator entered that round. -/
theorem Rules.round_le (hR : S.Rules E) (hf : 1 ≤ S.f) :
    ∀ r, 1 ≤ r → ∀ p, p ∉ S.byz → ∀ e, E.Enters p r e → r ≤ e + 1 := by
  intro r hr
  induction r, hr using Nat.le_induction with
  | base => intro p _ e _; omega
  | succ r hr ih =>
    intro p hp e' he'
    obtain ⟨-, -, hq⟩ := hR.a1a2 p hp r e' hr he'
    obtain ⟨a, ha, hne, hPa⟩ := Quorum.exists_honest_ne hf hq p
    rcases hPa with hap | ⟨X, hXmem, -, hXa, hXr⟩
    · exact absurd hap hne
    · have hXh : X.author ∉ S.byz := by rw [hXa]; exact ha
      have hlt := hR.later p hp e' X hXmem hXh (by omega)
      obtain ⟨ea, hea, hle⟩ := hR.entered X ((hR.view p hp e').sub hXmem) hXh (by omega)
      rw [hXa, hXr] at hea
      have := ih a ha ea hea
      omega

/-! ### Round synchronicity -/

/-- `lem:round-synchronicity`: once an honest node has entered a round after
GST, every honest node enters it within `4Δ`.  The advance message arrives
within `Δ`; a node still behind after the pull delay `Δ` pulls, and with the
response, `2Δ` later, it creates its missing blocks and advances round by
round in the same instant. -/
theorem Rules.sync (hN : S.Network E) (hR : S.Rules E) (hr : 1 ≤ r) (hp : p ∉ S.byz)
    (hq : q ∉ S.byz) {e₀ : ℕ} (he₀ : E.Enters q r e₀) (hgst : E.GST ≤ e₀) :
    ∃ e, e ≤ e₀ + 4 * E.Δ ∧ E.Enters p r e := by
  have hΔ := hN.pos
  by_cases hpq : p = q
  · subst hpq
    exact ⟨e₀, by omega, he₀⟩
  -- the advance message arrives
  obtain ⟨a, ha₁, ha₂, hrec⟩ := hN.deliver q p hq hp _ _ (hR.b1 q hq r e₀ he₀ p hpq)
  have hm₀ : max e₀ E.GST = e₀ := max_eq_left hgst
  rw [hm₀] at ha₂
  rcases hR.pull_round p hp q r a hrec with ⟨e, he, hent⟩ | hsent
  · exact ⟨e, by omega, hent⟩
  -- the pull request arrives
  obtain ⟨u, hu₁, hu₂, hrecq⟩ := hN.deliver p q hp hq _ _ hsent
  have hm₁ : max (a + E.Δ) E.GST = a + E.Δ := max_eq_left (by omega)
  rw [hm₁] at hu₂
  obtain ⟨N, hsentN, hNq, hcl, hNk⟩ := hR.resp_round q hq p r u hrecq (e₀ + 1) (by omega)
  -- the response arrives and its blocks are added
  obtain ⟨w, hw₁, hw₂, hrecN⟩ := hN.deliver q p hq hp _ _ hsentN
  have hm₂ : max u E.GST = u := max_eq_left (by omega)
  rw [hm₂] at hw₂
  have hNp : N ⊆ E.dag p w := hR.add_closed hp hq hNq hcl fun X hX =>
    hR.recv_response p hp q N w hrecN X hX ((hR.view q hq u).valid X (hNq hX))
  -- `q` holds referenceable blocks of `2f + 1` nodes for every round below `r`
  have hqk : ∀ k, 1 ≤ k → k < r → S.CondC3 (E.dag q (e₀ + 1)) k := by
    intro k hk hkr
    obtain ⟨e₁, he₁, hent₁⟩ := hR.entered_below hq r e₀ hr he₀ (k + 1) (by omega) (by omega)
    obtain ⟨-, ⟨Bk, hBk, hBka, hBkr, hBkt⟩, hquo⟩ := hR.a1a2 q hq k e₁ hk hent₁
    refine Quorum.mono hquo fun b hb => ?_
    rcases hb with hbq | ⟨X, -, hX, h⟩
    · have hown := hR.own_referenceable hBk (by rw [hBka]; exact hq) (by omega) (t := e₀ + 1)
        (by omega)
      rw [hBka] at hown
      exact ⟨Bk, hown, hBka.trans hbq.symm, hBkr⟩
    · exact ⟨X, hX.mono (hR.mono q _ _ (by omega)), h⟩
  -- so does `p`, which creates its missing blocks and advances
  have hpk : ∀ k, 1 ≤ k → k < r → S.CondC3 (E.dag p w) k := fun k hk hkr =>
    Quorum.mono (hNk k hkr (hqk k hk hkr)) fun b ⟨X, hX, h⟩ => ⟨X, hX.mono hNp, h⟩
  have hcatch : ∀ k, 1 ≤ k → k ≤ r → ∃ e, e ≤ w ∧ E.Enters p k e := by
    intro k hk
    induction k, hk using Nat.le_induction with
    | base => exact fun _ => ⟨0, Nat.zero_le _, hR.start p hp⟩
    | succ k hk ih =>
      intro hkr
      obtain ⟨e, he, hent⟩ := ih (by omega)
      have hc3 := hpk k hk (by omega)
      exact hR.advance p hp k e w hent he (hR.catchup p hp k e w hk hent he hc3) hc3
  obtain ⟨e, he, hent⟩ := hcatch r hr le_rfl
  exact ⟨e, by omega, hent⟩

/-! ### The synchronization facts and liveness -/

theorem Rules.entry_eq (hR : S.Rules E) {e : ℕ} (h : E.Enters p r e) : E.entry p r = e := by
  have hex : ∃ e, E.Enters p r e := ⟨e, h⟩
  unfold Exec.entry
  split
  · rename_i h'
    exact hR.enters_unique p r _ _ (Classical.choose_spec h') h
  · rename_i h'
    exact absurd hex h'

/-- The protocol rules in the form used by `Liveness.lean`. -/
theorem Rules.protocol (hR : S.Rules E) :
    S.Protocol E.G E.ctime E.cdag E.dag E.entry E.Δ where
  mono := hR.mono
  view := hR.view
  create := fun B hB hBh h1 => (hR.create B hB hBh h1).imp fun ⟨e, he, hle⟩ => by
    rw [hR.entry_eq he]
    exact hle
  sees := hR.sees

/-- The synchronization facts hold from round `GST + 1` on, which every
honest node enters after GST. -/
theorem Rules.synchronized (hN : S.Network E) (hR : S.Rules E) (hf : 1 ≤ S.f) :
    S.Synchronized E.G E.ctime E.dag E.entry E.Δ (E.GST + 1) where
  progress := by
    intro p hp r hr
    obtain ⟨e', he'⟩ := hR.progress hN (r + 1) (by omega) p hp
    obtain ⟨-, ⟨B, hB, hBa, hBr, hBt⟩, -⟩ := hR.a1a2 p hp r e' (by omega) he'
    exact ⟨B, hB, hBa, hBr, by rw [hR.entry_eq he']; exact hBt⟩
  sync := by
    intro r hr p q hp hq
    obtain ⟨e₀, he₀⟩ := hR.progress hN r (by omega) q hq
    have hle := hR.round_le hf r (by omega) q hq e₀ he₀
    obtain ⟨e, he, hent⟩ := hR.sync hN (by omega) hp hq he₀ (by omega)
    rw [hR.entry_eq hent, hR.entry_eq he₀]
    exact he
  deliver := by
    intro B hB hBh hr p hp
    obtain ⟨e, hent, hle⟩ := hR.entered B hB hBh (by omega)
    have hre := hR.round_le hf B.round (by omega) B.author hBh e hent
    have h := hR.disseminate hN hB hBh (by omega) hp
    have hmax : max (E.ctime B) E.GST = E.ctime B := max_eq_left (by omega)
    rw [hmax] at h
    exact h
  late := by
    intro T
    refine ⟨T + 1, fun B hB hBh hr => ?_⟩
    obtain ⟨e, hent, hle⟩ := hR.entered B hB hBh (by omega)
    have hre := hR.round_le hf B.round (by omega) B.author hBh e hent
    omega

/-- **Liveness** (`thm:liveness`) under partial synchrony: the payload of
every block created by an honest node is eventually in the output of every
honest node.  `lin L` stands for `Sort(Hist(L))`. -/
theorem liveness [DecidableEq Node]
    {lin : Block Node Hash Payload → List (Block Node Hash Payload)}
    (hrr : S.RoundRobin) (hf : 1 ≤ S.f) (hN : S.Network E) (hR : S.Rules E)
    (hp : p ∉ S.byz) (hlin : ∀ t, ∀ L ∈ E.dag p t, ∀ X, X ∈ lin L ↔ S.Reach L X)
    (hB : B ∈ E.G) (hBh : B.author ∉ S.byz) {m : Payload} (hm : B.payload = some m) :
    ∃ t o, S.Output lin (E.dag p t) o ∧ m ∈ o :=
  liveness_sync hR.honest hrr hR.protocol (hR.synchronized hN hf) hp hlin hB hBh hm

end Setup

end Bluestreak
