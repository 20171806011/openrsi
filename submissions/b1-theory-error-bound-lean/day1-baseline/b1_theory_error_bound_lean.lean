import Spec

namespace OpenRSI.B1Theory.Solution

open OpenRSI.B1Theory

private def signs3 (f : Int → Int → Int → Vec4) : List Vec4 :=
  [-1, 1].flatMap fun s0 =>
  [-1, 1].flatMap fun s1 =>
  [-1, 1].map fun s2 => f s0 s1 s2

private def signs4 (f : Int → Int → Int → Int → Vec4) : List Vec4 :=
  [-1, 1].flatMap fun s0 =>
  [-1, 1].flatMap fun s1 =>
  [-1, 1].flatMap fun s2 =>
  [-1, 1].map fun s3 => f s0 s1 s2 s3

private def signs2_pair (f : Int → Int → Int → Int → Vec4) : List Vec4 :=
  [-1, 1].flatMap fun s0 =>
  [-1, 1].flatMap fun s1 =>
  [(4, 3), (3, 4)].map fun (a, b) => f s0 s1 a b

private def cb0 : List Vec4 :=
  [ ⟨1, 0, 0, 0⟩, ⟨-1, 0, 0, 0⟩, ⟨0, 1, 0, 0⟩, ⟨0, -1, 0, 0⟩,
    ⟨0, 0, 1, 0⟩, ⟨0, 0, -1, 0⟩, ⟨0, 0, 0, 1⟩, ⟨0, 0, 0, -1⟩ ]

private def cb1 : List Vec4 := signs4 fun s0 s1 s2 s3 => ⟨s0, s1, s2, s3⟩

private def cb2_01 : List Vec4 := signs2_pair fun s0 s1 a b => ⟨s0 * a, s1 * b, 0, 0⟩
private def cb2_02 : List Vec4 := signs2_pair fun s0 s1 a b => ⟨s0 * a, 0, s1 * b, 0⟩
private def cb2_03 : List Vec4 := signs2_pair fun s0 s1 a b => ⟨s0 * a, 0, 0, s1 * b⟩
private def cb2_12 : List Vec4 := signs2_pair fun s0 s1 a b => ⟨0, s0 * a, s1 * b, 0⟩
private def cb2_13 : List Vec4 := signs2_pair fun s0 s1 a b => ⟨0, s0 * a, 0, s1 * b⟩
private def cb2_23 : List Vec4 := signs2_pair fun s0 s1 a b => ⟨0, 0, s0 * a, s1 * b⟩

private def cb3_01 : List Vec4 := signs3 fun s0 s1 s2 => ⟨0, s0 * 1, s1 * 2, s2 * 2⟩
private def cb3_02 : List Vec4 := signs3 fun s0 s1 s2 => ⟨0, s0 * 2, s1 * 1, s2 * 2⟩
private def cb3_03 : List Vec4 := signs3 fun s0 s1 s2 => ⟨0, s0 * 2, s1 * 2, s2 * 1⟩
private def cb3_10 : List Vec4 := signs3 fun s0 s1 s2 => ⟨s0 * 1, 0, s1 * 2, s2 * 2⟩
private def cb3_12 : List Vec4 := signs3 fun s0 s1 s2 => ⟨s0 * 2, 0, s1 * 1, s2 * 2⟩
private def cb3_13 : List Vec4 := signs3 fun s0 s1 s2 => ⟨s0 * 2, 0, s1 * 2, s2 * 1⟩
private def cb3_20 : List Vec4 := signs3 fun s0 s1 s2 => ⟨s0 * 1, s1 * 2, 0, s2 * 2⟩
private def cb3_21 : List Vec4 := signs3 fun s0 s1 s2 => ⟨s0 * 2, s1 * 1, 0, s2 * 2⟩
private def cb3_23 : List Vec4 := signs3 fun s0 s1 s2 => ⟨s0 * 2, s1 * 2, 0, s2 * 1⟩
private def cb3_30 : List Vec4 := signs3 fun s0 s1 s2 => ⟨s0 * 1, s1 * 2, s2 * 2, 0⟩
private def cb3_31 : List Vec4 := signs3 fun s0 s1 s2 => ⟨s0 * 2, s1 * 1, s2 * 2, 0⟩
private def cb3_32 : List Vec4 := signs3 fun s0 s1 s2 => ⟨s0 * 2, s1 * 2, s2 * 1, 0⟩

private def cb2 : List Vec4 :=
  cb2_01 ++ cb2_02 ++ cb2_03 ++ cb2_12 ++ cb2_13 ++ cb2_23

private def cb3 : List Vec4 :=
  cb3_01 ++ cb3_02 ++ cb3_03 ++ cb3_10 ++ cb3_12 ++ cb3_13 ++
  cb3_20 ++ cb3_21 ++ cb3_23 ++ cb3_30 ++ cb3_31 ++ cb3_32

def codebook : List Vec4 := cb0 ++ cb1 ++ cb2 ++ cb3

private theorem cb_len : codebook.length ≤ 256 := by
  have h0 : cb0.length = 8 := by decide
  have h1 : cb1.length = 16 := by decide
  have h2a : cb2_01.length = 8 := by decide
  have h2b : cb2_02.length = 8 := by decide
  have h2c : cb2_03.length = 8 := by decide
  have h2d : cb2_12.length = 8 := by decide
  have h2e : cb2_13.length = 8 := by decide
  have h2f : cb2_23.length = 8 := by decide
  have h3a : cb3_01.length = 8 := by decide
  have h3b : cb3_02.length = 8 := by decide
  have h3c : cb3_03.length = 8 := by decide
  have h3d : cb3_10.length = 8 := by decide
  have h3e : cb3_12.length = 8 := by decide
  have h3f : cb3_13.length = 8 := by decide
  have h3g : cb3_20.length = 8 := by decide
  have h3h : cb3_21.length = 8 := by decide
  have h3i : cb3_23.length = 8 := by decide
  have h3j : cb3_30.length = 8 := by decide
  have h3k : cb3_31.length = 8 := by decide
  have h3l : cb3_32.length = 8 := by decide
  simp only [codebook, cb2, cb3, List.length_append]
  omega

private theorem cb0_valid : ∀ v ∈ cb0, ∃ s : Int, s > 0 ∧ normSq v = s * s := by
  intro v hv; refine ⟨1, by decide, ?_⟩; revert v hv; decide
private theorem cb1_valid : ∀ v ∈ cb1, ∃ s : Int, s > 0 ∧ normSq v = s * s := by
  intro v hv; refine ⟨2, by decide, ?_⟩; revert v hv; decide

private theorem valid_of_norm25 (l : List Vec4) (h : ∀ v ∈ l, normSq v = 25) :
    ∀ v ∈ l, ∃ s : Int, s > 0 ∧ normSq v = s * s := fun v hv => ⟨5, by decide, h v hv⟩

private theorem valid_of_norm9 (l : List Vec4) (h : ∀ v ∈ l, normSq v = 9) :
    ∀ v ∈ l, ∃ s : Int, s > 0 ∧ normSq v = s * s := fun v hv => ⟨3, by decide, h v hv⟩

private theorem cb2_valid : ∀ v ∈ cb2, ∃ s : Int, s > 0 ∧ normSq v = s * s := by
  intro v hv
  simp only [cb2, List.mem_append] at hv
  rcases hv with ((((m0 | m1) | m2) | m3) | m4) | m5
  · exact valid_of_norm25 cb2_01 (by decide) v m0
  · exact valid_of_norm25 cb2_02 (by decide) v m1
  · exact valid_of_norm25 cb2_03 (by decide) v m2
  · exact valid_of_norm25 cb2_12 (by decide) v m3
  · exact valid_of_norm25 cb2_13 (by decide) v m4
  · exact valid_of_norm25 cb2_23 (by decide) v m5

private theorem cb3_valid : ∀ v ∈ cb3, ∃ s : Int, s > 0 ∧ normSq v = s * s := by
  intro v hv
  simp only [cb3, List.mem_append] at hv
  rcases hv with ((((((((((m0 | m1) | m2) | m3) | m4) | m5) | m6) | m7) | m8) | m9) | m10) | m11
  · exact valid_of_norm9 cb3_01 (by decide) v m0
  · exact valid_of_norm9 cb3_02 (by decide) v m1
  · exact valid_of_norm9 cb3_03 (by decide) v m2
  · exact valid_of_norm9 cb3_10 (by decide) v m3
  · exact valid_of_norm9 cb3_12 (by decide) v m4
  · exact valid_of_norm9 cb3_13 (by decide) v m5
  · exact valid_of_norm9 cb3_20 (by decide) v m6
  · exact valid_of_norm9 cb3_21 (by decide) v m7
  · exact valid_of_norm9 cb3_23 (by decide) v m8
  · exact valid_of_norm9 cb3_30 (by decide) v m9
  · exact valid_of_norm9 cb3_31 (by decide) v m10
  · exact valid_of_norm9 cb3_32 (by decide) v m11

private theorem cb_valid : isCodebookValid codebook := by
  refine ⟨cb_len, ?_⟩
  intro v hv
  simp only [codebook, List.mem_append] at hv
  rcases hv with ((h0 | h1) | h2) | h3
  · exact cb0_valid v h0
  · exact cb1_valid v h1
  · exact cb2_valid v h2
  · exact cb3_valid v h3

private def flip0 (x : Vec4) : Vec4 := ⟨-x.x0, x.x1, x.x2, x.x3⟩
private def flip1 (x : Vec4) : Vec4 := ⟨x.x0, -x.x1, x.x2, x.x3⟩
private def flip2 (x : Vec4) : Vec4 := ⟨x.x0, x.x1, -x.x2, x.x3⟩
private def flip3 (x : Vec4) : Vec4 := ⟨x.x0, x.x1, x.x2, -x.x3⟩
private def swap01 (x : Vec4) : Vec4 := ⟨x.x1, x.x0, x.x2, x.x3⟩
private def swap12 (x : Vec4) : Vec4 := ⟨x.x0, x.x2, x.x1, x.x3⟩
private def swap23 (x : Vec4) : Vec4 := ⟨x.x0, x.x1, x.x3, x.x2⟩

private theorem mul_neg_swap (a b : Int) : (-a) * b = a * (-b) := by
  rw [Int.neg_mul, Int.mul_neg]

private theorem dot_flip0 (x v : Vec4) : dot (flip0 x) v = dot x (flip0 v) := by
  simp only [dot, flip0]
  have h := mul_neg_swap x.x0 v.x0
  omega
private theorem dot_flip1 (x v : Vec4) : dot (flip1 x) v = dot x (flip1 v) := by
  simp only [dot, flip1]
  have h := mul_neg_swap x.x1 v.x1
  omega
private theorem dot_flip2 (x v : Vec4) : dot (flip2 x) v = dot x (flip2 v) := by
  simp only [dot, flip2]
  have h := mul_neg_swap x.x2 v.x2
  omega
private theorem dot_flip3 (x v : Vec4) : dot (flip3 x) v = dot x (flip3 v) := by
  simp only [dot, flip3]
  have h := mul_neg_swap x.x3 v.x3
  omega
private theorem dot_swap01 (x v : Vec4) : dot (swap01 x) v = dot x (swap01 v) := by
  simp only [dot, swap01]; omega
private theorem dot_swap12 (x v : Vec4) : dot (swap12 x) v = dot x (swap12 v) := by
  simp only [dot, swap12]; omega
private theorem dot_swap23 (x v : Vec4) : dot (swap23 x) v = dot x (swap23 v) := by
  simp only [dot, swap23]; omega

private theorem normSq_flip0 (x : Vec4) : normSq (flip0 x) = normSq x := by
  simp only [normSq, dot, flip0]
  have : (-x.x0) * (-x.x0) = x.x0 * x.x0 := Int.neg_mul_neg x.x0 x.x0
  omega
private theorem normSq_flip1 (x : Vec4) : normSq (flip1 x) = normSq x := by
  simp only [normSq, dot, flip1]
  have : (-x.x1) * (-x.x1) = x.x1 * x.x1 := Int.neg_mul_neg x.x1 x.x1
  omega
private theorem normSq_flip2 (x : Vec4) : normSq (flip2 x) = normSq x := by
  simp only [normSq, dot, flip2]
  have : (-x.x2) * (-x.x2) = x.x2 * x.x2 := Int.neg_mul_neg x.x2 x.x2
  omega
private theorem normSq_flip3 (x : Vec4) : normSq (flip3 x) = normSq x := by
  simp only [normSq, dot, flip3]
  have : (-x.x3) * (-x.x3) = x.x3 * x.x3 := Int.neg_mul_neg x.x3 x.x3
  omega
private theorem normSq_swap01 (x : Vec4) : normSq (swap01 x) = normSq x := by
  simp only [normSq, dot, swap01]; omega
private theorem normSq_swap12 (x : Vec4) : normSq (swap12 x) = normSq x := by
  simp only [normSq, dot, swap12]; omega
private theorem normSq_swap23 (x : Vec4) : normSq (swap23 x) = normSq x := by
  simp only [normSq, dot, swap23]; omega

private theorem cb0_flip0 : ∀ v ∈ cb0, flip0 v ∈ cb0 := by decide
private theorem cb0_flip1 : ∀ v ∈ cb0, flip1 v ∈ cb0 := by decide
private theorem cb0_flip2 : ∀ v ∈ cb0, flip2 v ∈ cb0 := by decide
private theorem cb0_flip3 : ∀ v ∈ cb0, flip3 v ∈ cb0 := by decide
private theorem cb0_swap01 : ∀ v ∈ cb0, swap01 v ∈ cb0 := by decide
private theorem cb0_swap12 : ∀ v ∈ cb0, swap12 v ∈ cb0 := by decide
private theorem cb0_swap23 : ∀ v ∈ cb0, swap23 v ∈ cb0 := by decide

private theorem cb1_flip0 : ∀ v ∈ cb1, flip0 v ∈ cb1 := by decide
private theorem cb1_flip1 : ∀ v ∈ cb1, flip1 v ∈ cb1 := by decide
private theorem cb1_flip2 : ∀ v ∈ cb1, flip2 v ∈ cb1 := by decide
private theorem cb1_flip3 : ∀ v ∈ cb1, flip3 v ∈ cb1 := by decide
private theorem cb1_swap01 : ∀ v ∈ cb1, swap01 v ∈ cb1 := by decide
private theorem cb1_swap12 : ∀ v ∈ cb1, swap12 v ∈ cb1 := by decide
private theorem cb1_swap23 : ∀ v ∈ cb1, swap23 v ∈ cb1 := by decide

private theorem cb2_closed (f : Vec4 → Vec4)
    (h0 : ∀ v ∈ cb2_01, f v ∈ cb2) (h1 : ∀ v ∈ cb2_02, f v ∈ cb2)
    (h2 : ∀ v ∈ cb2_03, f v ∈ cb2) (h3 : ∀ v ∈ cb2_12, f v ∈ cb2)
    (h4 : ∀ v ∈ cb2_13, f v ∈ cb2) (h5 : ∀ v ∈ cb2_23, f v ∈ cb2) :
    ∀ v ∈ cb2, f v ∈ cb2 := by
  intro v hv
  simp only [cb2, List.mem_append] at hv
  rcases hv with ((((m0 | m1) | m2) | m3) | m4) | m5
  · exact h0 v m0
  · exact h1 v m1
  · exact h2 v m2
  · exact h3 v m3
  · exact h4 v m4
  · exact h5 v m5

private theorem cb3_closed (f : Vec4 → Vec4)
    (h0 : ∀ v ∈ cb3_01, f v ∈ cb3) (h1 : ∀ v ∈ cb3_02, f v ∈ cb3)
    (h2 : ∀ v ∈ cb3_03, f v ∈ cb3) (h3 : ∀ v ∈ cb3_10, f v ∈ cb3)
    (h4 : ∀ v ∈ cb3_12, f v ∈ cb3) (h5 : ∀ v ∈ cb3_13, f v ∈ cb3)
    (h6 : ∀ v ∈ cb3_20, f v ∈ cb3) (h7 : ∀ v ∈ cb3_21, f v ∈ cb3)
    (h8 : ∀ v ∈ cb3_23, f v ∈ cb3) (h9 : ∀ v ∈ cb3_30, f v ∈ cb3)
    (h10 : ∀ v ∈ cb3_31, f v ∈ cb3) (h11 : ∀ v ∈ cb3_32, f v ∈ cb3) :
    ∀ v ∈ cb3, f v ∈ cb3 := by
  intro v hv
  simp only [cb3, List.mem_append] at hv
  rcases hv with ((((((((((m0 | m1) | m2) | m3) | m4) | m5) | m6) | m7) | m8) | m9) | m10) | m11
  · exact h0 v m0
  · exact h1 v m1
  · exact h2 v m2
  · exact h3 v m3
  · exact h4 v m4
  · exact h5 v m5
  · exact h6 v m6
  · exact h7 v m7
  · exact h8 v m8
  · exact h9 v m9
  · exact h10 v m10
  · exact h11 v m11

private theorem cb2_flip0 : ∀ v ∈ cb2, flip0 v ∈ cb2 :=
  cb2_closed flip0
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (by revert v hv; decide))))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide))))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide)))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inr (by revert v hv; decide))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inr (by revert v hv; decide)))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inr (by revert v hv; decide))

private theorem cb2_flip1 : ∀ v ∈ cb2, flip1 v ∈ cb2 :=
  cb2_closed flip1
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (by revert v hv; decide))))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide))))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide)))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inr (by revert v hv; decide))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inr (by revert v hv; decide)))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inr (by revert v hv; decide))

private theorem cb2_flip2 : ∀ v ∈ cb2, flip2 v ∈ cb2 :=
  cb2_closed flip2
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (by revert v hv; decide))))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide))))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide)))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inr (by revert v hv; decide))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inr (by revert v hv; decide)))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inr (by revert v hv; decide))

private theorem cb2_flip3 : ∀ v ∈ cb2, flip3 v ∈ cb2 :=
  cb2_closed flip3
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (by revert v hv; decide))))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide))))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide)))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inr (by revert v hv; decide))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inr (by revert v hv; decide)))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inr (by revert v hv; decide))

private theorem cb2_swap01 : ∀ v ∈ cb2, swap01 v ∈ cb2 :=
  cb2_closed swap01
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (by revert v hv; decide))))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inr (by revert v hv; decide))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inr (by revert v hv; decide)))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide))))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide)))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inr (by revert v hv; decide))

private theorem cb2_swap12 : ∀ v ∈ cb2, swap12 v ∈ cb2 :=
  cb2_closed swap12
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide))))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (by revert v hv; decide))))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide)))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inr (by revert v hv; decide))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inr (by revert v hv; decide))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inr (by revert v hv; decide)))

private theorem cb2_swap23 : ∀ v ∈ cb2, swap23 v ∈ cb2 :=
  cb2_closed swap23
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (by revert v hv; decide))))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide)))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide))))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inr (by revert v hv; decide)))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inl (Or.inl (Or.inr (by revert v hv; decide))))
    (fun v hv => by simp only [cb2, List.mem_append]; exact Or.inr (by revert v hv; decide))

private theorem cb3_flip_id (f : Vec4 → Vec4)
    (h01 : ∀ v ∈ cb3_01, f v ∈ cb3_01) (h02 : ∀ v ∈ cb3_02, f v ∈ cb3_02) (h03 : ∀ v ∈ cb3_03, f v ∈ cb3_03)
    (h10 : ∀ v ∈ cb3_10, f v ∈ cb3_10) (h12 : ∀ v ∈ cb3_12, f v ∈ cb3_12) (h13 : ∀ v ∈ cb3_13, f v ∈ cb3_13)
    (h20 : ∀ v ∈ cb3_20, f v ∈ cb3_20) (h21 : ∀ v ∈ cb3_21, f v ∈ cb3_21) (h23 : ∀ v ∈ cb3_23, f v ∈ cb3_23)
    (h30 : ∀ v ∈ cb3_30, f v ∈ cb3_30) (h31 : ∀ v ∈ cb3_31, f v ∈ cb3_31) (h32 : ∀ v ∈ cb3_32, f v ∈ cb3_32) :
    ∀ v ∈ cb3, f v ∈ cb3 := by
  intro v hv
  simp only [cb3, List.mem_append] at hv ⊢
  rcases hv with ((((((((((m | m) | m) | m) | m) | m) | m) | m) | m) | m) | m) | m
  · exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (h01 v m)))))))))))
  · exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (h02 v m)))))))))))
  · exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (h03 v m))))))))))
  · exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (h10 v m)))))))))
  · exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (h12 v m))))))))
  · exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (h13 v m)))))))
  · exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (h20 v m))))))
  · exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (h21 v m)))))
  · exact Or.inl (Or.inl (Or.inl (Or.inr (h23 v m))))
  · exact Or.inl (Or.inl (Or.inr (h30 v m)))
  · exact Or.inl (Or.inr (h31 v m))
  · exact Or.inr (h32 v m)

private theorem cb3_flip0 : ∀ v ∈ cb3, flip0 v ∈ cb3 :=
  cb3_flip_id flip0 (by decide) (by decide) (by decide) (by decide) (by decide) (by decide)
    (by decide) (by decide) (by decide) (by decide) (by decide) (by decide)
private theorem cb3_flip1 : ∀ v ∈ cb3, flip1 v ∈ cb3 :=
  cb3_flip_id flip1 (by decide) (by decide) (by decide) (by decide) (by decide) (by decide)
    (by decide) (by decide) (by decide) (by decide) (by decide) (by decide)
private theorem cb3_flip2 : ∀ v ∈ cb3, flip2 v ∈ cb3 :=
  cb3_flip_id flip2 (by decide) (by decide) (by decide) (by decide) (by decide) (by decide)
    (by decide) (by decide) (by decide) (by decide) (by decide) (by decide)
private theorem cb3_flip3 : ∀ v ∈ cb3, flip3 v ∈ cb3 :=
  cb3_flip_id flip3 (by decide) (by decide) (by decide) (by decide) (by decide) (by decide)
    (by decide) (by decide) (by decide) (by decide) (by decide) (by decide)

private theorem cb3_swap01 : ∀ v ∈ cb3, swap01 v ∈ cb3 :=
  cb3_closed swap01
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide))))))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide)))))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide))))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (by revert v hv; decide))))))))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide))))))))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide)))))))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide)))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide)))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inr (by revert v hv; decide)))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inr (by revert v hv; decide))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inr (by revert v hv; decide))

private theorem cb3_swap12 : ∀ v ∈ cb3, swap12 v ∈ cb3 :=
  cb3_closed swap12
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide))))))))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (by revert v hv; decide))))))))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide)))))))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide)))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide)))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide))))))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide)))))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide))))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inr (by revert v hv; decide))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inr (by revert v hv; decide))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inr (by revert v hv; decide)))

private theorem cb3_swap23 : ∀ v ∈ cb3, swap23 v ∈ cb3 :=
  cb3_closed swap23
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (by revert v hv; decide))))))))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide)))))))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide))))))))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide))))))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide))))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide)))))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inr (by revert v hv; decide))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inr (by revert v hv; decide)))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inr (by revert v hv; decide))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide)))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide))))))
    (fun v hv => by simp only [cb3, List.mem_append]; exact Or.inl (Or.inl (Or.inl (Or.inr (by revert v hv; decide)))))

private theorem cb_closed (f : Vec4 → Vec4)
    (h0 : ∀ v ∈ cb0, f v ∈ cb0) (h1 : ∀ v ∈ cb1, f v ∈ cb1)
    (h2 : ∀ v ∈ cb2, f v ∈ cb2) (h3 : ∀ v ∈ cb3, f v ∈ cb3) :
    ∀ v ∈ codebook, f v ∈ codebook := by
  intro v hv
  simp only [codebook, List.mem_append] at hv ⊢
  rcases hv with ((m0 | m1) | m2) | m3
  · exact Or.inl (Or.inl (Or.inl (h0 v m0)))
  · exact Or.inl (Or.inl (Or.inr (h1 v m1)))
  · exact Or.inl (Or.inr (h2 v m2))
  · exact Or.inr (h3 v m3)

private def good (x : Vec4) : Prop :=
  ∃ v ∈ codebook, 4 * (dot x v) * (dot x v) ≥ 3 * normSq x * normSq v

private theorem transport (f : Vec4 → Vec4)
    (hdot : ∀ x v, dot (f x) v = dot x (f v))
    (hnorm : ∀ w, normSq (f w) = normSq w)
    (hmem : ∀ v ∈ codebook, f v ∈ codebook)
    (x : Vec4) (hx : good (f x)) : good x := by
  rcases hx with ⟨v, hv, hbound⟩
  refine ⟨f v, hmem v hv, ?_⟩
  rw [← hdot x v, hnorm v, ← hnorm x]
  exact hbound

private theorem good_of_flip0 (x : Vec4) (h : good (flip0 x)) : good x :=
  transport flip0 dot_flip0 normSq_flip0
    (cb_closed flip0 cb0_flip0 cb1_flip0 cb2_flip0 cb3_flip0) x h
private theorem good_of_flip1 (x : Vec4) (h : good (flip1 x)) : good x :=
  transport flip1 dot_flip1 normSq_flip1
    (cb_closed flip1 cb0_flip1 cb1_flip1 cb2_flip1 cb3_flip1) x h
private theorem good_of_flip2 (x : Vec4) (h : good (flip2 x)) : good x :=
  transport flip2 dot_flip2 normSq_flip2
    (cb_closed flip2 cb0_flip2 cb1_flip2 cb2_flip2 cb3_flip2) x h
private theorem good_of_flip3 (x : Vec4) (h : good (flip3 x)) : good x :=
  transport flip3 dot_flip3 normSq_flip3
    (cb_closed flip3 cb0_flip3 cb1_flip3 cb2_flip3 cb3_flip3) x h
private theorem good_of_swap01 (x : Vec4) (h : good (swap01 x)) : good x :=
  transport swap01 dot_swap01 normSq_swap01
    (cb_closed swap01 cb0_swap01 cb1_swap01 cb2_swap01 cb3_swap01) x h
private theorem good_of_swap12 (x : Vec4) (h : good (swap12 x)) : good x :=
  transport swap12 dot_swap12 normSq_swap12
    (cb_closed swap12 cb0_swap12 cb1_swap12 cb2_swap12 cb3_swap12) x h
private theorem good_of_swap23 (x : Vec4) (h : good (swap23 x)) : good x :=
  transport swap23 dot_swap23 normSq_swap23
    (cb_closed swap23 cb0_swap23 cb1_swap23 cb2_swap23 cb3_swap23) x h

private def lin4 (a0 a1 a2 a3 : Int) (r0 r1 r2 r3 : Vec4) : Vec4 :=
  ⟨ a0 * r0.x0 + a1 * r1.x0 + a2 * r2.x0 + a3 * r3.x0,
    a0 * r0.x1 + a1 * r1.x1 + a2 * r2.x1 + a3 * r3.x1,
    a0 * r0.x2 + a1 * r1.x2 + a2 * r2.x2 + a3 * r3.x2,
    a0 * r0.x3 + a1 * r1.x3 + a2 * r2.x3 + a3 * r3.x3 ⟩

private theorem dot_comm (a b : Vec4) : dot a b = dot b a := by
  simp only [dot, Int.mul_comm]

private theorem dot_lin4 (a0 a1 a2 a3 : Int) (r0 r1 r2 r3 v : Vec4) :
    dot (lin4 a0 a1 a2 a3 r0 r1 r2 r3) v =
      a0 * dot r0 v + a1 * dot r1 v + a2 * dot r2 v + a3 * dot r3 v := by
  simp only [lin4, dot, Int.add_mul, Int.mul_add, Int.mul_assoc]
  omega

private theorem mul_diag (a d : Int) : a * (a * d) = d * (a * a) := by
  rw [← Int.mul_assoc, Int.mul_comm (a * a) d]

private theorem mul_pair (a b d : Int) : a * (b * d) + b * (a * d) = (2 * d) * (a * b) := by
  have h1 : a * (b * d) = d * (a * b) := by
    rw [← Int.mul_assoc, Int.mul_comm (a * b) d]
  have h2 : b * (a * d) = d * (a * b) := by
    rw [← Int.mul_assoc, Int.mul_comm b a, Int.mul_comm (a * b) d]
  rw [h1, h2]
  have h3 : (2 * d) * (a * b) = d * (a * b) + d * (a * b) := by
    rw [Int.two_mul, Int.add_mul]
  omega

private theorem mul_cross (a b d1 d2 : Int) :
    (a * d1) * (b * d2) + (b * d2) * (a * d1) = (2 * d1 * d2) * (a * b) := by
  have h1 : (a * d1) * (b * d2) = (d1 * d2) * (a * b) := by
    calc (a * d1) * (b * d2)
        = a * (d1 * (b * d2)) := Int.mul_assoc _ _ _
      _ = a * (b * (d1 * d2)) := by rw [← Int.mul_assoc d1 b d2, Int.mul_comm d1 b, Int.mul_assoc b d1 d2]
      _ = (a * b) * (d1 * d2) := by rw [← Int.mul_assoc]
      _ = (d1 * d2) * (a * b) := Int.mul_comm _ _
  have h2 : (b * d2) * (a * d1) = (a * d1) * (b * d2) := Int.mul_comm _ _
  rw [h2, h1]
  have h3 : (2 * d1 * d2) * (a * b) = (d1 * d2) * (a * b) + (d1 * d2) * (a * b) := by
    have : 2 * d1 * d2 = (d1 * d2) + (d1 * d2) := by
      rw [Int.mul_assoc, Int.two_mul]
    rw [this, Int.add_mul]
  omega

private theorem mul_sq (a d : Int) : (a * d) * (a * d) = (d * d) * (a * a) := by
  calc (a * d) * (a * d)
      = a * (d * (a * d)) := Int.mul_assoc _ _ _
    _ = a * (a * (d * d)) := by rw [← Int.mul_assoc d a d, Int.mul_comm d a, Int.mul_assoc a d d]
    _ = (a * a) * (d * d) := by rw [← Int.mul_assoc]
    _ = (d * d) * (a * a) := Int.mul_comm _ _

private theorem normSq_lin4 (a0 a1 a2 a3 : Int) (r0 r1 r2 r3 : Vec4) :
    normSq (lin4 a0 a1 a2 a3 r0 r1 r2 r3) =
      (dot r0 r0) * (a0 * a0) + (2 * dot r0 r1) * (a0 * a1) +
      (2 * dot r0 r2) * (a0 * a2) + (2 * dot r0 r3) * (a0 * a3) +
      (dot r1 r1) * (a1 * a1) + (2 * dot r1 r2) * (a1 * a2) +
      (2 * dot r1 r3) * (a1 * a3) + (dot r2 r2) * (a2 * a2) +
      (2 * dot r2 r3) * (a2 * a3) + (dot r3 r3) * (a3 * a3) := by
  unfold normSq
  rw [dot_lin4]
  rw [dot_comm r0 (lin4 a0 a1 a2 a3 r0 r1 r2 r3), dot_comm r1 (lin4 a0 a1 a2 a3 r0 r1 r2 r3),
      dot_comm r2 (lin4 a0 a1 a2 a3 r0 r1 r2 r3), dot_comm r3 (lin4 a0 a1 a2 a3 r0 r1 r2 r3)]
  simp only [dot_lin4]
  rw [dot_comm r1 r0, dot_comm r2 r0, dot_comm r3 r0, dot_comm r2 r1, dot_comm r3 r1, dot_comm r3 r2]
  simp only [Int.mul_add]
  have e00 := mul_diag a0 (dot r0 r0)
  have e11 := mul_diag a1 (dot r1 r1)
  have e22 := mul_diag a2 (dot r2 r2)
  have e33 := mul_diag a3 (dot r3 r3)
  have e01 := mul_pair a0 a1 (dot r0 r1)
  have e02 := mul_pair a0 a2 (dot r0 r2)
  have e03 := mul_pair a0 a3 (dot r0 r3)
  have e12 := mul_pair a1 a2 (dot r1 r2)
  have e13 := mul_pair a1 a3 (dot r1 r3)
  have e23 := mul_pair a2 a3 (dot r2 r3)
  omega

private theorem sq_sum4 (a0 a1 a2 a3 d0 d1 d2 d3 : Int) :
    (a0 * d0 + a1 * d1 + a2 * d2 + a3 * d3) * (a0 * d0 + a1 * d1 + a2 * d2 + a3 * d3) =
      (d0 * d0) * (a0 * a0) + (2 * d0 * d1) * (a0 * a1) +
      (2 * d0 * d2) * (a0 * a2) + (2 * d0 * d3) * (a0 * a3) +
      (d1 * d1) * (a1 * a1) + (2 * d1 * d2) * (a1 * a2) +
      (2 * d1 * d3) * (a1 * a3) + (d2 * d2) * (a2 * a2) +
      (2 * d2 * d3) * (a2 * a3) + (d3 * d3) * (a3 * a3) := by
  simp only [Int.add_mul, Int.mul_add]
  have s00 := mul_sq a0 d0
  have s11 := mul_sq a1 d1
  have s22 := mul_sq a2 d2
  have s33 := mul_sq a3 d3
  have s01 := mul_cross a0 a1 d0 d1
  have s02 := mul_cross a0 a2 d0 d2
  have s03 := mul_cross a0 a3 d0 d3
  have s12 := mul_cross a1 a2 d1 d2
  have s13 := mul_cross a1 a3 d1 d3
  have s23 := mul_cross a2 a3 d2 d3
  omega

private theorem t_diag (d n g p : Int) :
    4 * ((d * d) * p) - 3 * (g * p) * n = (4 * d * d - 3 * n * g) * p := by
  have h1 : 4 * ((d * d) * p) = (4 * d * d) * p := by
    rw [← Int.mul_assoc, Int.mul_assoc 4 d d]
  have h2 : 3 * (g * p) * n = (3 * n * g) * p := by
    calc 3 * (g * p) * n
        = (3 * g * p) * n := by rw [← Int.mul_assoc 3 g p]
      _ = (3 * g) * (p * n) := Int.mul_assoc _ _ _
      _ = (3 * g) * (n * p) := by rw [Int.mul_comm p n]
      _ = (3 * g * n) * p := by rw [← Int.mul_assoc]
      _ = (3 * n * g) * p := by rw [Int.mul_assoc 3 g n, Int.mul_comm g n, ← Int.mul_assoc 3 n g]
  rw [h1, h2, Int.sub_mul]

private theorem t_off (d1 d2 n g p : Int) :
    4 * ((2 * d1 * d2) * p) - 3 * ((2 * g) * p) * n =
      (2 * (4 * d1 * d2 - 3 * n * g)) * p := by
  have h1 : 4 * ((2 * d1 * d2) * p) = (2 * (4 * d1 * d2)) * p := by
    have a : 4 * (2 * d1 * d2) = 2 * (4 * d1 * d2) := by
      calc 4 * (2 * d1 * d2)
          = 4 * (2 * (d1 * d2)) := by rw [Int.mul_assoc 2 d1 d2]
        _ = (4 * 2) * (d1 * d2) := by rw [← Int.mul_assoc]
        _ = (2 * 4) * (d1 * d2) := by rw [Int.mul_comm 4 2]
        _ = 2 * (4 * (d1 * d2)) := Int.mul_assoc _ _ _
        _ = 2 * (4 * d1 * d2) := by rw [← Int.mul_assoc 4 d1 d2]
    rw [← Int.mul_assoc, a]
  have h2 : 3 * ((2 * g) * p) * n = (2 * (3 * n * g)) * p := by
    have b : 3 * (2 * g) * n = 2 * (3 * n * g) := by
      calc 3 * (2 * g) * n
          = (3 * 2 * g) * n := by rw [← Int.mul_assoc 3 2 g]
        _ = (2 * 3 * g) * n := by rw [Int.mul_comm 3 2]
        _ = 2 * (3 * g * n) := by rw [Int.mul_assoc 2 3 g, Int.mul_assoc 2 (3 * g) n]
        _ = 2 * (3 * n * g) := by rw [Int.mul_assoc 3 g n, Int.mul_comm g n, ← Int.mul_assoc 3 n g]
    calc 3 * ((2 * g) * p) * n
        = (3 * (2 * g) * p) * n := by rw [← Int.mul_assoc 3 (2 * g) p]
      _ = (3 * (2 * g)) * (p * n) := Int.mul_assoc _ _ _
      _ = (3 * (2 * g)) * (n * p) := by rw [Int.mul_comm p n]
      _ = (3 * (2 * g) * n) * p := by rw [← Int.mul_assoc]
      _ = (2 * (3 * n * g)) * p := by rw [b]
  rw [h1, h2, ← Int.sub_mul, Int.mul_sub]

private theorem gram_expand (v r0 r1 r2 r3 : Vec4) (a0 a1 a2 a3 : Int) :
    4 * (dot (lin4 a0 a1 a2 a3 r0 r1 r2 r3) v) * (dot (lin4 a0 a1 a2 a3 r0 r1 r2 r3) v) -
      3 * normSq (lin4 a0 a1 a2 a3 r0 r1 r2 r3) * normSq v =
      (4 * dot r0 v * dot r0 v - 3 * normSq v * dot r0 r0) * (a0 * a0) +
      (2 * (4 * dot r0 v * dot r1 v - 3 * normSq v * dot r0 r1)) * (a0 * a1) +
      (2 * (4 * dot r0 v * dot r2 v - 3 * normSq v * dot r0 r2)) * (a0 * a2) +
      (2 * (4 * dot r0 v * dot r3 v - 3 * normSq v * dot r0 r3)) * (a0 * a3) +
      (4 * dot r1 v * dot r1 v - 3 * normSq v * dot r1 r1) * (a1 * a1) +
      (2 * (4 * dot r1 v * dot r2 v - 3 * normSq v * dot r1 r2)) * (a1 * a2) +
      (2 * (4 * dot r1 v * dot r3 v - 3 * normSq v * dot r1 r3)) * (a1 * a3) +
      (4 * dot r2 v * dot r2 v - 3 * normSq v * dot r2 r2) * (a2 * a2) +
      (2 * (4 * dot r2 v * dot r3 v - 3 * normSq v * dot r2 r3)) * (a2 * a3) +
      (4 * dot r3 v * dot r3 v - 3 * normSq v * dot r3 r3) * (a3 * a3) := by
  have hd := dot_lin4 a0 a1 a2 a3 r0 r1 r2 r3 v
  have hn := normSq_lin4 a0 a1 a2 a3 r0 r1 r2 r3
  have hsq := sq_sum4 a0 a1 a2 a3 (dot r0 v) (dot r1 v) (dot r2 v) (dot r3 v)
  rw [hd, hn, Int.mul_assoc 4, hsq]
  simp only [Int.mul_add, Int.add_mul]
  have d0 := t_diag (dot r0 v) (normSq v) (dot r0 r0) (a0 * a0)
  have d1 := t_diag (dot r1 v) (normSq v) (dot r1 r1) (a1 * a1)
  have d2 := t_diag (dot r2 v) (normSq v) (dot r2 r2) (a2 * a2)
  have d3 := t_diag (dot r3 v) (normSq v) (dot r3 r3) (a3 * a3)
  have o01 := t_off (dot r0 v) (dot r1 v) (normSq v) (dot r0 r1) (a0 * a1)
  have o02 := t_off (dot r0 v) (dot r2 v) (normSq v) (dot r0 r2) (a0 * a2)
  have o03 := t_off (dot r0 v) (dot r3 v) (normSq v) (dot r0 r3) (a0 * a3)
  have o12 := t_off (dot r1 v) (dot r2 v) (normSq v) (dot r1 r2) (a1 * a2)
  have o13 := t_off (dot r1 v) (dot r3 v) (normSq v) (dot r1 r3) (a1 * a3)
  have o23 := t_off (dot r2 v) (dot r3 v) (normSq v) (dot r2 r3) (a2 * a3)
  omega

private theorem cprod_nonneg {c a b : Int} (hc : c ≥ 0) (ha : a ≥ 0) (hb : b ≥ 0) :
    c * (a * b) ≥ 0 :=
  Int.mul_nonneg hc (Int.mul_nonneg ha hb)

private theorem quad10_nonneg (a0 a1 a2 a3 : Int)
    (h0 : a0 ≥ 0) (h1 : a1 ≥ 0) (h2 : a2 ≥ 0) (h3 : a3 ≥ 0)
    (c00 c01 c02 c03 c11 c12 c13 c22 c23 c33 : Int)
    (k00 : c00 ≥ 0) (k01 : c01 ≥ 0) (k02 : c02 ≥ 0) (k03 : c03 ≥ 0)
    (k11 : c11 ≥ 0) (k12 : c12 ≥ 0) (k13 : c13 ≥ 0)
    (k22 : c22 ≥ 0) (k23 : c23 ≥ 0) (k33 : c33 ≥ 0) :
    c00*(a0*a0) + c01*(a0*a1) + c02*(a0*a2) + c03*(a0*a3) +
    c11*(a1*a1) + c12*(a1*a2) + c13*(a1*a3) +
    c22*(a2*a2) + c23*(a2*a3) + c33*(a3*a3) ≥ 0 := by
  have t00 := cprod_nonneg k00 h0 h0
  have t01 := cprod_nonneg k01 h0 h1
  have t02 := cprod_nonneg k02 h0 h2
  have t03 := cprod_nonneg k03 h0 h3
  have t11 := cprod_nonneg k11 h1 h1
  have t12 := cprod_nonneg k12 h1 h2
  have t13 := cprod_nonneg k13 h1 h3
  have t22 := cprod_nonneg k22 h2 h2
  have t23 := cprod_nonneg k23 h2 h3
  have t33 := cprod_nonneg k33 h3 h3
  omega

private theorem gram_leaf (v r0 r1 r2 r3 : Vec4) (y : Vec4) (a0 a1 a2 a3 : Int)
    (hy : y = lin4 a0 a1 a2 a3 r0 r1 r2 r3)
    (h0 : a0 ≥ 0) (h1 : a1 ≥ 0) (h2 : a2 ≥ 0) (h3 : a3 ≥ 0)
    (k00 : 4 * dot r0 v * dot r0 v - 3 * normSq v * dot r0 r0 ≥ 0)
    (k01 : 2 * (4 * dot r0 v * dot r1 v - 3 * normSq v * dot r0 r1) ≥ 0)
    (k02 : 2 * (4 * dot r0 v * dot r2 v - 3 * normSq v * dot r0 r2) ≥ 0)
    (k03 : 2 * (4 * dot r0 v * dot r3 v - 3 * normSq v * dot r0 r3) ≥ 0)
    (k11 : 4 * dot r1 v * dot r1 v - 3 * normSq v * dot r1 r1 ≥ 0)
    (k12 : 2 * (4 * dot r1 v * dot r2 v - 3 * normSq v * dot r1 r2) ≥ 0)
    (k13 : 2 * (4 * dot r1 v * dot r3 v - 3 * normSq v * dot r1 r3) ≥ 0)
    (k22 : 4 * dot r2 v * dot r2 v - 3 * normSq v * dot r2 r2 ≥ 0)
    (k23 : 2 * (4 * dot r2 v * dot r3 v - 3 * normSq v * dot r2 r3) ≥ 0)
    (k33 : 4 * dot r3 v * dot r3 v - 3 * normSq v * dot r3 r3 ≥ 0) :
    4 * (dot y v) * (dot y v) ≥ 3 * normSq y * normSq v := by
  subst hy
  have hg := gram_expand v r0 r1 r2 r3 a0 a1 a2 a3
  have hq := quad10_nonneg a0 a1 a2 a3 h0 h1 h2 h3 _ _ _ _ _ _ _ _ _ _
    k00 k01 k02 k03 k11 k12 k13 k22 k23 k33
  omega

private theorem mem_cb0_axis0 : (⟨1, 0, 0, 0⟩ : Vec4) ∈ codebook := by
  simp only [codebook, List.mem_append]
  exact Or.inl (Or.inl (Or.inl (by decide)))

private theorem mem_cb2_4300 : (⟨4, 3, 0, 0⟩ : Vec4) ∈ codebook := by
  simp only [codebook, cb2, List.mem_append]
  exact Or.inl (Or.inr (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (by decide)))))))

private theorem mem_cb3_2210 : (⟨2, 2, 1, 0⟩ : Vec4) ∈ codebook := by
  simp only [codebook, cb3, List.mem_append]
  exact Or.inr (Or.inr (by decide))

private theorem mem_cb1_1111 : (⟨1, 1, 1, 1⟩ : Vec4) ∈ codebook := by
  simp only [codebook, List.mem_append]
  exact Or.inl (Or.inl (Or.inr (by decide)))

private def chamber (y : Vec4) : Prop :=
  y.x0 ≥ y.x1 ∧ y.x1 ≥ y.x2 ∧ y.x2 ≥ y.x3 ∧ y.x3 ≥ 0

private theorem chamber_bound (y : Vec4) (hy : chamber y) : good y := by
  rcases y with ⟨y0, y1, y2, y3⟩
  rcases hy with ⟨w0, w1, w2, w3⟩
  dsimp only at w0 w1 w2 w3
  by_cases s0 : y0 - y1 - y3 ≥ 0
  · by_cases s1 : y0 - y1 - y2 ≥ 0
    · by_cases s2 : y0 - 2 * y1 ≥ 0
      · by_cases s3 : y0 - 2 * y1 - y3 ≥ 0
        · by_cases s4 : y0 - 2 * y1 - y2 ≥ 0
          · refine ⟨⟨1, 0, 0, 0⟩, mem_cb0_axis0, ?_⟩
            exact gram_leaf ⟨1, 0, 0, 0⟩ ⟨1, 0, 0, 0⟩ ⟨2, 1, 0, 0⟩ ⟨3, 1, 1, 0⟩ ⟨3, 1, 1, 1⟩
              ⟨y0, y1, y2, y3⟩ (y0 - 2 * y1 - y2) (y1 - y2) (y2 - y3) y3
              (by simp only [lin4, Vec4.mk.injEq]; exact ⟨by omega, by omega, by omega, by omega⟩)
              s4 (by omega) (by omega) w3
              (by decide) (by decide) (by decide) (by decide) (by decide)
              (by decide) (by decide) (by decide) (by decide) (by decide)
          · refine ⟨⟨4, 3, 0, 0⟩, mem_cb2_4300, ?_⟩
            exact gram_leaf ⟨4, 3, 0, 0⟩ ⟨3, 1, 1, 0⟩ ⟨2, 1, 0, 0⟩ ⟨2, 1, 1, 0⟩ ⟨3, 1, 1, 1⟩
              ⟨y0, y1, y2, y3⟩ (y0 - 2 * y1 - y3) (y1 - y2) (-y0 + 2 * y1 + y2) y3
              (by simp only [lin4, Vec4.mk.injEq]; exact ⟨by omega, by omega, by omega, by omega⟩)
              s3 (by omega) (by omega) w3
              (by decide) (by decide) (by decide) (by decide) (by decide)
              (by decide) (by decide) (by decide) (by decide) (by decide)
        · refine ⟨⟨2, 2, 1, 0⟩, mem_cb3_2210, ?_⟩
          exact gram_leaf ⟨2, 2, 1, 0⟩ ⟨3, 1, 1, 1⟩ ⟨2, 1, 0, 0⟩ ⟨2, 1, 1, 0⟩ ⟨2, 1, 1, 1⟩
            ⟨y0, y1, y2, y3⟩ (y0 - 2 * y1) (y1 - y2) (y2 - y3) (-y0 + 2 * y1 + y3)
            (by simp only [lin4, Vec4.mk.injEq]; exact ⟨by omega, by omega, by omega, by omega⟩)
            s2 (by omega) (by omega) (by omega)
            (by decide) (by decide) (by decide) (by decide) (by decide)
            (by decide) (by decide) (by decide) (by decide) (by decide)
      · refine ⟨⟨2, 2, 1, 0⟩, mem_cb3_2210, ?_⟩
        exact gram_leaf ⟨2, 2, 1, 0⟩ ⟨2, 1, 0, 0⟩ ⟨1, 1, 0, 0⟩ ⟨2, 1, 1, 0⟩ ⟨2, 1, 1, 1⟩
          ⟨y0, y1, y2, y3⟩ (y0 - y1 - y2) (-y0 + 2 * y1) (y2 - y3) y3
          (by simp only [lin4, Vec4.mk.injEq]; exact ⟨by omega, by omega, by omega, by omega⟩)
          s1 (by omega) (by omega) w3
          (by decide) (by decide) (by decide) (by decide) (by decide)
          (by decide) (by decide) (by decide) (by decide) (by decide)
    · refine ⟨⟨2, 2, 1, 0⟩, mem_cb3_2210, ?_⟩
      exact gram_leaf ⟨2, 2, 1, 0⟩ ⟨2, 1, 1, 0⟩ ⟨1, 1, 0, 0⟩ ⟨1, 1, 1, 0⟩ ⟨2, 1, 1, 1⟩
        ⟨y0, y1, y2, y3⟩ (y0 - y1 - y3) (y1 - y2) (-y0 + y1 + y2) y3
        (by simp only [lin4, Vec4.mk.injEq]; exact ⟨by omega, by omega, by omega, by omega⟩)
        s0 (by omega) (by omega) w3
        (by decide) (by decide) (by decide) (by decide) (by decide)
        (by decide) (by decide) (by decide) (by decide) (by decide)
  · by_cases s5 : y0 - y2 - y3 ≥ 0
    · refine ⟨⟨2, 2, 1, 0⟩, mem_cb3_2210, ?_⟩
      exact gram_leaf ⟨2, 2, 1, 0⟩ ⟨2, 1, 1, 1⟩ ⟨1, 1, 0, 0⟩ ⟨1, 1, 1, 0⟩ ⟨2, 2, 1, 1⟩
        ⟨y0, y1, y2, y3⟩ (y0 - y1) (y0 - y2 - y3) (y2 - y3) (-y0 + y1 + y3)
        (by simp only [lin4, Vec4.mk.injEq]; exact ⟨by omega, by omega, by omega, by omega⟩)
        (by omega) s5 (by omega) (by omega)
        (by decide) (by decide) (by decide) (by decide) (by decide)
        (by decide) (by decide) (by decide) (by decide) (by decide)
    · refine ⟨⟨1, 1, 1, 1⟩, mem_cb1_1111, ?_⟩
      exact gram_leaf ⟨1, 1, 1, 1⟩ ⟨2, 1, 1, 1⟩ ⟨2, 2, 1, 1⟩ ⟨1, 1, 1, 0⟩ ⟨1, 1, 1, 1⟩
        ⟨y0, y1, y2, y3⟩ (y0 - y1) (y1 - y2) (y2 - y3) (-y0 + y2 + y3)
        (by simp only [lin4, Vec4.mk.injEq]; exact ⟨by omega, by omega, by omega, by omega⟩)
        (by omega) (by omega) (by omega) (by omega)
        (by decide) (by decide) (by decide) (by decide) (by decide)
        (by decide) (by decide) (by decide) (by decide) (by decide)

private theorem nonneg_all (x : Vec4) (h : ∀ y, y.x0 ≥ 0 ∧ y.x1 ≥ 0 ∧ y.x2 ≥ 0 ∧ y.x3 ≥ 0 → good y) :
    good x := by
  have f0 : ∀ a : Vec4, (∀ y, y.x0 ≥ 0 → good y) → good a := fun a ha =>
    if h0 : a.x0 ≥ 0 then ha a h0 else good_of_flip0 a (ha (flip0 a) (by simp only [flip0]; omega))
  have f1 : ∀ a : Vec4, (∀ y, y.x0 ≥ 0 ∧ y.x1 ≥ 0 → good y) → good a := fun a ha =>
    f0 a fun b hb0 =>
      if h1 : b.x1 ≥ 0 then ha b ⟨hb0, h1⟩
      else good_of_flip1 b (ha (flip1 b) ⟨by simp only [flip1]; omega, by simp only [flip1]; omega⟩)
  have f2 : ∀ a : Vec4, (∀ y, y.x0 ≥ 0 ∧ y.x1 ≥ 0 ∧ y.x2 ≥ 0 → good y) → good a := fun a ha =>
    f1 a fun b hb01 =>
      if h2 : b.x2 ≥ 0 then ha b ⟨hb01.1, hb01.2, h2⟩
      else good_of_flip2 b (ha (flip2 b) ⟨by simp only [flip2]; omega, by simp only [flip2]; omega, by simp only [flip2]; omega⟩)
  exact f2 x fun b hb012 =>
    if h3 : b.x3 ≥ 0 then h b ⟨hb012.1, hb012.2.1, hb012.2.2, h3⟩
    else good_of_flip3 b (h (flip3 b) ⟨by simp only [flip3]; omega, by simp only [flip3]; omega, by simp only [flip3]; omega, by simp only [flip3]; omega⟩)

private theorem all_good (x : Vec4) : good x := by
  apply nonneg_all x
  intro y hy
  have c23 : ∀ a : Vec4, a.x0 ≥ 0 ∧ a.x1 ≥ 0 ∧ a.x2 ≥ 0 ∧ a.x3 ≥ 0 →
      (∀ z, z.x0 ≥ 0 ∧ z.x1 ≥ 0 ∧ z.x2 ≥ 0 ∧ z.x3 ≥ 0 ∧ z.x0 ≥ z.x1 ∧ z.x2 ≥ z.x3 → good z) →
      good a := by
    intro a ha hz
    rcases ha with ⟨ha0, ha1, ha2, ha3⟩
    by_cases h01 : a.x0 ≥ a.x1
    · by_cases h23 : a.x2 ≥ a.x3
      · exact hz a ⟨ha0, ha1, ha2, ha3, h01, h23⟩
      · exact good_of_swap23 a (hz (swap23 a) (by simp only [swap23]; omega))
    · by_cases h23 : a.x2 ≥ a.x3
      · exact good_of_swap01 a (hz (swap01 a) (by simp only [swap01]; omega))
      · exact good_of_swap01 a (good_of_swap23 (swap01 a) (hz (swap23 (swap01 a)) (by simp only [swap01, swap23]; omega)))
  apply c23 y hy
  intro z hz
  have ins2 : ∀ a : Vec4, a.x0 ≥ 0 ∧ a.x1 ≥ 0 ∧ a.x2 ≥ 0 ∧ a.x3 ≥ 0 ∧ a.x0 ≥ a.x1 ∧ a.x2 ≥ a.x3 →
      (∀ w, w.x2 ≥ 0 ∧ w.x3 ≥ 0 ∧ w.x0 ≥ w.x1 ∧ w.x1 ≥ w.x2 ∧ w.x0 ≥ w.x3 → good w) → good a := by
    intro a ha hw
    rcases ha with ⟨ha0, ha1, ha2, ha3, ha01, ha23⟩
    by_cases h12 : a.x1 ≥ a.x2
    · exact hw a ⟨ha2, ha3, ha01, h12, by omega⟩
    · by_cases h02 : a.x0 ≥ a.x2
      · exact good_of_swap12 a (hw (swap12 a) (by simp only [swap12]; omega))
      · exact good_of_swap12 a (good_of_swap01 (swap12 a) (hw (swap01 (swap12 a)) (by simp only [swap12, swap01]; omega)))
  apply ins2 z hz
  intro w hw
  rcases hw with ⟨hw2, hw3, hw01, hw12, hw03⟩
  by_cases h23 : w.x2 ≥ w.x3
  · exact chamber_bound w ⟨hw01, hw12, h23, hw3⟩
  · by_cases h13 : w.x1 ≥ w.x3
    · exact good_of_swap23 w (chamber_bound (swap23 w) (by simp only [chamber, swap23]; omega))
    · exact good_of_swap23 w (good_of_swap12 (swap23 w) (chamber_bound (swap12 (swap23 w)) (by simp only [chamber, swap23, swap12]; omega)))

theorem main_theorem : target_prop :=
  ⟨codebook, cb_valid, all_good⟩

end OpenRSI.B1Theory.Solution
