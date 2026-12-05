namespace OpenRSI.B1Theory

structure Vec4 where
  x0 : Int
  x1 : Int
  x2 : Int
  x3 : Int
  deriving DecidableEq, Repr

def dot (a b : Vec4) : Int :=
  a.x0 * b.x0 + a.x1 * b.x1 + a.x2 * b.x2 + a.x3 * b.x3

def normSq (a : Vec4) : Int := dot a a

def isCodebookValid (cb : List Vec4) : Prop :=
  cb.length ≤ 256 ∧ ∀ v ∈ cb, ∃ s : Int, s > 0 ∧ normSq v = s * s

def target_prop : Prop :=
  ∃ cb : List Vec4,
    isCodebookValid cb ∧
    ∀ x : Vec4, ∃ v ∈ cb, 4 * (dot x v) * (dot x v) ≥ 3 * normSq x * normSq v

end OpenRSI.B1Theory
