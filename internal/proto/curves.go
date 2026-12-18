package proto

import (
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
)

// Curve is a general short-Weierstrass prime curve y² = x³ + ax + b (mod p).
// We avoid crypto/elliptic.CurveParams arithmetic because CurveParams assumes
// a = -3 (mod p), which does not hold for Brainpool curves used in EU PACE.
type Curve struct {
	Name    string
	ID      int
	BitSize int
	P, A, B *big.Int
	N       *big.Int
	Gx, Gy  *big.Int
}

// Point is an affine point on a Curve (nil coordinates denote infinity).
type Point struct {
	X, Y *big.Int
}

// IsInfinity reports whether p is the point at infinity.
func (p Point) IsInfinity() bool { return p.X == nil || p.Y == nil }

// ByteLen returns the fixed-width byte length of a field element.
func (c *Curve) ByteLen() int { return (c.BitSize + 7) / 8 }

// Generator returns the curve's base point G.
func (c *Curve) Generator() Point {
	return Point{X: new(big.Int).Set(c.Gx), Y: new(big.Int).Set(c.Gy)}
}

// IsOnCurve reports whether pt lies on c and is not the point at infinity.
func (c *Curve) IsOnCurve(pt Point) bool {
	if pt.IsInfinity() {
		return false
	}
	if pt.X.Sign() < 0 || pt.X.Cmp(c.P) >= 0 || pt.Y.Sign() < 0 || pt.Y.Cmp(c.P) >= 0 {
		return false
	}
	y2 := new(big.Int).Mul(pt.Y, pt.Y)
	y2.Mod(y2, c.P)

	x3 := new(big.Int).Mul(pt.X, pt.X)
	x3.Mul(x3, pt.X)
	ax := new(big.Int).Mul(c.A, pt.X)
	rhs := x3.Add(x3, ax)
	rhs.Add(rhs, c.B)
	rhs.Mod(rhs, c.P)
	return y2.Cmp(rhs) == 0
}

// Add computes p1 + p2 on c.
func (c *Curve) Add(p1, p2 Point) Point {
	if p1.IsInfinity() {
		return p2
	}
	if p2.IsInfinity() {
		return p1
	}
	if p1.X.Cmp(p2.X) == 0 {
		if p1.Y.Cmp(p2.Y) == 0 && p1.Y.Sign() != 0 {
			return c.double(p1)
		}
		return Point{}
	}
	dy := new(big.Int).Sub(p2.Y, p1.Y)
	dx := new(big.Int).Sub(p2.X, p1.X)
	dx.Mod(dx, c.P)
	inv := new(big.Int).ModInverse(dx, c.P)
	if inv == nil {
		return Point{}
	}
	lam := dy.Mul(dy, inv)
	lam.Mod(lam, c.P)
	return c.finishAdd(p1, p2.X, lam)
}

func (c *Curve) double(pt Point) Point {
	if pt.IsInfinity() || pt.Y.Sign() == 0 {
		return Point{}
	}
	num := new(big.Int).Mul(pt.X, pt.X)
	num.Mul(num, big.NewInt(3))
	num.Add(num, c.A)
	den := new(big.Int).Lsh(pt.Y, 1)
	den.Mod(den, c.P)
	inv := new(big.Int).ModInverse(den, c.P)
	if inv == nil {
		return Point{}
	}
	lam := num.Mul(num, inv)
	lam.Mod(lam, c.P)
	return c.finishAdd(pt, pt.X, lam)
}

func (c *Curve) finishAdd(p1 Point, x2, lam *big.Int) Point {
	x3 := new(big.Int).Mul(lam, lam)
	x3.Sub(x3, p1.X)
	x3.Sub(x3, x2)
	x3.Mod(x3, c.P)

	y3 := new(big.Int).Sub(p1.X, x3)
	y3.Mul(y3, lam)
	y3.Sub(y3, p1.Y)
	y3.Mod(y3, c.P)
	return Point{X: x3, Y: y3}
}

// ScalarMult computes k * pt on c.
func (c *Curve) ScalarMult(pt Point, k *big.Int) Point {
	if pt.IsInfinity() || k.Sign() == 0 {
		return Point{}
	}
	s := new(big.Int).Mod(k, c.N)
	var res Point
	base := pt
	for i := range s.BitLen() {
		if s.Bit(i) == 1 {
			res = c.Add(res, base)
		}
		base = c.double(base)
	}
	return res
}

// GenerateKey returns a uniform scalar in [1, n-1] and k * gen.
func (c *Curve) GenerateKey(gen Point) (*big.Int, Point, error) {
	maxK := new(big.Int).Sub(c.N, big.NewInt(1))
	k, err := rand.Int(rand.Reader, maxK)
	if err != nil {
		return nil, Point{}, err
	}
	k.Add(k, big.NewInt(1))
	return k, c.ScalarMult(gen, k), nil
}

// MarshalUncompressed encodes pt as 0x04 || X || Y.
func (c *Curve) MarshalUncompressed(pt Point) []byte {
	n := c.ByteLen()
	out := make([]byte, 1+2*n)
	out[0] = 0x04
	pt.X.FillBytes(out[1 : 1+n])
	pt.Y.FillBytes(out[1+n : 1+2*n])
	return out
}

// UnmarshalUncompressed decodes 0x04 || X || Y and validates it lies on c.
func (c *Curve) UnmarshalUncompressed(data []byte) (Point, error) {
	n := c.ByteLen()
	if len(data) != 1+2*n || data[0] != 0x04 {
		return Point{}, errors.New("icao9303: invalid uncompressed EC point")
	}
	pt := Point{
		X: new(big.Int).SetBytes(data[1 : 1+n]),
		Y: new(big.Int).SetBytes(data[1+n : 1+2*n]),
	}
	if !c.IsOnCurve(pt) {
		return Point{}, errors.New("icao9303: EC point not on curve")
	}
	return pt, nil
}

// FixedX encodes pt.X as a fixed-width big-endian slice of c.ByteLen() bytes.
func (c *Curve) FixedX(pt Point) []byte {
	out := make([]byte, c.ByteLen())
	pt.X.FillBytes(out)
	return out
}

func mustHex(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("icao9303: invalid hex constant: " + s)
	}
	return v
}

func nistCurve(id int, std elliptic.Curve) *Curve {
	p := std.Params()
	a := new(big.Int).Sub(p.P, big.NewInt(3))
	return &Curve{
		Name:    p.Name,
		ID:      id,
		BitSize: p.BitSize,
		P:       new(big.Int).Set(p.P),
		A:       a,
		B:       new(big.Int).Set(p.B),
		N:       new(big.Int).Set(p.N),
		Gx:      new(big.Int).Set(p.Gx),
		Gy:      new(big.Int).Set(p.Gy),
	}
}

// StandardizedCurve returns the elliptic curve for a PACE standardized domain
// parameter ID per ICAO Doc 9303 Part 11 Table 5.
func StandardizedCurve(id int) (*Curve, error) {
	switch id {
	case 12:
		return nistCurve(12, elliptic.P256()), nil
	case 13:
		return &Curve{
			Name:    "brainpoolP256r1",
			ID:      13,
			BitSize: 256,
			P:       mustHex("A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377"),
			A:       mustHex("7D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9"),
			B:       mustHex("26DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B6"),
			Gx:      mustHex("8BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262"),
			Gy:      mustHex("547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997"),
			N:       mustHex("A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7"),
		}, nil
	case 15:
		return nistCurve(15, elliptic.P384()), nil
	case 16:
		return &Curve{
			Name:    "brainpoolP384r1",
			ID:      16,
			BitSize: 384,
			P:       mustHex("8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B412B1DA197FB71123ACD3A729901D1A71874700133107EC53"),
			A:       mustHex("7BC382C63D8C150C3C72080ACE05AFA0C2BEA28E4FB22787139165EFBA91F90F8AA5814A503AD4EB04A8C7DD22CE2826"),
			B:       mustHex("04A8C7DD22CE28268B39B55416F0447C2FB77DE107DCD2A62E880EA53EEB62D57CB4390295DBC9943AB78696FA504C11"),
			Gx:      mustHex("1D1C64F068CF45FFA2A63A81B7C13F6B8847A3E77EF14FE3DB7FCAFE0CBD10E8E826E03436D646AAEF87B2E247D4AF1E"),
			Gy:      mustHex("8ABE1D7520F9C2A45CB1EB8E95CFD55262B70B29FEEC5864E19C054FF99129280E4646217791811142820341263C5315"),
			N:       mustHex("8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7CF3AB6AF6B7FC3103B883202E9046565"),
		}, nil
	case 17:
		return &Curve{
			Name:    "brainpoolP512r1",
			ID:      17,
			BitSize: 512,
			P:       mustHex("AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA703308717D4D9B009BC66842AECDA12AE6A380E62881FF2F2D82C68528AA6056583A48F3"),
			A:       mustHex("7830A3318B603B89E2327145AC234CC594CBDD8D3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CA"),
			B:       mustHex("3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CADC083E67984050B75EBAE5DD2809BD638016F723"),
			Gx:      mustHex("81AEE4BDD82ED9645A21322E9C4C6A9385ED9F70B5D916C1B43B62EEF4D0098EFF3B1F78E2D0D48D50D1687B93B97D5F7C6D5047406A5E688B352209BCB9F822"),
			Gy:      mustHex("7DDE385D566332ECC0EABFA9CF7822FDF209F70024A57B1AA000C55B881F8111B2DCDE494A5F485E5BCA4BD88A2763AED1CA2B2FA8F0540678CD1E0F3AD80892"),
			N:       mustHex("AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330870553E5C414CA92619418661197FAC10471DB1D381085DDADDB58796829CA90069"),
		}, nil
	case 18:
		return nistCurve(18, elliptic.P521()), nil
	default:
		return nil, fmt.Errorf("icao9303: unsupported PACE standardized domain parameter %d", id)
	}
}
