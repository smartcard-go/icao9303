package proto

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"
)

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

func TestStandardizedCurves(t *testing.T) {
	for _, id := range []int{12, 13, 15, 16, 17, 18} {
		c, err := StandardizedCurve(id)
		if err != nil {
			t.Fatalf("curve %d: %v", id, err)
		}
		t.Run(c.Name, func(t *testing.T) {
			g := c.Generator()
			if !c.IsOnCurve(g) {
				t.Fatalf("generator G not on curve %s", c.Name)
			}
			// Check (n-1)*G + G == infinity.
			nm1 := new(big.Int).Sub(c.N, big.NewInt(1))
			pt := c.ScalarMult(g, nm1)
			if !c.IsOnCurve(pt) {
				t.Fatalf("(n-1)*G not on curve %s", c.Name)
			}
			if !c.Add(pt, g).IsInfinity() {
				t.Fatalf("n*G != infinity on curve %s", c.Name)
			}
			// Round-trip uncompressed encoding.
			raw := c.MarshalUncompressed(pt)
			got, err := c.UnmarshalUncompressed(raw)
			if err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if got.X.Cmp(pt.X) != 0 || got.Y.Cmp(pt.Y) != 0 {
				t.Fatalf("round-trip mismatch")
			}
		})
	}
}

func TestAESCMAC_RFC4493(t *testing.T) {
	key := mustDecodeHex(t, "2b7e151628aed2a6abf7158809cf4f3c")
	cases := []struct {
		name string
		msg  string
		want string
	}{
		{
			name: "empty",
			msg:  "",
			want: "bb1d6929e95937287fa37d129b756746",
		},
		{
			name: "16-bytes",
			msg:  "6bc1bee22e409f96e93d7e117393172a",
			want: "070a16b46b4d4144f79bdd9dd04a287c",
		},
		{
			name: "40-bytes",
			msg:  "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411",
			want: "dfa66747de9ae63030ca32611497c827",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AESCMAC(key, mustDecodeHex(t, tc.msg))
			if err != nil {
				t.Fatalf("AESCMAC: %v", err)
			}
			want := mustDecodeHex(t, tc.want)
			if !bytes.Equal(got, want) {
				t.Fatalf("got %x, want %x", got, want)
			}
		})
	}
}

func TestBAC_ICAO9303Vector(t *testing.T) {
	// ICAO Doc 9303 Part 11 Appendix D.2/D.3 official worked example.
	// MRZ_information = "L898902C<369080619406236" -> Kseed:
	kSeed := mustDecodeHex(t, "239AB9CB282DAF66231DC5A4DF6BFBAE")
	kEnc := Suite3DES.KDF(kSeed, KDFCounterEnc)
	kMAC := Suite3DES.KDF(kSeed, KDFCounterMAC)

	wantKEnc := mustDecodeHex(t, "AB94FDECF2674FDFB9B391F85D7F76F2")
	wantKMAC := mustDecodeHex(t, "7962D9ECE03D1ACD4C76089DCE131543")
	if !bytes.Equal(kEnc, wantKEnc) {
		t.Fatalf("K_enc = %X, want %X", kEnc, wantKEnc)
	}
	if !bytes.Equal(kMAC, wantKMAC) {
		t.Fatalf("K_mac = %X, want %X", kMAC, wantKMAC)
	}

	s := mustDecodeHex(t, "781723860C06C2264608F919887022120B795240CB7049B01C19B33E32804F0B")
	eIFD, err := CBCEncrypt(Suite3DES, kEnc, ZeroIV(Suite3DES), s)
	if err != nil {
		t.Fatalf("CBCEncrypt: %v", err)
	}
	wantEIFD := mustDecodeHex(t, "72C29C2371CC9BDB65B779B8E8D37B29ECC154AA56A8799FAE2F498F76ED92F2")
	if !bytes.Equal(eIFD, wantEIFD) {
		t.Fatalf("E.IFD = %X, want %X", eIFD, wantEIFD)
	}
	mIFD, err := Suite3DES.MAC(kMAC, eIFD)
	if err != nil {
		t.Fatalf("MAC: %v", err)
	}
	wantMIFD := mustDecodeHex(t, "5F1448EEA8AD90A7")
	if !bytes.Equal(mIFD, wantMIFD) {
		t.Fatalf("M.IFD = %X, want %X", mIFD, wantMIFD)
	}
}
