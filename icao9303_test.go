package icao9303_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"image"
	"image/color"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/icao9303"
	"github.com/smartcard-go/icao9303/emrtdtest"
	"github.com/smartcard-go/iso7816/tlv"
	"github.com/smartcard-go/jpeg2000"
)

var (
	oidPACEAES128 = asn1.ObjectIdentifier{0, 4, 0, 127, 0, 7, 2, 2, 4, 2, 2}
	oidPACEAES256 = asn1.ObjectIdentifier{0, 4, 0, 127, 0, 7, 2, 2, 4, 2, 4}
)

func buildTD1(t *testing.T, docNo, dob, exp, surname, given string) string {
	t.Helper()
	pad := func(s string, n int) string {
		if len(s) >= n {
			return s[:n]
		}
		b := make([]byte, n)
		copy(b, s)
		for i := len(s); i < n; i++ {
			b[i] = '<'
		}
		return string(b)
	}
	doc9 := pad(docNo, 9)
	l1 := fmt.Sprintf("IDSWE%s%d%s", doc9, icao9303.CheckDigit(doc9), pad("199001011234", 15))
	opt2 := pad("", 11)
	l2Head := fmt.Sprintf("%s%dF%s%dSWE%s", dob, icao9303.CheckDigit(dob), exp, icao9303.CheckDigit(exp), opt2)
	comp := l1[5:30] + l2Head[0:7] + l2Head[8:15] + l2Head[18:29]
	l2 := fmt.Sprintf("%s%d", l2Head, icao9303.CheckDigit(comp))
	l3 := pad(surname+"<<"+given, 30)
	return l1 + "\n" + l2 + "\n" + l3
}

func makeDG1(mrzRaw string) []byte {
	clean := bytes.ReplaceAll([]byte(mrzRaw), []byte("\n"), nil)
	return tlv.Append(nil, 0x61, tlv.Append(nil, 0x5F1F, clean))
}

func makeDG2(imgBytes []byte) []byte {
	// 14-byte FAC header + 20-byte facial info + 12-byte image info = 46 bytes.
	hdr := make([]byte, 46)
	copy(hdr[0:4], "FAC\x00")
	copy(hdr[4:8], "010\x00")
	hdr[13] = 1
	bdb := append(hdr, imgBytes...)
	return tlv.AppendConstructed(nil, 0x75, func(b []byte) []byte {
		return tlv.AppendConstructed(b, 0x7F61, func(b []byte) []byte {
			b = tlv.Append(b, 0x02, []byte{0x01})
			return tlv.AppendConstructed(b, 0x7F60, func(b []byte) []byte {
				b = tlv.Append(b, 0xA1, []byte{0x81, 0x01, 0x02})
				return tlv.Append(b, 0x5F2E, bdb)
			})
		})
	})
}

func makeCOM(dgs ...byte) []byte {
	return tlv.AppendConstructed(nil, 0x60, func(b []byte) []byte {
		b = tlv.Append(b, 0x5F01, []byte("0107"))
		b = tlv.Append(b, 0x5F36, []byte("040000"))
		return tlv.Append(b, 0x5C, dgs)
	})
}

func makeDG11() []byte {
	return tlv.AppendConstructed(nil, 0x6B, func(b []byte) []byte {
		b = tlv.Append(b, 0x5F0E, []byte("SVENSSON<<ANNA<MARIA"))
		b = tlv.Append(b, 0x5F10, []byte("199001011234"))
		b = tlv.Append(b, 0x5F2B, []byte{0x19, 0x90, 0x01, 0x01})
		return tlv.Append(b, 0x5F11, []byte("STOCKHOLM"))
	})
}

func makeDG12() []byte {
	return tlv.AppendConstructed(nil, 0x6C, func(b []byte) []byte {
		b = tlv.Append(b, 0x5F19, []byte("POLISMYNDIGHETEN"))
		return tlv.Append(b, 0x5F26, []byte{0x20, 0x24, 0x05, 0x15})
	})
}

func makeSODAndCSCA(t *testing.T, dgs map[int][]byte) (sodRaw []byte, cscaPEM []byte, cscaPool *x509.CertPool) {
	t.Helper()
	now := time.Now().UTC().Add(-time.Hour)
	cscaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cscaTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "CSCA Sweden Test", Country: []string{"SE"}},
		NotBefore:             now,
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	cscaDER, err := x509.CreateCertificate(rand.Reader, cscaTmpl, cscaTmpl, &cscaKey.PublicKey, cscaKey)
	if err != nil {
		t.Fatal(err)
	}
	cscaCert, err := x509.ParseCertificate(cscaDER)
	if err != nil {
		t.Fatal(err)
	}

	dsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dsTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "DS Sweden Test", Country: []string{"SE"}},
		NotBefore:             now,
		NotAfter:              now.Add(180 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	dsDER, err := x509.CreateCertificate(rand.Reader, dsTmpl, cscaCert, &dsKey.PublicKey, cscaKey)
	if err != nil {
		t.Fatal(err)
	}
	dsCert, err := x509.ParseCertificate(dsDER)
	if err != nil {
		t.Fatal(err)
	}

	sha256OID, ok := cms.DigestOID(crypto.SHA256)
	if !ok {
		t.Fatal("missing SHA-256 OID")
	}
	var hashes []icao9303.DataGroupHash
	for num, raw := range dgs {
		sum := sha256.Sum256(raw)
		hashes = append(hashes, icao9303.DataGroupHash{
			DataGroupNumber: num,
			DataGroupHash:   sum[:],
		})
	}
	ldsObj := icao9303.LDSSecurityObject{
		Version:             0,
		HashAlgorithm:       pkix.AlgorithmIdentifier{Algorithm: sha256OID},
		DataGroupHashValues: hashes,
	}
	ldsDER, err := asn1.Marshal(ldsObj)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := cms.Sign(ldsDER, dsCert, dsKey, cms.SignOptions{
		ContentType: icao9303.OIDLDSSecurityObject,
		Hash:        crypto.SHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cscaCert)
	return tlv.Append(nil, 0x77, signed), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cscaDER}), pool
}

func makeJP2Image(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.SetRGBA(x, y, color.RGBA{R: uint8(x * 16), G: uint8(y * 16), B: 128, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := jpeg2000.Encode(&buf, img, nil); err != nil {
		t.Fatalf("jpeg2000.Encode: %v", err)
	}
	return buf.Bytes()
}

func TestMRZ_TD1AndTD3(t *testing.T) {
	td1Raw := buildTD1(t, "123456789", "900101", "290515", "SVENSSON", "ANNA<MARIA")
	m, err := icao9303.ParseMRZ(td1Raw)
	if err != nil {
		t.Fatalf("ParseMRZ TD1: %v", err)
	}
	if m.Format != icao9303.MRZFormatTD1 || m.IssuingState != "SWE" || m.DocumentNumber != "123456789" {
		t.Fatalf("unexpected TD1: %+v", m)
	}
	if m.Surname != "SVENSSON" || m.GivenNames != "ANNA MARIA" {
		t.Fatalf("unexpected name: %q %q", m.Surname, m.GivenNames)
	}
	// JSON format encodes as "TD1".
	js, err := json.Marshal(m)
	if err != nil || !bytes.Contains(js, []byte(`"format":"TD1"`)) {
		t.Fatalf("unexpected JSON: %s (%v)", js, err)
	}

	// Corrupt check digit -> ErrInvalidMRZ.
	bad := []byte(td1Raw)
	bad[14] = '9'
	if _, err := icao9303.ParseMRZ(string(bad)); !errors.Is(err, icao9303.ErrInvalidMRZ) {
		t.Fatalf("expected ErrInvalidMRZ, got %v", err)
	}

	// ICAO 9303 official TD3 example.
	td3Raw := "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\nL898902C<3UTO6908061F9406236ZE184226B<<<<<14"
	m3, err := icao9303.ParseMRZ(td3Raw)
	if err != nil {
		t.Fatalf("ParseMRZ TD3: %v", err)
	}
	if m3.Format != icao9303.MRZFormatTD3 || m3.DocumentNumber != "L898902C" {
		t.Fatalf("unexpected TD3: %+v", m3)
	}
	seed, err := m3.KeyInput().BACKeySeed()
	if err != nil {
		t.Fatalf("BACKeySeed: %v", err)
	}
	wantSeed, _ := hex.DecodeString("239AB9CB282DAF66231DC5A4DF6BFBAE")
	if !bytes.Equal(seed, wantSeed) {
		t.Fatalf("Kseed = %X, want %X", seed, wantSeed)
	}
}

func TestEndToEnd_BAC_PACE_SOD_LargeDG2(t *testing.T) {
	ctx := context.Background()
	mrzRaw := buildTD1(t, "987654321", "900101", "290515", "SVENSSON", "ANNA<MARIA")
	mrzParsed, err := icao9303.ParseMRZ(mrzRaw)
	if err != nil {
		t.Fatal(err)
	}
	jp2 := makeJP2Image(t, 16, 16)
	dg1 := makeDG1(mrzRaw)
	dg2 := makeDG2(jp2)
	dg11 := makeDG11()
	dg12 := makeDG12()
	com := makeCOM(0x61, 0x75, 0x6B, 0x6C)
	sodRaw, cscaPEM, cscaPool := makeSODAndCSCA(t, map[int][]byte{
		1:  dg1,
		2:  dg2,
		11: dg11,
		12: dg12,
	})
	files := map[icao9303.FileID][]byte{
		icao9303.FIDCOM:  com,
		icao9303.FIDDG1:  dg1,
		icao9303.FIDDG2:  dg2,
		icao9303.FIDDG11: dg11,
		icao9303.FIDDG12: dg12,
		icao9303.FIDSOD:  sodRaw,
	}

	cases := []struct {
		name string
		pace []emrtdtest.PACEConfig
		key  icao9303.AccessKey
	}{
		{
			name: "BAC",
			key:  icao9303.AccessKey{MRZ: mrzParsed.KeyInput()},
		},
		{
			name: "PACE-CAN-P256-AES128",
			pace: []emrtdtest.PACEConfig{{OID: oidPACEAES128, ParameterID: 12}},
			key:  icao9303.AccessKey{CAN: "123456"},
		},
		{
			name: "PACE-MRZ-brainpoolP256r1-AES256",
			pace: []emrtdtest.PACEConfig{{OID: oidPACEAES256, ParameterID: 13}},
			key:  icao9303.AccessKey{MRZ: mrzParsed.KeyInput()},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sim, err := emrtdtest.New(emrtdtest.Config{
				MRZ:   mrzParsed.KeyInput(),
				CAN:   "123456",
				PACE:  tc.pace,
				Files: files,
			})
			if err != nil {
				t.Fatal(err)
			}
			card := icao9303.Open(sim)
			defer card.Close()

			if err := card.Authenticate(ctx, tc.key); err != nil {
				t.Fatalf("Authenticate: %v", err)
			}
			gotCOM, err := card.COM(ctx)
			if err != nil || gotCOM.LDSVersion != "0107" {
				t.Fatalf("COM: %+v (%v)", gotCOM, err)
			}
			gotDG1, err := card.DG1(ctx)
			if err != nil || gotDG1.Surname != "SVENSSON" {
				t.Fatalf("DG1: %+v (%v)", gotDG1, err)
			}
			faces, err := card.DG2(ctx)
			if err != nil || len(faces) != 1 {
				t.Fatalf("DG2: %v (len=%d)", err, len(faces))
			}
			decoded, _, err := faces[0].Decode()
			if err != nil || decoded.Bounds().Dx() != 16 {
				t.Fatalf("Decode JP2: %v", err)
			}
			gotDG11, err := card.DG11(ctx)
			if err != nil || gotDG11.PersonalNumber != "199001011234" || gotDG11.FullDOB != "19900101" {
				t.Fatalf("DG11: %+v (%v)", gotDG11, err)
			}
			gotDG12, err := card.DG12(ctx)
			if err != nil || gotDG12.IssuingAuthority != "POLISMYNDIGHETEN" || gotDG12.DateOfIssue != "20240515" {
				t.Fatalf("DG12: %+v (%v)", gotDG12, err)
			}
			sod, err := card.SOD(ctx)
			if err != nil {
				t.Fatalf("SOD: %v", err)
			}
			res, err := sod.Verify(map[int][]byte{1: dg1, 2: dg2, 11: dg11, 12: dg12}, icao9303.VerifyOptions{
				Roots: cscaPool,
			})
			if err != nil || !res.SignatureValid || !res.ChainVerified {
				t.Fatalf("SOD.Verify: %+v (%v)", res, err)
			}
		})
	}

	// Wrong CAN & wrong MRZ rejected.
	t.Run("WrongCredentials", func(t *testing.T) {
		sim, _ := emrtdtest.New(emrtdtest.Config{
			MRZ:   mrzParsed.KeyInput(),
			CAN:   "123456",
			PACE:  []emrtdtest.PACEConfig{{OID: oidPACEAES128, ParameterID: 12}},
			Files: files,
		})
		card := icao9303.Open(sim)
		if err := card.Authenticate(ctx, icao9303.AccessKey{CAN: "000000"}); !errors.Is(err, icao9303.ErrAuthFailed) {
			t.Fatalf("wrong CAN: got %v, want ErrAuthFailed", err)
		}
		badMRZ := mrzParsed.KeyInput()
		badMRZ.DocumentNumber = "000000000"
		if err := card.Authenticate(ctx, icao9303.AccessKey{MRZ: badMRZ, BACOnly: true}); !errors.Is(err, icao9303.ErrAuthFailed) {
			t.Fatalf("wrong MRZ: got %v, want ErrAuthFailed", err)
		}
	})

	// Tampered SM MAC rejected and session fails closed.
	t.Run("TamperedSMMAC", func(t *testing.T) {
		sim, _ := emrtdtest.New(emrtdtest.Config{
			CAN:   "123456",
			PACE:  []emrtdtest.PACEConfig{{OID: oidPACEAES128, ParameterID: 12}},
			Files: files,
		})
		card := icao9303.Open(sim)
		if err := card.Authenticate(ctx, icao9303.AccessKey{CAN: "123456"}); err != nil {
			t.Fatal(err)
		}
		sim.SetTamperNextMAC(true)
		if _, err := card.DG1(ctx); !errors.Is(err, icao9303.ErrSecureMessaging) {
			t.Fatalf("tampered MAC: got %v, want ErrSecureMessaging", err)
		}
		// Subsequent call must remain closed.
		if _, err := card.DG1(ctx); !errors.Is(err, icao9303.ErrSecureMessaging) {
			t.Fatalf("post-tamper call: got %v, want ErrSecureMessaging", err)
		}
	})

	// Large (>32 KiB) DG2 exercises odd-INS 0xB1 READ BINARY.
	t.Run("LargeDG2_OddINS", func(t *testing.T) {
		bigJPEG := make([]byte, 36*1024)
		copy(bigJPEG, []byte{0xFF, 0xD8, 0xFF, 0xE0})
		for i := 4; i < len(bigJPEG); i++ {
			bigJPEG[i] = byte(i * 31)
		}
		bigDG2 := makeDG2(bigJPEG)
		sim, _ := emrtdtest.New(emrtdtest.Config{
			CAN:   "123456",
			PACE:  []emrtdtest.PACEConfig{{OID: oidPACEAES128, ParameterID: 13}},
			Files: map[icao9303.FileID][]byte{icao9303.FIDDG2: bigDG2},
		})
		card := icao9303.Open(sim)
		if err := card.Authenticate(ctx, icao9303.AccessKey{CAN: "123456"}); err != nil {
			t.Fatal(err)
		}
		faces, err := card.DG2(ctx)
		if err != nil || len(faces) != 1 || faces[0].Format != "jpeg" || !bytes.Equal(faces[0].Data, bigJPEG) {
			t.Fatalf("large DG2 mismatch: err=%v len=%d", err, len(faces))
		}
	})

	// SOD tamper + untrusted CSCA + LoadCSCA from directory.
	t.Run("SOD_NegativeAndLoadCSCA", func(t *testing.T) {
		sod, err := icao9303.ParseSOD(sodRaw)
		if err != nil {
			t.Fatal(err)
		}
		tampered := bytes.Clone(dg1)
		tampered[len(tampered)-1] ^= 0x01
		if _, err := sod.Verify(map[int][]byte{1: tampered}, icao9303.VerifyOptions{}); !errors.Is(err, icao9303.ErrPassiveAuth) {
			t.Fatalf("tampered DG1: got %v, want ErrPassiveAuth", err)
		}
		emptyPool := x509.NewCertPool()
		if _, err := sod.Verify(map[int][]byte{1: dg1}, icao9303.VerifyOptions{Roots: emptyPool}); !errors.Is(err, icao9303.ErrPassiveAuth) {
			t.Fatalf("untrusted CSCA: got %v, want ErrPassiveAuth", err)
		}
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "csca.pem"), cscaPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := icao9303.LoadCSCA(dir)
		if err != nil {
			t.Fatalf("LoadCSCA: %v", err)
		}
		if _, err := sod.Verify(map[int][]byte{1: dg1}, icao9303.VerifyOptions{Roots: loaded}); err != nil {
			t.Fatalf("SOD.Verify with LoadCSCA: %v", err)
		}
	})
}
