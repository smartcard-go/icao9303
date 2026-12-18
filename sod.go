package icao9303

import (
	"crypto"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/iso7816/tlv"
)

// OIDLDSSecurityObject is id-icao-ldsSecurityObject (2.23.136.1.1.1).
var OIDLDSSecurityObject = asn1.ObjectIdentifier{2, 23, 136, 1, 1, 1}

// ErrPassiveAuth is returned when EF.SOD Passive Authentication fails.
var ErrPassiveAuth = errors.New("icao9303: passive authentication failed")

// LDSSecurityObject is the ASN.1 payload signed inside EF.SOD.
type LDSSecurityObject struct {
	Version             int
	HashAlgorithm       pkix.AlgorithmIdentifier
	DataGroupHashValues []DataGroupHash
	LDSVersionInfo      ldsVersionInfo `asn1:"optional"`
}

// DataGroupHash maps a Data Group number (1..16) to its digest.
type DataGroupHash struct {
	DataGroupNumber int
	DataGroupHash   []byte
}

type ldsVersionInfo struct {
	LDSVersion     string `asn1:"printable"`
	UnicodeVersion string `asn1:"printable"`
}

// SOD is a parsed EF.SOD (Document Security Object).
type SOD struct {
	SignedData *cms.SignedData
	Object     LDSSecurityObject
	Hash       crypto.Hash
}

// ParseSOD parses raw EF.SOD bytes (outer tag 0x77 wrapping CMS SignedData).
func ParseSOD(raw []byte) (*SOD, error) {
	der, ok := tlv.Find(raw, 0x77)
	if !ok {
		return nil, errors.New("icao9303: EF.SOD missing tag 0x77")
	}
	sd, err := cms.Parse(der)
	if err != nil {
		return nil, fmt.Errorf("icao9303: parse EF.SOD CMS: %w", err)
	}
	if !sd.ContentType.Equal(OIDLDSSecurityObject) {
		return nil, fmt.Errorf("icao9303: unexpected EF.SOD content type %s", sd.ContentType)
	}
	var obj LDSSecurityObject
	if _, err := asn1.Unmarshal(sd.Content, &obj); err != nil {
		return nil, fmt.Errorf("icao9303: parse LDSSecurityObject: %w", err)
	}
	h, ok := cms.DigestHash(obj.HashAlgorithm.Algorithm)
	if !ok || !h.Available() {
		return nil, fmt.Errorf("icao9303: unsupported EF.SOD hash algorithm %s", obj.HashAlgorithm.Algorithm)
	}
	return &SOD{
		SignedData: sd,
		Object:     obj,
		Hash:       h,
	}, nil
}

// VerifyOptions configures Passive Authentication in SOD.Verify.
type VerifyOptions struct {
	// Roots is the CSCA trust store. If nil, the CMS signature and DG hashes
	// are verified, and VerifyResult.ChainVerified is left false.
	Roots *x509.CertPool
	// CurrentTime overrides the timestamp used for CSCA chain verification.
	CurrentTime time.Time
}

// VerifyResult summarizes Passive Authentication verification.
type VerifyResult struct {
	Signer         *x509.Certificate `json:"-"`
	SignerSubject  string            `json:"signer_subject"`
	SignerIssuer   string            `json:"signer_issuer"`
	HashAlgorithm  string            `json:"hash_algorithm"`
	SignatureValid bool              `json:"signature_valid"`
	ChainVerified  bool              `json:"chain_verified"`
	VerifiedDGs    []int             `json:"verified_dgs"`
}

// Verify performs ICAO Doc 9303 Part 11 §5.2 Passive Authentication:
//  1. Verifies the CMS SignedData signature on LDSSecurityObject.
//  2. Hashes every provided raw Data Group (keyed by DG number, e.g. 1, 2)
//     and compares against the signed digest in LDSSecurityObject.
//  3. If opts.Roots is non-nil, verifies the Document Signer certificate chain
//     against opts.Roots (with ExtKeyUsageAny).
func (s *SOD) Verify(dgs map[int][]byte, opts VerifyOptions) (*VerifyResult, error) {
	signers, err := s.SignedData.Verify(cms.VerifyOptions{})
	if err != nil {
		return nil, fmt.Errorf("%w: CMS signature: %w", ErrPassiveAuth, err)
	}
	if len(signers) == 0 {
		return nil, fmt.Errorf("%w: no signer certificate found", ErrPassiveAuth)
	}
	ds := signers[0]

	expected := make(map[int][]byte, len(s.Object.DataGroupHashValues))
	for _, entry := range s.Object.DataGroupHashValues {
		expected[entry.DataGroupNumber] = entry.DataGroupHash
	}

	var verified []int
	for num, raw := range dgs {
		want, ok := expected[num]
		if !ok {
			return nil, fmt.Errorf("%w: DG%d missing from EF.SOD", ErrPassiveAuth, num)
		}
		hw := s.Hash.New()
		hw.Write(raw)
		got := hw.Sum(nil)
		if subtle.ConstantTimeCompare(got, want) != 1 {
			return nil, fmt.Errorf("%w: DG%d hash mismatch", ErrPassiveAuth, num)
		}
		verified = append(verified, num)
	}
	slices.Sort(verified)

	res := &VerifyResult{
		Signer:         ds,
		SignerSubject:  ds.Subject.String(),
		SignerIssuer:   ds.Issuer.String(),
		HashAlgorithm:  s.Hash.String(),
		SignatureValid: true,
		VerifiedDGs:    verified,
	}

	if opts.Roots != nil {
		intermediates := x509.NewCertPool()
		for _, c := range s.SignedData.Certificates {
			intermediates.AddCert(c)
		}
		if _, err := ds.Verify(x509.VerifyOptions{
			Roots:         opts.Roots,
			Intermediates: intermediates,
			CurrentTime:   opts.CurrentTime,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}); err != nil {
			return res, fmt.Errorf("%w: CSCA chain: %w", ErrPassiveAuth, err)
		}
		res.ChainVerified = true
	}
	return res, nil
}

// LoadCSCA loads PEM- or DER-encoded CSCA certificates from a file or directory
// into an x509.CertPool.
func LoadCSCA(path string) (*x509.CertPool, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	count := 0
	loadFile := func(p string) error {
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		added := 0
		rest := data
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return fmt.Errorf("icao9303: parse PEM cert %s: %w", p, err)
			}
			pool.AddCert(cert)
			added++
		}
		if added == 0 {
			certs, err := x509.ParseCertificates(data)
			if err != nil {
				return fmt.Errorf("icao9303: parse DER cert %s: %w", p, err)
			}
			for _, cert := range certs {
				pool.AddCert(cert)
				added++
			}
		}
		count += added
		return nil
	}

	if !info.IsDir() {
		if err := loadFile(path); err != nil {
			return nil, err
		}
	} else {
		err := filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			return loadFile(p)
		})
		if err != nil {
			return nil, err
		}
	}
	if count == 0 {
		return nil, fmt.Errorf("icao9303: no certificates found in %s", path)
	}
	return pool, nil
}
