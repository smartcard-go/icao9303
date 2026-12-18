package icao9303

import (
	"context"
	"crypto/subtle"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"

	"github.com/smartcard-go/icao9303/internal/proto"
	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
)

// PasswordRef identifies the PACE password type (ICAO Doc 9303 Part 11 §4.4.4).
type PasswordRef byte

const (
	PasswordMRZ PasswordRef = 0x01
	PasswordCAN PasswordRef = 0x02
)

// PACEInfo describes a PACE protocol advertised in EF.CardAccess.
type PACEInfo struct {
	Protocol    asn1.ObjectIdentifier `json:"protocol"`
	Name        string                `json:"name,omitempty"`
	Version     int                   `json:"version"`
	ParameterID int                   `json:"parameter_id"`
	CurveName   string                `json:"curve_name,omitempty"`
	Supported   bool                  `json:"supported"`
}

// CardAccess holds the parsed SecurityInfos from EF.CardAccess (FID 0x011C).
type CardAccess struct {
	PACE []PACEInfo `json:"pace"`
}

type rawSecurityInfo struct {
	Protocol     asn1.ObjectIdentifier
	RequiredData asn1.RawValue
	OptionalData asn1.RawValue `asn1:"optional"`
}

var oidPACEPrefix = asn1.ObjectIdentifier{0, 4, 0, 127, 0, 7, 2, 2, 4}

func hasOIDPrefix(oid, prefix asn1.ObjectIdentifier) bool {
	if len(oid) <= len(prefix) {
		return false
	}
	for i := range prefix {
		if oid[i] != prefix[i] {
			return false
		}
	}
	return true
}

// ParseCardAccess parses a DER-encoded SecurityInfos SET from EF.CardAccess.
func ParseCardAccess(der []byte) (*CardAccess, error) {
	var items []rawSecurityInfo
	rest, err := asn1.UnmarshalWithParams(der, &items, "set")
	if err != nil {
		return nil, fmt.Errorf("icao9303: parse EF.CardAccess: %w", err)
	}
	if len(rest) > 0 {
		// Some cards append trailing 0x00 padding; allow only if all zero.
		for _, b := range rest {
			if b != 0 {
				return nil, errors.New("icao9303: trailing data in EF.CardAccess")
			}
		}
	}
	ca := &CardAccess{}
	for _, it := range items {
		if !hasOIDPrefix(it.Protocol, oidPACEPrefix) {
			continue
		}
		var version int
		if _, err := asn1.Unmarshal(it.RequiredData.FullBytes, &version); err != nil {
			continue
		}
		paramID := -1
		if len(it.OptionalData.FullBytes) > 0 {
			if _, err := asn1.Unmarshal(it.OptionalData.FullBytes, &paramID); err != nil {
				paramID = -1
			}
		}
		info := PACEInfo{
			Protocol:    it.Protocol,
			Version:     version,
			ParameterID: paramID,
		}
		_, name, suiteOK := proto.SuiteForPACEOID(it.Protocol)
		if suiteOK {
			info.Name = name
		}
		curve, curveErr := proto.StandardizedCurve(paramID)
		if curveErr == nil {
			info.CurveName = curve.Name
		}
		info.Supported = suiteOK && curveErr == nil && version == 2
		ca.PACE = append(ca.PACE, info)
	}
	return ca, nil
}

// bestPACE selects the strongest supported PACE-ECDH-GM entry from ca.
func (ca *CardAccess) bestPACE() (PACEInfo, bool) {
	rank := func(oid asn1.ObjectIdentifier) int {
		switch {
		case oid.Equal(proto.OIDPACEECDHGMAES256):
			return 4
		case oid.Equal(proto.OIDPACEECDHGMAES192):
			return 3
		case oid.Equal(proto.OIDPACEECDHGMAES128):
			return 2
		case oid.Equal(proto.OIDPACEECDHGM3DES):
			return 1
		default:
			return 0
		}
	}
	var best PACEInfo
	bestRank := 0
	for _, p := range ca.PACE {
		if !p.Supported {
			continue
		}
		if r := rank(p.Protocol); r > bestRank {
			best = p
			bestRank = r
		}
	}
	return best, bestRank > 0
}

// performPACE executes PACE-ECDH-GM (ICAO Doc 9303 Part 11 §4.4) using info
// and returns the established Secure Messaging session.
func performPACE(ctx context.Context, rawCh *iso7816.Channel, tx iso7816.Transmitter, info PACEInfo, pwdRef PasswordRef, secret []byte) (*smSession, error) {
	suite, _, ok := proto.SuiteForPACEOID(info.Protocol)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported PACE protocol %s", ErrAuthFailed, info.Protocol)
	}
	curve, err := proto.StandardizedCurve(info.ParameterID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAuthFailed, err)
	}
	oidVal, err := proto.EncodeOIDValue(info.Protocol)
	if err != nil {
		return nil, err
	}

	kPI := suite.KDF(secret, proto.KDFCounterPI)
	defer clear(kPI)

	// 0. MSE:SET AT (CLA=00, INS=22, P1=C1, P2=A4).
	mseData := tlv.Append(nil, 0x80, oidVal)
	mseData = tlv.Append(mseData, 0x83, []byte{byte(pwdRef)})
	if info.ParameterID >= 0 && info.ParameterID <= 0xFF {
		mseData = tlv.Append(mseData, 0x84, []byte{byte(info.ParameterID)})
	}
	mseResp, err := rawCh.Send(ctx, iso7816.Command{
		CLA:  0x00,
		INS:  0x22,
		P1:   0xC1,
		P2:   0xA4,
		Data: mseData,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: MSE:SET AT: %w", ErrAuthFailed, err)
	}
	if mseResp.Status != iso7816.StatusOK {
		return nil, fmt.Errorf("%w: MSE:SET AT status %04X", ErrAuthFailed, uint16(mseResp.Status))
	}

	ga := func(cla byte, body []byte) ([]byte, error) {
		req := tlv.Append(nil, 0x7C, body)
		resp, err := rawCh.Send(ctx, iso7816.Command{
			CLA:  cla,
			INS:  0x86,
			P1:   0x00,
			P2:   0x00,
			Data: req,
			Ne:   256,
		})
		if err != nil {
			return nil, fmt.Errorf("%w: GENERAL AUTHENTICATE: %w", ErrAuthFailed, err)
		}
		if resp.Status != iso7816.StatusOK {
			return nil, fmt.Errorf("%w: GENERAL AUTHENTICATE status %04X", ErrAuthFailed, uint16(resp.Status))
		}
		inner, ok := tlv.Find(resp.Data, 0x7C)
		if !ok {
			return nil, fmt.Errorf("%w: missing 0x7C wrapper in GENERAL AUTHENTICATE response", ErrAuthFailed)
		}
		return inner, nil
	}

	// 1. Request encrypted nonce z (tag 0x80).
	step1, err := ga(0x10, nil)
	if err != nil {
		return nil, err
	}
	encNonce, ok := tlv.Find(step1, 0x80)
	if !ok || len(encNonce) == 0 {
		return nil, fmt.Errorf("%w: missing encrypted nonce (0x80)", ErrAuthFailed)
	}
	nonce, err := proto.CBCDecrypt(suite, kPI, proto.ZeroIV(suite), encNonce)
	if err != nil {
		return nil, fmt.Errorf("%w: decrypt nonce: %w", ErrAuthFailed, err)
	}
	defer clear(nonce)
	sInt := new(big.Int).SetBytes(nonce)

	// 2. Map nonce (Generic Mapping): ephemeral ECDH on original generator G.
	g := curve.Generator()
	skMap, pkMap, err := curve.GenerateKey(g)
	if err != nil {
		return nil, err
	}
	step2, err := ga(0x10, tlv.Append(nil, 0x81, curve.MarshalUncompressed(pkMap)))
	if err != nil {
		return nil, err
	}
	pkMapICBytes, ok := tlv.Find(step2, 0x82)
	if !ok {
		return nil, fmt.Errorf("%w: missing mapping data (0x82)", ErrAuthFailed)
	}
	pkMapIC, err := curve.UnmarshalUncompressed(pkMapICBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAuthFailed, err)
	}
	hPt := curve.ScalarMult(pkMapIC, skMap)
	if hPt.IsInfinity() {
		return nil, fmt.Errorf("%w: degenerate mapping point", ErrAuthFailed)
	}
	gMapped := curve.Add(curve.ScalarMult(g, sInt), hPt)
	if gMapped.IsInfinity() {
		return nil, fmt.Errorf("%w: degenerate mapped generator", ErrAuthFailed)
	}

	// 3. Key agreement: ephemeral ECDH on mapped generator G'.
	skPCD, pkPCD, err := curve.GenerateKey(gMapped)
	if err != nil {
		return nil, err
	}
	pkPCDBytes := curve.MarshalUncompressed(pkPCD)
	step3, err := ga(0x10, tlv.Append(nil, 0x83, pkPCDBytes))
	if err != nil {
		return nil, err
	}
	pkICBytes, ok := tlv.Find(step3, 0x84)
	if !ok {
		return nil, fmt.Errorf("%w: missing chip ephemeral key (0x84)", ErrAuthFailed)
	}
	pkIC, err := curve.UnmarshalUncompressed(pkICBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAuthFailed, err)
	}
	if pkIC.X.Cmp(pkPCD.X) == 0 && pkIC.Y.Cmp(pkPCD.Y) == 0 {
		return nil, fmt.Errorf("%w: chip reflected ephemeral public key", ErrAuthFailed)
	}
	sharedPt := curve.ScalarMult(pkIC, skPCD)
	if sharedPt.IsInfinity() {
		return nil, fmt.Errorf("%w: degenerate shared secret", ErrAuthFailed)
	}
	sharedSecret := curve.FixedX(sharedPt)
	defer clear(sharedSecret)

	ksEnc := suite.KDF(sharedSecret, proto.KDFCounterEnc)
	ksMAC := suite.KDF(sharedSecret, proto.KDFCounterMAC)
	defer clear(ksEnc)
	defer clear(ksMAC)

	// 4. Mutual authentication (final step: CLA=0x00).
	tPCD, err := paceAuthToken(suite, ksMAC, oidVal, pkICBytes)
	if err != nil {
		return nil, err
	}
	step4, err := ga(0x00, tlv.Append(nil, 0x85, tPCD))
	if err != nil {
		return nil, err
	}
	tIC, ok := tlv.Find(step4, 0x86)
	if !ok {
		return nil, fmt.Errorf("%w: missing chip auth token (0x86)", ErrAuthFailed)
	}
	wantTIC, err := paceAuthToken(suite, ksMAC, oidVal, pkPCDBytes)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(tIC, wantTIC) != 1 {
		return nil, fmt.Errorf("%w: chip PACE auth token mismatch", ErrAuthFailed)
	}

	// SSC starts at 0 for PACE (first command increments to 1).
	ssc := make([]byte, suite.BlockSize())
	return newSMSession(tx, suite, ksEnc, ksMAC, ssc), nil
}

// paceAuthToken computes MAC(ksMAC, 7F49 [ 06 <oidVal> 86 <pk> ]).
func paceAuthToken(suite proto.Suite, ksMAC, oidVal, pk []byte) ([]byte, error) {
	input := tlv.AppendConstructed(nil, 0x7F49, func(b []byte) []byte {
		b = tlv.Append(b, 0x06, oidVal)
		b = tlv.Append(b, 0x86, pk)
		return b
	})
	return suite.MAC(ksMAC, input)
}
