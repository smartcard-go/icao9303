package icao9303

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"

	"github.com/smartcard-go/icao9303/internal/proto"
	"github.com/smartcard-go/iso7816"
)

// ErrAuthFailed is returned when BAC or PACE authentication fails (e.g. wrong
// MRZ/CAN, rejected cryptogram, or mismatched authentication token).
var ErrAuthFailed = errors.New("icao9303: authentication failed")

// performBAC executes Basic Access Control (ICAO Doc 9303 Part 11 §4.3)
// against rawCh (the eMRTD application must already be selected).
func performBAC(ctx context.Context, rawCh *iso7816.Channel, tx iso7816.Transmitter, input MRZKeyInput) (*smSession, error) {
	seed, err := input.BACKeySeed()
	if err != nil {
		return nil, err
	}
	defer clear(seed)

	kEnc := proto.Suite3DES.KDF(seed, proto.KDFCounterEnc)
	kMAC := proto.Suite3DES.KDF(seed, proto.KDFCounterMAC)
	defer clear(kEnc)
	defer clear(kMAC)

	// 1. GET CHALLENGE (8 bytes RND.IC).
	chalResp, err := rawCh.Send(ctx, iso7816.Command{
		CLA: 0x00,
		INS: 0x84,
		P1:  0x00,
		P2:  0x00,
		Ne:  8,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: GET CHALLENGE: %w", ErrAuthFailed, err)
	}
	if chalResp.Status != iso7816.StatusOK || len(chalResp.Data) != 8 {
		return nil, fmt.Errorf("%w: GET CHALLENGE status %04X len %d", ErrAuthFailed, uint16(chalResp.Status), len(chalResp.Data))
	}
	rndIC := chalResp.Data

	// 2. Generate RND.IFD (8 bytes) and K.IFD (16 bytes).
	rndIFD := make([]byte, 8)
	kIFD := make([]byte, 16)
	if _, err := rand.Read(rndIFD); err != nil {
		return nil, err
	}
	if _, err := rand.Read(kIFD); err != nil {
		return nil, err
	}
	defer clear(kIFD)

	cmdData, err := buildBACMutualAuth(kEnc, kMAC, rndIFD, rndIC, kIFD)
	if err != nil {
		return nil, err
	}
	defer clear(cmdData)

	// 3. MUTUAL AUTHENTICATE.
	authResp, err := rawCh.Send(ctx, iso7816.Command{
		CLA:  0x00,
		INS:  0x82,
		P1:   0x00,
		P2:   0x00,
		Data: cmdData,
		Ne:   40,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: MUTUAL AUTHENTICATE: %w", ErrAuthFailed, err)
	}
	if authResp.Status != iso7816.StatusOK || len(authResp.Data) != 40 {
		return nil, fmt.Errorf("%w: MUTUAL AUTHENTICATE status %04X len %d", ErrAuthFailed, uint16(authResp.Status), len(authResp.Data))
	}

	eIC := authResp.Data[:32]
	mIC := authResp.Data[32:40]
	wantMAC, err := proto.Suite3DES.MAC(kMAC, eIC)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(mIC, wantMAC) != 1 {
		return nil, fmt.Errorf("%w: card BAC MAC mismatch", ErrAuthFailed)
	}

	r, err := proto.CBCDecrypt(proto.Suite3DES, kEnc, proto.ZeroIV(proto.Suite3DES), eIC)
	if err != nil {
		return nil, err
	}
	defer clear(r)

	if !bytes.Equal(r[0:8], rndIC) || !bytes.Equal(r[8:16], rndIFD) {
		return nil, fmt.Errorf("%w: card BAC challenge mismatch", ErrAuthFailed)
	}
	kIC := r[16:32]

	// 4. Derive session keys from K.IFD XOR K.IC and SSC = RND.IC[4:8] || RND.IFD[4:8].
	sessSeed := make([]byte, 16)
	for i := range 16 {
		sessSeed[i] = kIFD[i] ^ kIC[i]
	}
	defer clear(sessSeed)

	ksEnc := proto.Suite3DES.KDF(sessSeed, proto.KDFCounterEnc)
	ksMAC := proto.Suite3DES.KDF(sessSeed, proto.KDFCounterMAC)
	defer clear(ksEnc)
	defer clear(ksMAC)

	ssc := make([]byte, 8)
	copy(ssc[0:4], rndIC[4:8])
	copy(ssc[4:8], rndIFD[4:8])

	return newSMSession(tx, proto.Suite3DES, ksEnc, ksMAC, ssc), nil
}

// buildBACMutualAuth constructs E.IFD (32 bytes) || M.IFD (8 bytes).
func buildBACMutualAuth(kEnc, kMAC, rndIFD, rndIC, kIFD []byte) ([]byte, error) {
	s := make([]byte, 32)
	copy(s[0:8], rndIFD)
	copy(s[8:16], rndIC)
	copy(s[16:32], kIFD)
	defer clear(s)

	eIFD, err := proto.CBCEncrypt(proto.Suite3DES, kEnc, proto.ZeroIV(proto.Suite3DES), s)
	if err != nil {
		return nil, err
	}
	mIFD, err := proto.Suite3DES.MAC(kMAC, eIFD)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 40)
	copy(out[0:32], eIFD)
	copy(out[32:40], mIFD)
	return out, nil
}
