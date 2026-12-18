// Package emrtdtest provides an in-memory ICAO Doc 9303 eMRTD chip simulator
// for testing BAC, PACE-ECDH-GM, Secure Messaging, and file reads without
// physical NFC hardware.
package emrtdtest

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"math/big"

	"github.com/smartcard-go/icao9303"
	"github.com/smartcard-go/icao9303/internal/proto"
	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
)

// PACEConfig configures a PACE-ECDH-GM protocol entry advertised by the card.
type PACEConfig struct {
	OID         asn1.ObjectIdentifier
	ParameterID int
}

// Config configures a simulated eMRTD chip.
type Config struct {
	MRZ   icao9303.MRZKeyInput
	CAN   string
	PACE  []PACEConfig
	Files map[icao9303.FileID][]byte // Raw elementary files (DG1, DG2, SOD, etc.)
	// TamperNextResponseMAC flips a byte of the next SM response MAC when true.
	TamperNextResponseMAC bool
}

// Card is an in-memory eMRTD implementing iso7816.Transmitter.
type Card struct {
	cfg Config

	inApp       bool
	selectedFID icao9303.FileID
	cardAccess  []byte

	// BAC pending state
	bacRndIC []byte

	// PACE pending state
	paceOID     asn1.ObjectIdentifier
	paceOIDVal  []byte
	paceSuite   proto.Suite
	paceCurve   *proto.Curve
	pacePwdRef  icao9303.PasswordRef
	paceNonce   []byte
	paceSKMap   *big.Int
	paceGMapped proto.Point
	paceSKIC    *big.Int
	pacePKIC    []byte
	pacePKPCD   []byte
	paceKSEnc   []byte
	paceKSMAC   []byte

	// Active SM state
	smActive bool
	smSuite  proto.Suite
	smKSEnc  []byte
	smKSMAC  []byte
	smSSC    []byte
}

type paceInfoASN1 struct {
	Protocol    asn1.ObjectIdentifier
	Version     int
	ParameterID int `asn1:"optional"`
}

// New constructs a new simulated eMRTD card.
func New(cfg Config) (*Card, error) {
	c := &Card{cfg: cfg}
	if len(cfg.PACE) > 0 {
		items := make([]paceInfoASN1, 0, len(cfg.PACE))
		for _, p := range cfg.PACE {
			items = append(items, paceInfoASN1{
				Protocol:    p.OID,
				Version:     2,
				ParameterID: p.ParameterID,
			})
		}
		der, err := asn1.MarshalWithParams(items, "set")
		if err != nil {
			return nil, fmt.Errorf("emrtdtest: marshal EF.CardAccess: %w", err)
		}
		c.cardAccess = der
	}
	return c, nil
}

// SetTamperNextMAC flips a byte in the next SM response MAC when true.
func (c *Card) SetTamperNextMAC(v bool) {
	c.cfg.TamperNextResponseMAC = v
}

// Transmit handles a single raw ISO/IEC 7816-4 command APDU.
func (c *Card) Transmit(_ context.Context, raw []byte) ([]byte, error) {
	cmd, err := iso7816.ParseCommand(raw)
	if err != nil {
		return sw(0x6F00), nil
	}
	isSM := cmd.CLA&0x0C == 0x0C
	if isSM {
		if !c.smActive {
			return sw(0x6988), nil
		}
		plainCmd, ok := c.unwrapSM(cmd)
		if !ok {
			c.smActive = false
			return sw(0x6988), nil
		}
		respData, status := c.dispatch(plainCmd, true)
		return c.wrapSM(respData, status), nil
	}
	respData, status := c.dispatch(cmd, false)
	return append(respData, byte(status>>8), byte(status)), nil
}

func (c *Card) dispatch(cmd iso7816.Command, secure bool) ([]byte, uint16) {
	switch cmd.INS {
	case 0xA4: // SELECT
		return c.handleSelect(cmd)
	case 0xB0: // READ BINARY (even)
		return c.handleReadBinaryEven(cmd, secure)
	case 0xB1: // READ BINARY (odd)
		return c.handleReadBinaryOdd(cmd, secure)
	case 0x84: // GET CHALLENGE (BAC)
		return c.handleGetChallenge()
	case 0x82: // MUTUAL AUTHENTICATE (BAC)
		return c.handleMutualAuth(cmd)
	case 0x22: // MSE:SET AT (PACE)
		return c.handleMSESetAT(cmd)
	case 0x86: // GENERAL AUTHENTICATE (PACE)
		return c.handleGeneralAuth(cmd)
	default:
		return nil, 0x6D00
	}
}

func (c *Card) handleSelect(cmd iso7816.Command) ([]byte, uint16) {
	switch cmd.P1 {
	case 0x04: // by AID
		if bytes.Equal(cmd.Data, icao9303.AID) {
			c.inApp = true
			c.selectedFID = 0
			return nil, 0x9000
		}
		return nil, 0x6A82
	case 0x00: // MF
		if len(cmd.Data) == 0 || bytes.Equal(cmd.Data, []byte{0x3F, 0x00}) {
			c.inApp = false
			c.selectedFID = 0
			return nil, 0x9000
		}
		return nil, 0x6A82
	case 0x02: // EF by FID
		if len(cmd.Data) != 2 {
			return nil, 0x6A80
		}
		fid := icao9303.FileID(binary.BigEndian.Uint16(cmd.Data))
		if fid == icao9303.FIDCardAccess {
			if len(c.cardAccess) == 0 {
				return nil, 0x6A82
			}
			c.selectedFID = fid
			return nil, 0x9000
		}
		if !c.inApp {
			return nil, 0x6A82
		}
		if _, ok := c.cfg.Files[fid]; !ok {
			return nil, 0x6A82
		}
		c.selectedFID = fid
		return nil, 0x9000
	default:
		return nil, 0x6A86
	}
}

func (c *Card) currentFile(secure bool) ([]byte, uint16) {
	if c.selectedFID == icao9303.FIDCardAccess {
		return c.cardAccess, 0x9000
	}
	if !secure {
		return nil, 0x6982
	}
	data, ok := c.cfg.Files[c.selectedFID]
	if !ok {
		return nil, 0x6A82
	}
	return data, 0x9000
}

func (c *Card) handleReadBinaryEven(cmd iso7816.Command, secure bool) ([]byte, uint16) {
	file, st := c.currentFile(secure)
	if st != 0x9000 {
		return nil, st
	}
	off := int(cmd.P1)<<8 | int(cmd.P2)
	if off >= len(file) {
		return nil, 0x6B00
	}
	n := cmd.Ne
	if n == 0 || off+n > len(file) {
		n = len(file) - off
	}
	chunk := bytes.Clone(file[off : off+n])
	if off+n == len(file) && cmd.Ne > n {
		return chunk, 0x6282
	}
	return chunk, 0x9000
}

func (c *Card) handleReadBinaryOdd(cmd iso7816.Command, secure bool) ([]byte, uint16) {
	file, st := c.currentFile(secure)
	if st != 0x9000 {
		return nil, st
	}
	offBytes, ok := tlv.Find(cmd.Data, 0x54)
	if !ok || len(offBytes) == 0 || len(offBytes) > 4 {
		return nil, 0x6A80
	}
	off := 0
	for _, b := range offBytes {
		off = (off << 8) | int(b)
	}
	if off >= len(file) {
		return nil, 0x6B00
	}
	n := cmd.Ne
	if n == 0 || n > 220 {
		n = 220
	}
	eof := false
	if off+n > len(file) {
		n = len(file) - off
		eof = true
	}
	wrapped := tlv.Append(nil, 0x53, file[off:off+n])
	if eof {
		return wrapped, 0x6282
	}
	return wrapped, 0x9000
}

func (c *Card) handleGetChallenge() ([]byte, uint16) {
	c.bacRndIC = make([]byte, 8)
	_, _ = rand.Read(c.bacRndIC)
	return bytes.Clone(c.bacRndIC), 0x9000
}

func (c *Card) handleMutualAuth(cmd iso7816.Command) ([]byte, uint16) {
	if len(cmd.Data) != 40 || len(c.bacRndIC) != 8 {
		return nil, 0x6700
	}
	seed, err := c.cfg.MRZ.BACKeySeed()
	if err != nil {
		return nil, 0x6982
	}
	kEnc := proto.Suite3DES.KDF(seed, proto.KDFCounterEnc)
	kMAC := proto.Suite3DES.KDF(seed, proto.KDFCounterMAC)

	eIFD, mIFD := cmd.Data[:32], cmd.Data[32:40]
	wantMAC, err := proto.Suite3DES.MAC(kMAC, eIFD)
	if err != nil || subtle.ConstantTimeCompare(mIFD, wantMAC) != 1 {
		return nil, 0x6300
	}
	s, err := proto.CBCDecrypt(proto.Suite3DES, kEnc, proto.ZeroIV(proto.Suite3DES), eIFD)
	if err != nil || !bytes.Equal(s[8:16], c.bacRndIC) {
		return nil, 0x6300
	}
	rndIFD := s[0:8]
	kIFD := s[16:32]
	kIC := make([]byte, 16)
	_, _ = rand.Read(kIC)

	r := make([]byte, 32)
	copy(r[0:8], c.bacRndIC)
	copy(r[8:16], rndIFD)
	copy(r[16:32], kIC)
	eIC, _ := proto.CBCEncrypt(proto.Suite3DES, kEnc, proto.ZeroIV(proto.Suite3DES), r)
	mIC, _ := proto.Suite3DES.MAC(kMAC, eIC)

	sessSeed := make([]byte, 16)
	for i := range 16 {
		sessSeed[i] = kIFD[i] ^ kIC[i]
	}
	c.smActive = true
	c.smSuite = proto.Suite3DES
	c.smKSEnc = proto.Suite3DES.KDF(sessSeed, proto.KDFCounterEnc)
	c.smKSMAC = proto.Suite3DES.KDF(sessSeed, proto.KDFCounterMAC)
	c.smSSC = make([]byte, 8)
	copy(c.smSSC[0:4], c.bacRndIC[4:8])
	copy(c.smSSC[4:8], rndIFD[4:8])
	c.bacRndIC = nil

	out := make([]byte, 40)
	copy(out[0:32], eIC)
	copy(out[32:40], mIC)
	return out, 0x9000
}

func (c *Card) handleMSESetAT(cmd iso7816.Command) ([]byte, uint16) {
	oidVal, ok := tlv.Find(cmd.Data, 0x80)
	if !ok {
		return nil, 0x6A80
	}
	pwdBytes, ok := tlv.Find(cmd.Data, 0x83)
	if !ok || len(pwdBytes) != 1 {
		return nil, 0x6A80
	}
	paramBytes, _ := tlv.Find(cmd.Data, 0x84)
	paramID := -1
	if len(paramBytes) == 1 {
		paramID = int(paramBytes[0])
	}
	derOID := tlv.Append(nil, 0x06, oidVal)
	var oid asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(derOID, &oid); err != nil {
		return nil, 0x6A80
	}
	suite, _, ok := proto.SuiteForPACEOID(oid)
	if !ok {
		return nil, 0x6A80
	}
	if paramID == -1 && len(c.cfg.PACE) == 1 {
		paramID = c.cfg.PACE[0].ParameterID
	}
	curve, err := proto.StandardizedCurve(paramID)
	if err != nil {
		return nil, 0x6A80
	}
	c.paceOID = oid
	c.paceOIDVal = bytes.Clone(oidVal)
	c.paceSuite = suite
	c.paceCurve = curve
	c.pacePwdRef = icao9303.PasswordRef(pwdBytes[0])
	return nil, 0x9000
}

func (c *Card) paceSecret() ([]byte, bool) {
	switch c.pacePwdRef {
	case icao9303.PasswordCAN:
		if c.cfg.CAN == "" {
			return nil, false
		}
		return []byte(c.cfg.CAN), true
	case icao9303.PasswordMRZ:
		pw, err := c.cfg.MRZ.PACEPassword()
		if err != nil {
			return nil, false
		}
		return pw, true
	default:
		return nil, false
	}
}

func (c *Card) handleGeneralAuth(cmd iso7816.Command) ([]byte, uint16) {
	if c.paceCurve == nil {
		return nil, 0x6985
	}
	inner, ok := tlv.Find(cmd.Data, 0x7C)
	if !ok {
		return nil, 0x6A80
	}
	// Step 1: empty 0x7C -> return encrypted nonce z (0x80).
	if len(inner) == 0 {
		secret, ok := c.paceSecret()
		if !ok {
			return nil, 0x6982
		}
		c.paceNonce = make([]byte, c.paceSuite.BlockSize())
		_, _ = rand.Read(c.paceNonce)
		kPI := c.paceSuite.KDF(secret, proto.KDFCounterPI)
		z, err := proto.CBCEncrypt(c.paceSuite, kPI, proto.ZeroIV(c.paceSuite), c.paceNonce)
		if err != nil {
			return nil, 0x6F00
		}
		return tlv.Append(nil, 0x7C, tlv.Append(nil, 0x80, z)), 0x9000
	}
	// Step 2: 0x81 mapping data -> return 0x82.
	if pkMapPCDBytes, ok := tlv.Find(inner, 0x81); ok {
		pkMapPCD, err := c.paceCurve.UnmarshalUncompressed(pkMapPCDBytes)
		if err != nil {
			return nil, 0x6A80
		}
		g := c.paceCurve.Generator()
		skMap, pkMap, err := c.paceCurve.GenerateKey(g)
		if err != nil {
			return nil, 0x6F00
		}
		c.paceSKMap = skMap
		h := c.paceCurve.ScalarMult(pkMapPCD, skMap)
		sInt := new(big.Int).SetBytes(c.paceNonce)
		c.paceGMapped = c.paceCurve.Add(c.paceCurve.ScalarMult(g, sInt), h)
		return tlv.Append(nil, 0x7C, tlv.Append(nil, 0x82, c.paceCurve.MarshalUncompressed(pkMap))), 0x9000
	}
	// Step 3: 0x83 key agreement -> return 0x84.
	if pkPCDBytes, ok := tlv.Find(inner, 0x83); ok {
		pkPCD, err := c.paceCurve.UnmarshalUncompressed(pkPCDBytes)
		if err != nil {
			return nil, 0x6A80
		}
		skIC, pkIC, err := c.paceCurve.GenerateKey(c.paceGMapped)
		if err != nil {
			return nil, 0x6F00
		}
		c.paceSKIC = skIC
		c.pacePKIC = c.paceCurve.MarshalUncompressed(pkIC)
		shared := c.paceCurve.ScalarMult(pkPCD, skIC)
		secret := c.paceCurve.FixedX(shared)
		c.paceKSEnc = c.paceSuite.KDF(secret, proto.KDFCounterEnc)
		c.paceKSMAC = c.paceSuite.KDF(secret, proto.KDFCounterMAC)
		c.pacePKPCD = bytes.Clone(pkPCDBytes)
		return tlv.Append(nil, 0x7C, tlv.Append(nil, 0x84, c.pacePKIC)), 0x9000
	}
	// Step 4: 0x85 auth token -> verify and return 0x86.
	if tPCD, ok := tlv.Find(inner, 0x85); ok {
		wantTPCD := c.authToken(c.pacePKIC)
		if subtle.ConstantTimeCompare(tPCD, wantTPCD) != 1 {
			return nil, 0x6300
		}
		tIC := c.authToken(c.pacePKPCD)
		c.smActive = true
		c.smSuite = c.paceSuite
		c.smKSEnc = c.paceKSEnc
		c.smKSMAC = c.paceKSMAC
		c.smSSC = make([]byte, c.paceSuite.BlockSize())
		return tlv.Append(nil, 0x7C, tlv.Append(nil, 0x86, tIC)), 0x9000
	}
	return nil, 0x6A80
}

func (c *Card) authToken(pk []byte) []byte {
	in := tlv.AppendConstructed(nil, 0x7F49, func(b []byte) []byte {
		b = tlv.Append(b, 0x06, c.paceOIDVal)
		b = tlv.Append(b, 0x86, pk)
		return b
	})
	tok, _ := c.paceSuite.MAC(c.paceKSMAC, in)
	return tok
}

func (c *Card) unwrapSM(cmd iso7816.Command) (iso7816.Command, bool) {
	proto.IncrementSSC(c.smSSC)
	bs := c.smSuite.BlockSize()

	var rawData, dataVal, rawLe, leVal, gotMAC []byte
	var dataTag tlv.Tag
	rest := cmd.Data
	for len(rest) > 0 {
		before := rest
		item, after, err := tlv.Decode(rest)
		if err != nil {
			return iso7816.Command{}, false
		}
		rawObj := before[:len(before)-len(after)]
		switch item.Tag {
		case 0x87, 0x85:
			rawData, dataTag, dataVal = rawObj, item.Tag, item.Value
		case 0x97:
			rawLe, leVal = rawObj, item.Value
		case 0x8E:
			gotMAC = item.Value
		}
		rest = after
	}
	if len(gotMAC) != 8 {
		return iso7816.Command{}, false
	}

	header := []byte{cmd.CLA, cmd.INS, cmd.P1, cmd.P2}
	var macIn []byte
	macIn = append(macIn, c.smSSC...)
	macIn = append(macIn, proto.PadISO9797M2(header, bs)...)
	if len(rawData) > 0 || len(rawLe) > 0 {
		objs := append(bytes.Clone(rawData), rawLe...)
		macIn = append(macIn, proto.PadISO9797M2(objs, bs)...)
	}
	wantMAC, err := c.smSuite.MACPadded(c.smKSMAC, macIn)
	if err != nil || subtle.ConstantTimeCompare(gotMAC, wantMAC) != 1 {
		return iso7816.Command{}, false
	}

	var plain []byte
	if len(rawData) > 0 {
		ct := dataVal
		if dataTag == 0x87 {
			if len(ct) < 1 || ct[0] != 0x01 {
				return iso7816.Command{}, false
			}
			ct = ct[1:]
		}
		iv, err := c.smSuite.SMIV(c.smKSEnc, c.smSSC)
		if err != nil {
			return iso7816.Command{}, false
		}
		dec, err := proto.CBCDecrypt(c.smSuite, c.smKSEnc, iv, ct)
		if err != nil {
			return iso7816.Command{}, false
		}
		plain, err = proto.UnpadISO9797M2(dec)
		if err != nil {
			return iso7816.Command{}, false
		}
	}

	ne := 0
	if len(leVal) == 1 {
		if leVal[0] == 0 {
			ne = 256
		} else {
			ne = int(leVal[0])
		}
	} else if len(leVal) == 2 {
		v := int(binary.BigEndian.Uint16(leVal))
		if v == 0 {
			ne = iso7816.MaxNe
		} else {
			ne = v
		}
	}

	return iso7816.Command{
		CLA:  cmd.CLA &^ 0x0C,
		INS:  cmd.INS,
		P1:   cmd.P1,
		P2:   cmd.P2,
		Data: plain,
		Ne:   ne,
	}, true
}

func (c *Card) wrapSM(plain []byte, status uint16) []byte {
	proto.IncrementSSC(c.smSSC)
	bs := c.smSuite.BlockSize()

	var doData []byte
	if len(plain) > 0 {
		iv, _ := c.smSuite.SMIV(c.smKSEnc, c.smSSC)
		ct, _ := proto.CBCEncrypt(c.smSuite, c.smKSEnc, iv, proto.PadISO9797M2(plain, bs))
		val := make([]byte, 1+len(ct))
		val[0] = 0x01
		copy(val[1:], ct)
		doData = tlv.Append(nil, 0x87, val)
	}
	doSW := tlv.Append(nil, 0x99, []byte{byte(status >> 8), byte(status)})

	var macIn []byte
	macIn = append(macIn, c.smSSC...)
	macIn = append(macIn, doData...)
	macIn = append(macIn, doSW...)
	cc, _ := c.smSuite.MACPadded(c.smKSMAC, proto.PadISO9797M2(macIn, bs))
	if c.cfg.TamperNextResponseMAC {
		c.cfg.TamperNextResponseMAC = false
		cc[0] ^= 0xFF
	}
	doMAC := tlv.Append(nil, 0x8E, cc)

	out := make([]byte, 0, len(doData)+len(doSW)+len(doMAC)+2)
	out = append(out, doData...)
	out = append(out, doSW...)
	out = append(out, doMAC...)
	out = append(out, byte(status>>8), byte(status))
	return out
}

func sw(status uint16) []byte {
	return []byte{byte(status >> 8), byte(status)}
}
