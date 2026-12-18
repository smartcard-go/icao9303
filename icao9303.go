// Package icao9303 implements a pure-Go client for ICAO Doc 9303 electronic
// Machine Readable Travel Documents (eMRTDs), including ePassports and EU
// national identity cards (such as the Swedish nationellt identitetskort).
package icao9303

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
)

// AID is the ICAO Doc 9303 eMRTD LDS1 application identifier.
var AID = []byte{0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01}

// FileID identifies an elementary file (EF) on an eMRTD chip.
type FileID uint16

const (
	FIDCardAccess FileID = 0x011C // MF-resident EF.CardAccess (PACE SecurityInfos)
	FIDCOM        FileID = 0x011E // EF.COM (LDS version and present DG list)
	FIDDG1        FileID = 0x0101 // EF.DG1 (MRZ)
	FIDDG2        FileID = 0x0102 // EF.DG2 (Encoded facial image)
	FIDDG11       FileID = 0x010B // EF.DG11 (Additional personal details)
	FIDDG12       FileID = 0x010C // EF.DG12 (Additional document details)
	FIDSOD        FileID = 0x011D // EF.SOD (Document Security Object, CMS SignedData)
)

const (
	statusEOF            iso7816.Status = 0x6282
	statusFileNotFound   iso7816.Status = 0x6A82
	statusRecordNotFound iso7816.Status = 0x6A83
	statusSecNotSat      iso7816.Status = 0x6982
	defaultReadChunk                    = 224
	maxFileSize                         = 4 << 20 // 4 MiB safety cap
)

// ErrFileNotFound is returned when an elementary file is absent from the chip.
var ErrFileNotFound = errors.New("icao9303: file not found")

// AccessKey supplies either a 6-digit CAN or MRZ fields for authentication.
// If CAN is non-empty, PACE-CAN is used; otherwise MRZ is used (PACE-MRZ when
// advertised in EF.CardAccess, falling back to BAC unless BACOnly is set).
type AccessKey struct {
	CAN     string
	MRZ     MRZKeyInput
	BACOnly bool
}

// Card is an active handle to an ICAO Doc 9303 eMRTD over an iso7816 transport.
type Card struct {
	tx    iso7816.Transmitter
	rawCh *iso7816.Channel
	ch    *iso7816.Channel
	sm    *smSession
	auth  string // "PACE (...)" or "BAC"
}

// Open wraps tx as an eMRTD Card. Call Close when finished to zero session keys.
func Open(tx iso7816.Transmitter) *Card {
	rawCh := iso7816.NewChannel(tx)
	return &Card{
		tx:    tx,
		rawCh: rawCh,
		ch:    rawCh,
	}
}

// Close zeros any active Secure Messaging session keys. It does not close the
// underlying transport.
func (c *Card) Close() {
	if c.sm != nil {
		c.sm.close()
		c.sm = nil
	}
	c.ch = c.rawCh
}

// AuthMethod reports the established access protocol (e.g. "BAC" or
// "PACE-ECDH-GM-AES-CBC-CMAC-128"), or "" if unauthenticated.
func (c *Card) AuthMethod() string { return c.auth }

func (c *Card) setSession(sm *smSession, method string) {
	if c.sm != nil {
		c.sm.close()
	}
	c.sm = sm
	c.ch = iso7816.NewChannel(sm)
	c.auth = method
}

// SelectApp selects the eMRTD LDS1 application (AID A0000002471001).
func (c *Card) SelectApp(ctx context.Context) error {
	resp, err := c.ch.Send(ctx, iso7816.Command{
		CLA:  0x00,
		INS:  0xA4,
		P1:   0x04,
		P2:   0x0C,
		Data: AID,
	})
	if err != nil {
		return fmt.Errorf("icao9303: select eMRTD app: %w", err)
	}
	if resp.Status != iso7816.StatusOK {
		return fmt.Errorf("icao9303: select eMRTD app status %04X", uint16(resp.Status))
	}
	return nil
}

// SelectMF selects the Master File (3F 00) so MF-resident files like
// EF.CardAccess can be read after another application was selected.
func (c *Card) SelectMF(ctx context.Context) error {
	resp, err := c.rawCh.Send(ctx, iso7816.Command{
		CLA:  0x00,
		INS:  0xA4,
		P1:   0x00,
		P2:   0x0C,
		Data: []byte{0x3F, 0x00},
	})
	if err != nil {
		return err
	}
	if resp.Status != iso7816.StatusOK {
		return fmt.Errorf("icao9303: select MF status %04X", uint16(resp.Status))
	}
	return nil
}

// CardAccess reads and parses the unprotected EF.CardAccess (FID 0x011C) from
// the Master File.
func (c *Card) CardAccess(ctx context.Context) (*CardAccess, error) {
	// Best-effort MF select in case a different applet is currently active;
	// some cards allow selecting 0x011C directly and reject SELECT MF.
	_ = c.SelectMF(ctx)
	raw, err := c.readRawOn(ctx, c.rawCh, FIDCardAccess)
	if err != nil {
		return nil, err
	}
	return ParseCardAccess(raw)
}

// AuthenticatePACE establishes a PACE-ECDH-GM Secure Messaging session using
// EF.CardAccess and then selects the eMRTD application.
func (c *Card) AuthenticatePACE(ctx context.Context, pwdRef PasswordRef, secret []byte) error {
	ca, err := c.CardAccess(ctx)
	if err != nil {
		return fmt.Errorf("%w: read EF.CardAccess: %w", ErrAuthFailed, err)
	}
	info, ok := ca.bestPACE()
	if !ok {
		return fmt.Errorf("%w: no supported PACE-ECDH-GM protocol in EF.CardAccess", ErrAuthFailed)
	}
	return c.authenticatePACEWith(ctx, info, pwdRef, secret)
}

func (c *Card) authenticatePACEWith(ctx context.Context, info PACEInfo, pwdRef PasswordRef, secret []byte) error {
	sm, err := performPACE(ctx, c.rawCh, c.tx, info, pwdRef, secret)
	if err != nil {
		return err
	}
	c.setSession(sm, fmt.Sprintf("%s (%s)", info.Name, info.CurveName))
	if err := c.SelectApp(ctx); err != nil {
		c.Close()
		return err
	}
	return nil
}

// AuthenticateBAC selects the eMRTD application and establishes a BAC Secure
// Messaging session using MRZ fields.
func (c *Card) AuthenticateBAC(ctx context.Context, input MRZKeyInput) error {
	if err := c.SelectApp(ctx); err != nil {
		return err
	}
	sm, err := performBAC(ctx, c.rawCh, c.tx, input)
	if err != nil {
		return err
	}
	c.setSession(sm, "BAC")
	return nil
}

// Authenticate selects the best supported protocol for key:
//   - If key.CAN is set: runs PACE-CAN.
//   - Else if !key.BACOnly and EF.CardAccess advertises a supported
//     PACE-ECDH-GM protocol: runs PACE-MRZ.
//   - Otherwise: falls back to BAC.
//
// On success, the eMRTD application is selected and Secure Messaging is active.
func (c *Card) Authenticate(ctx context.Context, key AccessKey) error {
	if key.CAN != "" {
		secret := []byte(key.CAN)
		defer clear(secret)
		return c.AuthenticatePACE(ctx, PasswordCAN, secret)
	}
	if !key.BACOnly {
		if ca, err := c.CardAccess(ctx); err == nil {
			if info, ok := ca.bestPACE(); ok {
				secret, err := key.MRZ.PACEPassword()
				if err != nil {
					return err
				}
				defer clear(secret)
				return c.authenticatePACEWith(ctx, info, PasswordMRZ, secret)
			}
		}
	}
	return c.AuthenticateBAC(ctx, key.MRZ)
}

// Do transmits cmd over the card's active channel (Secure Messaging when
// authenticated) and parses its response payload with parse.
func (c *Card) Do[T any](ctx context.Context, cmd iso7816.Command, parse func([]byte) (T, error)) (T, error) {
	return c.ch.Do[T](ctx, cmd, parse)
}

// Read reads the raw bytes of fid and parses them with parse using a Go 1.27
// generic method.
func (c *Card) Read[T any](ctx context.Context, fid FileID, parse func([]byte) (T, error)) (T, error) {
	raw, err := c.ReadRaw(ctx, fid)
	if err != nil {
		var zero T
		return zero, err
	}
	return parse(raw)
}

// ReadRaw selects and reads the complete BER-TLV contents of fid.
func (c *Card) ReadRaw(ctx context.Context, fid FileID) ([]byte, error) {
	return c.readRawOn(ctx, c.ch, fid)
}

func (c *Card) readRawOn(ctx context.Context, ch *iso7816.Channel, fid FileID) ([]byte, error) {
	var fidBytes [2]byte
	binary.BigEndian.PutUint16(fidBytes[:], uint16(fid))
	sel, err := ch.Send(ctx, iso7816.Command{
		CLA:  0x00,
		INS:  0xA4,
		P1:   0x02,
		P2:   0x0C,
		Data: fidBytes[:],
	})
	if err != nil {
		return nil, fmt.Errorf("icao9303: select %04X: %w", uint16(fid), err)
	}
	switch sel.Status {
	case iso7816.StatusOK:
	case statusFileNotFound, statusRecordNotFound:
		return nil, fmt.Errorf("%w: %04X", ErrFileNotFound, uint16(fid))
	case statusSecNotSat:
		return nil, fmt.Errorf("%w: security status not satisfied reading %04X", ErrAuthFailed, uint16(fid))
	default:
		return nil, fmt.Errorf("icao9303: select %04X status %04X", uint16(fid), uint16(sel.Status))
	}

	// Read initial 8 bytes to decode the outer BER-TLV total length.
	head, eof, err := readBinaryChunk(ctx, ch, 0, 8)
	if err != nil {
		return nil, fmt.Errorf("icao9303: read %04X header: %w", uint16(fid), err)
	}
	if len(head) == 0 {
		return nil, nil
	}
	total, err := berTLVTotalLen(head)
	if err != nil {
		if eof {
			return head, nil
		}
		return nil, fmt.Errorf("icao9303: %04X header: %w", uint16(fid), err)
	}
	if total > maxFileSize {
		return nil, fmt.Errorf("icao9303: file %04X length %d exceeds limit %d", uint16(fid), total, maxFileSize)
	}
	if len(head) >= total {
		return head[:total], nil
	}

	out := make([]byte, 0, total)
	out = append(out, head...)
	for len(out) < total && !eof {
		want := min(defaultReadChunk, total-len(out))
		chunk, hitEOF, err := readBinaryChunk(ctx, ch, len(out), want)
		if err != nil {
			return nil, fmt.Errorf("icao9303: read %04X at offset %d: %w", uint16(fid), len(out), err)
		}
		if len(chunk) == 0 {
			break
		}
		out = append(out, chunk...)
		eof = hitEOF
	}
	if len(out) < total {
		return nil, fmt.Errorf("icao9303: truncated file %04X: got %d of %d bytes", uint16(fid), len(out), total)
	}
	return out[:total], nil
}

func readBinaryChunk(ctx context.Context, ch *iso7816.Channel, offset, length int) (data []byte, eof bool, err error) {
	if offset < 0x8000 {
		resp, err := ch.Send(ctx, iso7816.Command{
			CLA: 0x00,
			INS: 0xB0,
			P1:  byte(offset >> 8), //nolint:gosec // bounded by 0x8000
			P2:  byte(offset),      //nolint:gosec // low byte
			Ne:  length,
		})
		if err != nil {
			return nil, false, err
		}
		if resp.Status != iso7816.StatusOK && resp.Status != statusEOF {
			return nil, false, fmt.Errorf("READ BINARY status %04X", uint16(resp.Status))
		}
		return resp.Data, resp.Status == statusEOF, nil
	}

	// Odd-INS READ BINARY (0xB1) with tag 0x54 offset DO for offsets >= 32768.
	offBytes := encodeOffset(offset)
	resp, err := ch.Send(ctx, iso7816.Command{
		CLA:  0x00,
		INS:  0xB1,
		P1:   0x00,
		P2:   0x00,
		Data: tlv.Append(nil, 0x54, offBytes),
		Ne:   length,
	})
	if err != nil {
		return nil, false, err
	}
	if resp.Status != iso7816.StatusOK && resp.Status != statusEOF {
		return nil, false, fmt.Errorf("READ BINARY (0xB1) status %04X", uint16(resp.Status))
	}
	val, ok := tlv.Find(resp.Data, 0x53)
	if !ok {
		return nil, false, errors.New("READ BINARY (0xB1) missing tag 0x53")
	}
	return val, resp.Status == statusEOF, nil
}

func encodeOffset(off int) []byte {
	if off <= 0xFFFF {
		return []byte{byte(off >> 8), byte(off)}
	}
	return []byte{byte(off >> 16), byte(off >> 8), byte(off)}
}

// berTLVTotalLen returns the total encoded length (tag + length + value) from
// a prefix of a definite-length BER-TLV object.
func berTLVTotalLen(b []byte) (int, error) {
	if len(b) < 2 {
		return 0, errors.New("truncated TLV header")
	}
	i := 0
	first := b[i]
	i++
	if first&0x1F == 0x1F {
		for {
			if i >= len(b) {
				return 0, errors.New("truncated multi-byte TLV tag")
			}
			cont := b[i]&0x80 != 0
			i++
			if !cont {
				break
			}
			if i > 4 {
				return 0, errors.New("TLV tag too long")
			}
		}
	}
	if i >= len(b) {
		return 0, errors.New("truncated TLV length")
	}
	lb := b[i]
	i++
	if lb < 0x80 {
		return i + int(lb), nil
	}
	numBytes := int(lb & 0x7F)
	if numBytes == 0 || numBytes > 4 || i+numBytes > len(b) {
		return 0, errors.New("unsupported or truncated TLV length")
	}
	valLen := 0
	for range numBytes {
		valLen = (valLen << 8) | int(b[i])
		i++
	}
	return i + valLen, nil
}

// COM reads and parses EF.COM.
func (c *Card) COM(ctx context.Context) (*COM, error) {
	return c.Read[*COM](ctx, FIDCOM, ParseCOM)
}

// DG1 reads and parses EF.DG1 (MRZ).
func (c *Card) DG1(ctx context.Context) (MRZ, error) {
	return c.Read[MRZ](ctx, FIDDG1, ParseDG1)
}

// DG2 reads and parses EF.DG2 (facial portrait).
func (c *Card) DG2(ctx context.Context) ([]FaceImage, error) {
	return c.Read[[]FaceImage](ctx, FIDDG2, ParseDG2)
}

// DG11 reads and parses EF.DG11 (additional personal details).
func (c *Card) DG11(ctx context.Context) (*DG11, error) {
	return c.Read[*DG11](ctx, FIDDG11, ParseDG11)
}

// DG12 reads and parses EF.DG12 (additional document details).
func (c *Card) DG12(ctx context.Context) (*DG12, error) {
	return c.Read[*DG12](ctx, FIDDG12, ParseDG12)
}

// SOD reads and parses EF.SOD (Document Security Object).
func (c *Card) SOD(ctx context.Context) (*SOD, error) {
	return c.Read[*SOD](ctx, FIDSOD, ParseSOD)
}
