package icao9303

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/smartcard-go/icao9303/internal/proto"
	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
)

// ErrSecureMessaging is returned when an ISO/IEC 7816-4 Secure Messaging
// response fails authentication or decoding.
var ErrSecureMessaging = errors.New("icao9303: secure messaging failure")

// smSession implements ISO/IEC 7816-4 Secure Messaging (ICAO Doc 9303 Part 11
// §9.8.6) as a fail-closed iso7816.Transmitter.
type smSession struct {
	tx     iso7816.Transmitter
	suite  proto.Suite
	ksEnc  []byte
	ksMAC  []byte
	ssc    []byte
	closed bool
}

func newSMSession(tx iso7816.Transmitter, suite proto.Suite, ksEnc, ksMAC, ssc []byte) *smSession {
	return &smSession{
		tx:    tx,
		suite: suite,
		ksEnc: bytes.Clone(ksEnc),
		ksMAC: bytes.Clone(ksMAC),
		ssc:   bytes.Clone(ssc),
	}
}

func (s *smSession) close() {
	clear(s.ksEnc)
	clear(s.ksMAC)
	clear(s.ssc)
	s.ksEnc = nil
	s.ksMAC = nil
	s.ssc = nil
	s.closed = true
}

func (s *smSession) fail(err error) error {
	s.close()
	return fmt.Errorf("%w: %w", ErrSecureMessaging, err)
}

func (s *smSession) Transmit(ctx context.Context, raw []byte) ([]byte, error) {
	if s.closed {
		return nil, fmt.Errorf("%w: session closed", ErrSecureMessaging)
	}
	cmd, err := iso7816.ParseCommand(raw)
	if err != nil {
		return nil, err
	}
	wrapped, err := s.wrap(cmd)
	if err != nil {
		return nil, s.fail(err)
	}
	enc, err := wrapped.MarshalBinary()
	if err != nil {
		return nil, s.fail(err)
	}
	defer clear(enc)

	respRaw, err := s.tx.Transmit(ctx, enc)
	if err != nil {
		return nil, s.fail(err)
	}
	resp, err := iso7816.ParseResponse(respRaw)
	if err != nil {
		return nil, s.fail(err)
	}
	if len(resp.Data) == 0 && resp.Status != iso7816.StatusOK {
		return nil, s.fail(fmt.Errorf("card returned status %04X without SM body", uint16(resp.Status)))
	}
	plain, err := s.unwrap(resp.Data)
	if err != nil {
		return nil, s.fail(err)
	}
	return plain, nil
}

func (s *smSession) wrap(cmd iso7816.Command) (iso7816.Command, error) {
	proto.IncrementSSC(s.ssc)
	bs := s.suite.BlockSize()
	header := []byte{cmd.CLA | 0x0C, cmd.INS, cmd.P1, cmd.P2}

	var doData []byte
	if len(cmd.Data) > 0 {
		iv, err := s.suite.SMIV(s.ksEnc, s.ssc)
		if err != nil {
			return iso7816.Command{}, err
		}
		ct, err := proto.CBCEncrypt(s.suite, s.ksEnc, iv, proto.PadISO9797M2(cmd.Data, bs))
		if err != nil {
			return iso7816.Command{}, err
		}
		if cmd.INS&1 == 0 {
			val := make([]byte, 1+len(ct))
			val[0] = 0x01
			copy(val[1:], ct)
			doData = tlv.Append(nil, 0x87, val)
		} else {
			doData = tlv.Append(nil, 0x85, ct)
		}
	}

	var doLe []byte
	extended := cmd.Extended() || len(doData) > 240
	if cmd.Ne > 0 {
		if extended {
			var le [2]byte
			if cmd.Ne < iso7816.MaxNe {
				binary.BigEndian.PutUint16(le[:], uint16(cmd.Ne)) //nolint:gosec // bounded by MaxNe
			}
			doLe = tlv.Append(nil, 0x97, le[:])
		} else {
			var le byte
			if cmd.Ne < 256 {
				le = byte(cmd.Ne)
			}
			doLe = tlv.Append(nil, 0x97, []byte{le})
		}
	}

	// ICAO 9303 Part 11 §9.8.6.1:
	//   M = pad(CmdHeader) [ || DO'87/DO'85 || DO'97 ]
	//   N = SSC || pad(CmdHeader) || pad(DO'87/DO'85 || DO'97)  (when DOs present)
	//   N = SSC || pad(CmdHeader)                              (otherwise)
	// ISO 9797-1 Method 2 padding applies for both 3DES and AES-CMAC in SM.
	var macIn []byte
	macIn = append(macIn, s.ssc...)
	macIn = append(macIn, proto.PadISO9797M2(header, bs)...)
	if len(doData) > 0 || len(doLe) > 0 {
		objs := make([]byte, 0, len(doData)+len(doLe))
		objs = append(objs, doData...)
		objs = append(objs, doLe...)
		macIn = append(macIn, proto.PadISO9797M2(objs, bs)...)
	}
	cc, err := s.suite.MACPadded(s.ksMAC, macIn)
	if err != nil {
		return iso7816.Command{}, err
	}
	doMAC := tlv.Append(nil, 0x8E, cc)

	body := make([]byte, 0, len(doData)+len(doLe)+len(doMAC))
	body = append(body, doData...)
	body = append(body, doLe...)
	body = append(body, doMAC...)

	ne := 256
	if extended || len(body) > 255 {
		ne = iso7816.MaxNe
	}
	return iso7816.Command{
		CLA:  header[0],
		INS:  header[1],
		P1:   header[2],
		P2:   header[3],
		Data: body,
		Ne:   ne,
	}, nil
}

func (s *smSession) unwrap(data []byte) ([]byte, error) {
	proto.IncrementSSC(s.ssc)
	bs := s.suite.BlockSize()

	var (
		rawData []byte
		dataTag tlv.Tag
		dataVal []byte
		rawSW   []byte
		swVal   []byte
		gotMAC  []byte
	)
	rest := data
	for len(rest) > 0 {
		before := rest
		item, after, err := tlv.Decode(rest)
		if err != nil {
			return nil, err
		}
		rawObj := before[:len(before)-len(after)]
		switch item.Tag {
		case 0x87, 0x85:
			rawData = rawObj
			dataTag = item.Tag
			dataVal = item.Value
		case 0x99:
			rawSW = rawObj
			swVal = item.Value
		case 0x8E:
			gotMAC = item.Value
		}
		rest = after
	}
	if len(swVal) != 2 || len(gotMAC) != 8 {
		return nil, errors.New("missing DO'99 or DO'8E in SM response")
	}

	var macIn []byte
	macIn = append(macIn, s.ssc...)
	macIn = append(macIn, rawData...)
	macIn = append(macIn, rawSW...)
	wantMAC, err := s.suite.MACPadded(s.ksMAC, proto.PadISO9797M2(macIn, bs))
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(gotMAC, wantMAC) != 1 {
		return nil, errors.New("SM MAC mismatch")
	}

	var plain []byte
	if len(rawData) > 0 {
		ct := dataVal
		if dataTag == 0x87 {
			if len(ct) < 1 || ct[0] != 0x01 {
				return nil, errors.New("invalid DO'87 padding indicator")
			}
			ct = ct[1:]
		}
		iv, err := s.suite.SMIV(s.ksEnc, s.ssc)
		if err != nil {
			return nil, err
		}
		dec, err := proto.CBCDecrypt(s.suite, s.ksEnc, iv, ct)
		if err != nil {
			return nil, err
		}
		plain, err = proto.UnpadISO9797M2(dec)
		if err != nil {
			return nil, err
		}
	}
	out := make([]byte, len(plain)+2)
	copy(out, plain)
	copy(out[len(plain):], swVal)
	return out, nil
}
