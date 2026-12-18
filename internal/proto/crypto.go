// Package proto implements shared ICAO Doc 9303 Part 11 cryptographic
// primitives and elliptic curves used by both package icao9303 and emrtdtest.
package proto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"  //nolint:gosec // 3DES is mandated by ICAO Doc 9303 BAC and legacy PACE
	"crypto/sha1" //nolint:gosec // SHA-1 is mandated by ICAO Doc 9303 Part 11 KDF for 3DES and AES-128
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
)

// Suite identifies an ICAO Doc 9303 symmetric cipher suite.
type Suite uint8

const (
	Suite3DES Suite = iota
	SuiteAES128
	SuiteAES192
	SuiteAES256
)

// KDF counters per ICAO Doc 9303 Part 11 §9.7.1.
const (
	KDFCounterEnc uint32 = 1
	KDFCounterMAC uint32 = 2
	KDFCounterPI  uint32 = 3
)

// PACE-ECDH-GM protocol OIDs per ICAO Doc 9303 Part 11 Table 4.
var (
	OIDPACEECDHGM3DES   = asn1.ObjectIdentifier{0, 4, 0, 127, 0, 7, 2, 2, 4, 2, 1}
	OIDPACEECDHGMAES128 = asn1.ObjectIdentifier{0, 4, 0, 127, 0, 7, 2, 2, 4, 2, 2}
	OIDPACEECDHGMAES192 = asn1.ObjectIdentifier{0, 4, 0, 127, 0, 7, 2, 2, 4, 2, 3}
	OIDPACEECDHGMAES256 = asn1.ObjectIdentifier{0, 4, 0, 127, 0, 7, 2, 2, 4, 2, 4}
)

// SuiteForPACEOID returns the symmetric suite for a supported PACE-ECDH-GM OID.
func SuiteForPACEOID(oid asn1.ObjectIdentifier) (Suite, string, bool) {
	switch {
	case oid.Equal(OIDPACEECDHGM3DES):
		return Suite3DES, "PACE-ECDH-GM-3DES-CBC-CBC", true
	case oid.Equal(OIDPACEECDHGMAES128):
		return SuiteAES128, "PACE-ECDH-GM-AES-CBC-CMAC-128", true
	case oid.Equal(OIDPACEECDHGMAES192):
		return SuiteAES192, "PACE-ECDH-GM-AES-CBC-CMAC-192", true
	case oid.Equal(OIDPACEECDHGMAES256):
		return SuiteAES256, "PACE-ECDH-GM-AES-CBC-CMAC-256", true
	default:
		return 0, "", false
	}
}

// String returns a human-readable suite name.
func (s Suite) String() string {
	switch s {
	case Suite3DES:
		return "3DES-CBC"
	case SuiteAES128:
		return "AES-128-CBC-CMAC"
	case SuiteAES192:
		return "AES-192-CBC-CMAC"
	case SuiteAES256:
		return "AES-256-CBC-CMAC"
	default:
		return fmt.Sprintf("Suite(%d)", s)
	}
}

// BlockSize returns the cipher block size in bytes (8 for 3DES, 16 for AES).
func (s Suite) BlockSize() int {
	if s == Suite3DES {
		return des.BlockSize
	}
	return aes.BlockSize
}

// NewBlock constructs a cipher.Block for the suite (expanding 16-byte 2-key 3DES).
func (s Suite) NewBlock(key []byte) (cipher.Block, error) {
	if s == Suite3DES {
		if len(key) == 16 {
			k24 := make([]byte, 24)
			copy(k24[0:16], key)
			copy(k24[16:24], key[0:8])
			return des.NewTripleDESCipher(k24) //nolint:gosec // 2-key 3DES per ICAO 9303
		}
		return des.NewTripleDESCipher(key) //nolint:gosec // 3DES per ICAO 9303
	}
	return aes.NewCipher(key)
}

// KDF derives a symmetric key per ICAO Doc 9303 Part 11 §9.7.1.
func (s Suite) KDF(seed []byte, counter uint32) []byte {
	var c [4]byte
	binary.BigEndian.PutUint32(c[:], counter)

	switch s {
	case Suite3DES:
		h := sha1.New() //nolint:gosec // ICAO 9303 Part 11 §9.7.1
		h.Write(seed)
		h.Write(c[:])
		d := h.Sum(nil)
		k := make([]byte, 16)
		copy(k, d[:16])
		AdjustDESParity(k)
		return k
	case SuiteAES128:
		h := sha1.New() //nolint:gosec // ICAO 9303 Part 11 §9.7.1.2 (AES-128 uses SHA-1)
		h.Write(seed)
		h.Write(c[:])
		d := h.Sum(nil)
		out := make([]byte, 16)
		copy(out, d[:16])
		return out
	case SuiteAES192:
		h := sha256.New()
		h.Write(seed)
		h.Write(c[:])
		d := h.Sum(nil)
		out := make([]byte, 24)
		copy(out, d[:24])
		return out
	case SuiteAES256:
		h := sha256.New()
		h.Write(seed)
		h.Write(c[:])
		d := h.Sum(nil)
		out := make([]byte, 32)
		copy(out, d[:32])
		return out
	default:
		panic(fmt.Sprintf("icao9303: unknown cipher suite %d", s))
	}
}

// MAC computes an 8-byte authentication token MAC over unpadded data:
// ISO 9797-1 Method 2 + Retail MAC for 3DES, and truncated RFC 4493 AES-CMAC
// (without extra pre-padding) for AES. Used for PACE authentication tokens.
func (s Suite) MAC(key, data []byte) ([]byte, error) {
	if s == Suite3DES {
		return RetailMAC(key, PadISO9797M2(data, des.BlockSize))
	}
	full, err := AESCMAC(key, data)
	if err != nil {
		return nil, err
	}
	return full[:8], nil
}

// MACPadded computes an 8-byte Secure Messaging cryptographic checksum over
// data that is already ISO 9797-1 Method 2 padded to s.BlockSize().
func (s Suite) MACPadded(key, padded []byte) ([]byte, error) {
	if s == Suite3DES {
		return RetailMAC(key, padded)
	}
	full, err := AESCMAC(key, padded)
	if err != nil {
		return nil, err
	}
	return full[:8], nil
}

// SMIV returns the Secure Messaging CBC IV for the current SSC:
// 8 zero bytes for 3DES, or AES-Enc(ksEnc, ssc) for AES.
func (s Suite) SMIV(ksEnc, ssc []byte) ([]byte, error) {
	if s == Suite3DES {
		return ZeroIV(s), nil
	}
	blk, err := s.NewBlock(ksEnc)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, blk.BlockSize())
	blk.Encrypt(iv, ssc)
	return iv, nil
}

// IncrementSSC increments a big-endian Send Sequence Counter in place.
func IncrementSSC(ssc []byte) {
	for i := len(ssc) - 1; i >= 0; i-- {
		ssc[i]++
		if ssc[i] != 0 {
			return
		}
	}
}

// AdjustDESParity sets odd parity on each byte as required by ICAO 9303.
func AdjustDESParity(key []byte) {
	for i, b := range key {
		b &^= 1
		if bits.OnesCount8(b)%2 == 0 {
			b |= 1
		}
		key[i] = b
	}
}

// PadISO9797M2 appends 0x80 followed by zero bytes to a multiple of blockSize.
func PadISO9797M2(data []byte, blockSize int) []byte {
	rem := (len(data) + 1) % blockSize
	padLen := 1
	if rem != 0 {
		padLen += blockSize - rem
	}
	out := make([]byte, len(data)+padLen)
	copy(out, data)
	out[len(data)] = 0x80
	return out
}

// UnpadISO9797M2 removes ISO/IEC 9797-1 Method 2 padding.
func UnpadISO9797M2(data []byte) ([]byte, error) {
	for i := len(data) - 1; i >= 0; i-- {
		if data[i] == 0x80 {
			return data[:i], nil
		}
		if data[i] != 0x00 {
			return nil, errors.New("icao9303: invalid ISO 9797-1 padding")
		}
	}
	return nil, errors.New("icao9303: invalid ISO 9797-1 padding")
}

// RetailMAC computes ISO/IEC 9797-1 MAC Algorithm 3 (DES-CBC with Ka,
// final block decrypted with Kb and re-encrypted with Ka). Input must already
// be a multiple of 8 bytes.
func RetailMAC(key, padded []byte) ([]byte, error) {
	if len(key) < 16 {
		return nil, errors.New("icao9303: retail MAC key too short")
	}
	if len(padded) == 0 || len(padded)%des.BlockSize != 0 {
		return nil, errors.New("icao9303: retail MAC input not block-aligned")
	}
	c1, err := des.NewCipher(key[0:8]) //nolint:gosec // ICAO 9303 Retail MAC
	if err != nil {
		return nil, err
	}
	c2, err := des.NewCipher(key[8:16]) //nolint:gosec // ICAO 9303 Retail MAC
	if err != nil {
		return nil, err
	}
	var state [des.BlockSize]byte
	for off := 0; off < len(padded); off += des.BlockSize {
		for i := range des.BlockSize {
			state[i] ^= padded[off+i]
		}
		c1.Encrypt(state[:], state[:])
	}
	c2.Decrypt(state[:], state[:])
	c1.Encrypt(state[:], state[:])
	return state[:], nil
}

// AESCMAC computes RFC 4493 AES-CMAC (16 bytes).
func AESCMAC(key, msg []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	var l, k1, k2 [aes.BlockSize]byte
	blk.Encrypt(l[:], l[:])
	shiftLeftOne(k1[:], l[:])
	if l[0]&0x80 != 0 {
		k1[aes.BlockSize-1] ^= 0x87
	}
	shiftLeftOne(k2[:], k1[:])
	if k1[0]&0x80 != 0 {
		k2[aes.BlockSize-1] ^= 0x87
	}

	n := (len(msg) + aes.BlockSize - 1) / aes.BlockSize
	complete := len(msg) > 0 && len(msg)%aes.BlockSize == 0
	if n == 0 {
		n = 1
		complete = false
	}

	var last [aes.BlockSize]byte
	start := (n - 1) * aes.BlockSize
	if complete {
		copy(last[:], msg[start:])
		for i := range aes.BlockSize {
			last[i] ^= k1[i]
		}
	} else {
		rem := len(msg) - start
		copy(last[:], msg[start:])
		last[rem] = 0x80
		for i := range aes.BlockSize {
			last[i] ^= k2[i]
		}
	}

	var x [aes.BlockSize]byte
	for i := range n - 1 {
		for j := range aes.BlockSize {
			x[j] ^= msg[i*aes.BlockSize+j]
		}
		blk.Encrypt(x[:], x[:])
	}
	for j := range aes.BlockSize {
		x[j] ^= last[j]
	}
	blk.Encrypt(x[:], x[:])
	return x[:], nil
}

func shiftLeftOne(dst, src []byte) {
	var carry byte
	for i := len(src) - 1; i >= 0; i-- {
		dst[i] = (src[i] << 1) | carry
		carry = src[i] >> 7
	}
}

// CBCEncrypt encrypts a block-aligned plaintext with s/key/iv.
func CBCEncrypt(s Suite, key, iv, plain []byte) ([]byte, error) {
	blk, err := s.NewBlock(key)
	if err != nil {
		return nil, err
	}
	if len(plain)%blk.BlockSize() != 0 {
		return nil, errors.New("icao9303: plaintext not block-aligned")
	}
	out := make([]byte, len(plain))
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(out, plain)
	return out, nil
}

// CBCDecrypt decrypts a block-aligned ciphertext with s/key/iv.
func CBCDecrypt(s Suite, key, iv, ct []byte) ([]byte, error) {
	blk, err := s.NewBlock(key)
	if err != nil {
		return nil, err
	}
	if len(ct)%blk.BlockSize() != 0 {
		return nil, errors.New("icao9303: ciphertext not block-aligned")
	}
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(blk, iv).CryptBlocks(out, ct)
	return out, nil
}

// ZeroIV returns an all-zero IV of s.BlockSize() bytes.
func ZeroIV(s Suite) []byte { return make([]byte, s.BlockSize()) }

// EncodeOIDValue returns the DER value bytes (without tag 0x06 or length) of oid.
func EncodeOIDValue(oid asn1.ObjectIdentifier) ([]byte, error) {
	der, err := asn1.Marshal(oid)
	if err != nil {
		return nil, err
	}
	var raw asn1.RawValue
	if _, err := asn1.Unmarshal(der, &raw); err != nil {
		return nil, err
	}
	return raw.Bytes, nil
}
