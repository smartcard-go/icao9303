package icao9303

import (
	"crypto/sha1" //nolint:gosec // SHA-1 is mandated by ICAO Doc 9303 Part 11 for BAC/PACE MRZ key derivation
	"errors"
	"fmt"
	"strings"
)

// ErrInvalidMRZ is returned when a Machine Readable Zone cannot be parsed or
// fails a check digit.
var ErrInvalidMRZ = errors.New("icao9303: invalid MRZ")

// MRZFormat identifies an ICAO Doc 9303 MRZ layout.
type MRZFormat uint8

const (
	MRZFormatUnknown MRZFormat = iota
	MRZFormatTD1               // 3 lines of 30 characters (national ID cards)
	MRZFormatTD3               // 2 lines of 44 characters (passports)
)

func (f MRZFormat) String() string {
	switch f {
	case MRZFormatTD1:
		return "TD1"
	case MRZFormatTD3:
		return "TD3"
	default:
		return "unknown"
	}
}

// MarshalText encodes MRZFormat as "TD1", "TD3", or "unknown".
func (f MRZFormat) MarshalText() ([]byte, error) {
	return []byte(f.String()), nil
}

// MRZ holds the parsed fields of a TD1 or TD3 Machine Readable Zone.
type MRZ struct {
	Format         MRZFormat `json:"format"`
	DocumentCode   string    `json:"document_code"`
	IssuingState   string    `json:"issuing_state"`
	DocumentNumber string    `json:"document_number"`
	DateOfBirth    string    `json:"date_of_birth"` // YYMMDD
	Sex            string    `json:"sex"`
	ExpiryDate     string    `json:"expiry_date"` // YYMMDD
	Nationality    string    `json:"nationality"`
	Surname        string    `json:"surname"`
	GivenNames     string    `json:"given_names"`
	OptionalData   string    `json:"optional_data,omitempty"`
	OptionalData2  string    `json:"optional_data_2,omitempty"`
	Raw            string    `json:"raw,omitempty"`
}

// MRZKeyInput holds the three fields required to derive BAC or PACE-MRZ keys
// per ICAO Doc 9303 Part 11 §9.7.1.
type MRZKeyInput struct {
	DocumentNumber string // e.g. "L898902C3"
	DateOfBirth    string // YYMMDD
	ExpiryDate     string // YYMMDD
}

// KeyInput extracts the BAC/PACE key derivation fields from m.
func (m MRZ) KeyInput() MRZKeyInput {
	return MRZKeyInput{
		DocumentNumber: m.DocumentNumber,
		DateOfBirth:    m.DateOfBirth,
		ExpiryDate:     m.ExpiryDate,
	}
}

// Information returns the concatenated MRZ_information string:
// docNo(9) || cd(docNo) || dob(6) || cd(dob) || expiry(6) || cd(expiry).
func (k MRZKeyInput) Information() (string, error) {
	doc := strings.ToUpper(strings.TrimSpace(k.DocumentNumber))
	if doc == "" {
		return "", fmt.Errorf("%w: empty document number", ErrInvalidMRZ)
	}
	if len(doc) < 9 {
		doc += strings.Repeat("<", 9-len(doc))
	}
	if len(k.DateOfBirth) != 6 || len(k.ExpiryDate) != 6 {
		return "", fmt.Errorf("%w: dates must be YYMMDD", ErrInvalidMRZ)
	}
	return fmt.Sprintf("%s%d%s%d%s%d",
		doc, CheckDigit(doc),
		k.DateOfBirth, CheckDigit(k.DateOfBirth),
		k.ExpiryDate, CheckDigit(k.ExpiryDate),
	), nil
}

// BACKeySeed returns the 16-byte BAC Kseed = SHA-1(MRZ_information)[:16].
func (k MRZKeyInput) BACKeySeed() ([]byte, error) {
	info, err := k.Information()
	if err != nil {
		return nil, err
	}
	sum := sha1.Sum([]byte(info)) //nolint:gosec // ICAO Doc 9303 Part 11 §9.7.1
	out := make([]byte, 16)
	copy(out, sum[:16])
	return out, nil
}

// PACEPassword returns the 20-byte PACE MRZ password SHA-1(MRZ_information).
func (k MRZKeyInput) PACEPassword() ([]byte, error) {
	info, err := k.Information()
	if err != nil {
		return nil, err
	}
	sum := sha1.Sum([]byte(info)) //nolint:gosec // ICAO Doc 9303 Part 11 §4.4.4.1
	out := make([]byte, len(sum))
	copy(out, sum[:])
	return out, nil
}

// CheckDigit computes the ICAO Doc 9303 Part 3 §4.9 modulus-10 check digit
// using repeating weights 7, 3, 1.
func CheckDigit(s string) int {
	weights := [3]int{7, 3, 1}
	sum := 0
	for i := range len(s) {
		ch := s[i]
		var v int
		switch {
		case ch >= '0' && ch <= '9':
			v = int(ch - '0')
		case ch >= 'A' && ch <= 'Z':
			v = int(ch-'A') + 10
		case ch >= 'a' && ch <= 'z':
			v = int(ch-'a') + 10
		case ch == '<':
			v = 0
		default:
			v = 0
		}
		sum += v * weights[i%3]
	}
	return sum % 10
}

func verifyCheck(field, name string, got byte) error {
	want := byte('0' + CheckDigit(field))
	if got != want {
		return fmt.Errorf("%w: %s check digit %q, want %q", ErrInvalidMRZ, name, got, want)
	}
	return nil
}

func parseName(raw string) (surname, given string) {
	parts := strings.SplitN(raw, "<<", 2)
	surname = strings.TrimSpace(strings.ReplaceAll(parts[0], "<", " "))
	if len(parts) == 2 {
		given = strings.TrimSpace(strings.ReplaceAll(parts[1], "<", " "))
	}
	return surname, given
}

// ParseMRZ parses a TD1 (90-char / 3×30) or TD3 (88-char / 2×44) MRZ string,
// ignoring CR/LF separators and validating check digits.
func ParseMRZ(raw string) (MRZ, error) {
	clean := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, strings.ToUpper(strings.TrimSpace(raw)))

	switch len(clean) {
	case 90:
		return parseTD1(clean)
	case 88:
		return parseTD3(clean)
	default:
		return MRZ{}, fmt.Errorf("%w: unexpected length %d (want 90 for TD1 or 88 for TD3)", ErrInvalidMRZ, len(clean))
	}
}

func parseTD1(s string) (MRZ, error) {
	l1, l2, l3 := s[0:30], s[30:60], s[60:90]
	docRaw := l1[5:14]
	docCD := l1[14]
	opt1 := l1[15:30]

	var docNo string
	if docCD == '<' {
		// Extended document number (>9 chars) flows into optional data 1.
		idx := strings.IndexByte(opt1, '<')
		if idx < 1 {
			return MRZ{}, fmt.Errorf("%w: malformed extended TD1 document number", ErrInvalidMRZ)
		}
		ext := opt1[:idx-1]
		docNo = docRaw + ext
		if err := verifyCheck(docNo, "extended document number", opt1[idx-1]); err != nil {
			return MRZ{}, err
		}
		opt1 = opt1[idx+1:]
	} else {
		if err := verifyCheck(docRaw, "document number", docCD); err != nil {
			return MRZ{}, err
		}
		docNo = strings.TrimRight(docRaw, "<")
	}

	dob, dobCD := l2[0:6], l2[6]
	if err := verifyCheck(dob, "date of birth", dobCD); err != nil {
		return MRZ{}, err
	}
	exp, expCD := l2[8:14], l2[14]
	if err := verifyCheck(exp, "expiry date", expCD); err != nil {
		return MRZ{}, err
	}
	composite := l1[5:30] + l2[0:7] + l2[8:15] + l2[18:29]
	if err := verifyCheck(composite, "composite", l2[29]); err != nil {
		return MRZ{}, err
	}

	surname, given := parseName(l3)
	return MRZ{
		Format:         MRZFormatTD1,
		DocumentCode:   strings.TrimRight(l1[0:2], "<"),
		IssuingState:   strings.TrimRight(l1[2:5], "<"),
		DocumentNumber: docNo,
		DateOfBirth:    dob,
		Sex:            strings.TrimRight(l2[7:8], "<"),
		ExpiryDate:     exp,
		Nationality:    strings.TrimRight(l2[15:18], "<"),
		Surname:        surname,
		GivenNames:     given,
		OptionalData:   strings.TrimRight(opt1, "<"),
		OptionalData2:  strings.TrimRight(l2[18:29], "<"),
		Raw:            l1 + "\n" + l2 + "\n" + l3,
	}, nil
}

func parseTD3(s string) (MRZ, error) {
	l1, l2 := s[0:44], s[44:88]
	docRaw, docCD := l2[0:9], l2[9]
	if err := verifyCheck(docRaw, "document number", docCD); err != nil {
		return MRZ{}, err
	}
	dob, dobCD := l2[13:19], l2[19]
	if err := verifyCheck(dob, "date of birth", dobCD); err != nil {
		return MRZ{}, err
	}
	exp, expCD := l2[21:27], l2[27]
	if err := verifyCheck(exp, "expiry date", expCD); err != nil {
		return MRZ{}, err
	}
	personal, personalCD := l2[28:42], l2[42]
	if strings.TrimRight(personal, "<") != "" || (personalCD != '<' && personalCD != '0') {
		if err := verifyCheck(personal, "personal number", personalCD); err != nil {
			return MRZ{}, err
		}
	}
	composite := l2[0:10] + l2[13:20] + l2[21:43]
	if err := verifyCheck(composite, "composite", l2[43]); err != nil {
		return MRZ{}, err
	}

	surname, given := parseName(l1[5:44])
	return MRZ{
		Format:         MRZFormatTD3,
		DocumentCode:   strings.TrimRight(l1[0:2], "<"),
		IssuingState:   strings.TrimRight(l1[2:5], "<"),
		DocumentNumber: strings.TrimRight(docRaw, "<"),
		DateOfBirth:    dob,
		Sex:            strings.TrimRight(l2[20:21], "<"),
		ExpiryDate:     exp,
		Nationality:    strings.TrimRight(l2[10:13], "<"),
		Surname:        surname,
		GivenNames:     given,
		OptionalData:   strings.TrimRight(personal, "<"),
		Raw:            l1 + "\n" + l2,
	}, nil
}
