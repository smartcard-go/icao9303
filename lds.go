package icao9303

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg" // register JPEG decoder for DG2 faces
	"strings"

	"github.com/smartcard-go/iso7816/tlv"
	_ "github.com/smartcard-go/jpeg2000" // register JP2/J2K decoders for DG2 faces
)

// COM holds the parsed contents of EF.COM (FID 0x011E).
type COM struct {
	LDSVersion     string `json:"lds_version"`
	UnicodeVersion string `json:"unicode_version"`
	DataGroups     []int  `json:"data_groups"`
}

var dgTagToNumber = map[byte]int{
	0x61: 1,
	0x75: 2,
	0x63: 3,
	0x76: 4,
	0x65: 5,
	0x66: 6,
	0x67: 7,
	0x68: 8,
	0x69: 9,
	0x6A: 10,
	0x6B: 11,
	0x6C: 12,
	0x6D: 13,
	0x6E: 14,
	0x6F: 15,
	0x70: 16,
}

// ParseCOM parses raw EF.COM bytes (outer tag 0x60).
func ParseCOM(raw []byte) (*COM, error) {
	body, ok := tlv.Find(raw, 0x60)
	if !ok {
		return nil, errors.New("icao9303: EF.COM missing tag 0x60")
	}
	com := &COM{}
	if v, ok := tlv.Find(body, 0x5F01); ok {
		com.LDSVersion = string(v)
	}
	if v, ok := tlv.Find(body, 0x5F36); ok {
		com.UnicodeVersion = string(v)
	}
	if tags, ok := tlv.Find(body, 0x5C); ok {
		for _, tb := range tags {
			if n, known := dgTagToNumber[tb]; known {
				com.DataGroups = append(com.DataGroups, n)
			}
		}
	}
	return com, nil
}

// ParseDG1 parses raw EF.DG1 bytes (tag 0x61 -> 0x5F1F -> MRZ).
func ParseDG1(raw []byte) (MRZ, error) {
	mrzBytes, ok := tlv.Find(raw, 0x61, 0x5F1F)
	if !ok {
		return MRZ{}, errors.New("icao9303: EF.DG1 missing 0x61/0x5F1F")
	}
	return ParseMRZ(string(mrzBytes))
}

// FaceImage is a single facial portrait extracted from EF.DG2.
type FaceImage struct {
	Format string `json:"format"` // "jpeg", "jp2", "j2k", or "unknown"
	Data   []byte `json:"-"`
}

// Decode decodes the portrait into a Go image.Image (supports JPEG, JP2, J2K).
func (f FaceImage) Decode() (image.Image, string, error) {
	return image.Decode(bytes.NewReader(f.Data))
}

var (
	magicJPEG = []byte{0xFF, 0xD8, 0xFF}
	magicJP2  = []byte{0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20}
	magicJ2K  = []byte{0xFF, 0x4F, 0xFF, 0x51}
)

// ParseDG2 parses raw EF.DG2 bytes (tag 0x75 -> 0x7F61 -> 0x7F60 -> 0x5F2E/0x7F2E)
// and extracts one or more ISO/IEC 19794-5 facial images.
func ParseDG2(raw []byte) ([]FaceImage, error) {
	bitGroup, ok := tlv.Find(raw, 0x75, 0x7F61)
	if !ok {
		return nil, errors.New("icao9303: EF.DG2 missing 0x75/0x7F61")
	}
	var faces []FaceImage
	for item, err := range tlv.All(bitGroup) {
		if err != nil {
			return nil, fmt.Errorf("icao9303: parse EF.DG2: %w", err)
		}
		if item.Tag != 0x7F60 {
			continue
		}
		bdb, ok := tlv.Find(item.Value, 0x5F2E)
		if !ok {
			bdb, ok = tlv.Find(item.Value, 0x7F2E)
		}
		if !ok {
			continue
		}
		img, err := extractFaceFromBDB(bdb)
		if err != nil {
			return nil, err
		}
		faces = append(faces, img)
	}
	if len(faces) == 0 {
		return nil, errors.New("icao9303: EF.DG2 contains no facial image")
	}
	return faces, nil
}

func extractFaceFromBDB(bdb []byte) (FaceImage, error) {
	// Standard ISO/IEC 19794-5 FAC record:
	//   14-byte facial record header ("FAC\x00", version[4], recLen[4], numFaces[2])
	//   20-byte facial information block (numFeaturePoints at offset 4..6)
	//   numFeaturePoints * 8 bytes feature point blocks
	//   12-byte image information block
	//   encoded image data
	if len(bdb) >= 46 && string(bdb[:4]) == "FAC\x00" {
		numFP := int(binary.BigEndian.Uint16(bdb[14+4 : 14+6]))
		off := 14 + 20 + numFP*8 + 12
		if off < len(bdb) {
			payload := bytes.Clone(bdb[off:])
			if kind := detectImageFormat(payload); kind != "unknown" {
				return FaceImage{Format: kind, Data: payload}, nil
			}
		}
	}
	// Fallback: locate JPEG, JP2, or J2K signature directly within BDB.
	type probe struct {
		kind  string
		magic []byte
	}
	probes := []probe{
		{"jp2", magicJP2},
		{"j2k", magicJ2K},
		{"jpeg", magicJPEG},
	}
	bestIdx := -1
	bestKind := ""
	for _, p := range probes {
		if idx := bytes.Index(bdb, p.magic); idx >= 0 && (bestIdx == -1 || idx < bestIdx) {
			bestIdx = idx
			bestKind = p.kind
		}
	}
	if bestIdx >= 0 {
		return FaceImage{Format: bestKind, Data: bytes.Clone(bdb[bestIdx:])}, nil
	}
	return FaceImage{}, errors.New("icao9303: unrecognized image format in EF.DG2 BDB")
}

func detectImageFormat(b []byte) string {
	switch {
	case bytes.HasPrefix(b, magicJPEG):
		return "jpeg"
	case bytes.HasPrefix(b, magicJP2):
		return "jp2"
	case bytes.HasPrefix(b, magicJ2K):
		return "j2k"
	default:
		return "unknown"
	}
}

// DG11 holds parsed additional personal details from EF.DG11 (FID 0x010B).
type DG11 struct {
	FullName        string   `json:"full_name,omitempty"`
	OtherNames      []string `json:"other_names,omitempty"`
	PersonalNumber  string   `json:"personal_number,omitempty"`
	FullDOB         string   `json:"full_date_of_birth,omitempty"` // YYYYMMDD
	PlaceOfBirth    string   `json:"place_of_birth,omitempty"`
	Address         string   `json:"address,omitempty"`
	Telephone       string   `json:"telephone,omitempty"`
	Profession      string   `json:"profession,omitempty"`
	Title           string   `json:"title,omitempty"`
	PersonalSummary string   `json:"personal_summary,omitempty"`
	OtherTravelDocs []string `json:"other_travel_docs,omitempty"`
	CustodyInfo     string   `json:"custody_info,omitempty"`
}

func cleanICAOString(b []byte) string {
	s := strings.ReplaceAll(string(b), "<<", ", ")
	s = strings.ReplaceAll(s, "<", " ")
	return strings.TrimSpace(s)
}

// ParseDG11 parses raw EF.DG11 bytes (outer tag 0x6B).
func ParseDG11(raw []byte) (*DG11, error) {
	body, ok := tlv.Find(raw, 0x6B)
	if !ok {
		return nil, errors.New("icao9303: EF.DG11 missing tag 0x6B")
	}
	d := &DG11{}
	for item, err := range tlv.All(body) {
		if err != nil {
			return nil, fmt.Errorf("icao9303: parse EF.DG11: %w", err)
		}
		switch item.Tag {
		case 0x5F0E:
			d.FullName = cleanICAOString(item.Value)
		case 0x5F0F:
			d.OtherNames = append(d.OtherNames, cleanICAOString(item.Value))
		case 0xA0:
			for sub, err := range tlv.All(item.Value) {
				if err == nil && sub.Tag == 0x5F0F {
					d.OtherNames = append(d.OtherNames, cleanICAOString(sub.Value))
				}
			}
		case 0x5F10:
			d.PersonalNumber = strings.TrimSpace(string(item.Value))
		case 0x5F2B:
			if len(item.Value) == 4 {
				// BCD YYYYMMDD per ICAO 9303 Part 10.
				d.FullDOB = fmt.Sprintf("%02X%02X%02X%02X", item.Value[0], item.Value[1], item.Value[2], item.Value[3])
			} else {
				d.FullDOB = strings.TrimSpace(string(item.Value))
			}
		case 0x5F11:
			d.PlaceOfBirth = cleanICAOString(item.Value)
		case 0x5F42:
			d.Address = cleanICAOString(item.Value)
		case 0x5F12:
			d.Telephone = strings.TrimSpace(string(item.Value))
		case 0x5F13:
			d.Profession = cleanICAOString(item.Value)
		case 0x5F14:
			d.Title = cleanICAOString(item.Value)
		case 0x5F15:
			d.PersonalSummary = cleanICAOString(item.Value)
		case 0x5F17:
			d.OtherTravelDocs = append(d.OtherTravelDocs, cleanICAOString(item.Value))
		case 0x5F18:
			d.CustodyInfo = cleanICAOString(item.Value)
		}
	}
	return d, nil
}

// DG12 holds parsed additional document details from EF.DG12 (FID 0x010C).
type DG12 struct {
	IssuingAuthority      string `json:"issuing_authority,omitempty"`
	DateOfIssue           string `json:"date_of_issue,omitempty"` // YYYYMMDD
	Endorsements          string `json:"endorsements,omitempty"`
	TaxOrExit             string `json:"tax_or_exit,omitempty"`
	PersonalizationTime   string `json:"personalization_time,omitempty"`
	PersonalizationSerial string `json:"personalization_serial,omitempty"`
}

// ParseDG12 parses raw EF.DG12 bytes (outer tag 0x6C).
func ParseDG12(raw []byte) (*DG12, error) {
	body, ok := tlv.Find(raw, 0x6C)
	if !ok {
		return nil, errors.New("icao9303: EF.DG12 missing tag 0x6C")
	}
	d := &DG12{}
	for item, err := range tlv.All(body) {
		if err != nil {
			return nil, fmt.Errorf("icao9303: parse EF.DG12: %w", err)
		}
		switch item.Tag {
		case 0x5F19:
			d.IssuingAuthority = cleanICAOString(item.Value)
		case 0x5F26:
			if len(item.Value) == 4 {
				d.DateOfIssue = fmt.Sprintf("%02X%02X%02X%02X", item.Value[0], item.Value[1], item.Value[2], item.Value[3])
			} else {
				d.DateOfIssue = strings.TrimSpace(string(item.Value))
			}
		case 0x5F1B:
			d.Endorsements = cleanICAOString(item.Value)
		case 0x5F1C:
			d.TaxOrExit = cleanICAOString(item.Value)
		case 0x5F55:
			d.PersonalizationTime = strings.TrimSpace(string(item.Value))
		case 0x5F56:
			d.PersonalizationSerial = strings.TrimSpace(string(item.Value))
		}
	}
	return d, nil
}
