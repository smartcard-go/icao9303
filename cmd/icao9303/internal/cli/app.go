package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/icao9303"
	"github.com/smartcard-go/pcsc"
	"github.com/spf13/cobra"
)

// Main runs the icao9303 CLI and returns the process exit code.
func Main(args []string, version, commit string) int {
	root := newRootCmd(version, commit)
	return cobrax.Main(root, args)
}

func listReaderNames(ctx context.Context) ([]string, error) {
	readers, err := pcsc.ReadersContext(ctx)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(readers))
	for i, r := range readers {
		names[i] = string(r)
	}
	return names, nil
}

func withCard(ctx context.Context, selector string, fn func(*icao9303.Card) error) error {
	names, err := listReaderNames(ctx)
	if err != nil {
		return err
	}
	name, err := cobrax.SelectReader(names, selector)
	if err != nil {
		return err
	}
	conn, err := pcsc.Reader(name).Connect(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	return conn.Transact(ctx, func(tx *pcsc.Tx) error {
		card := icao9303.Open(tx)
		defer card.Close()
		return fn(card)
	})
}

func newRootCmd(version, commit string) *cobra.Command {
	root := &cobra.Command{
		Use:   "icao9303",
		Short: "Read and verify ICAO Doc 9303 ePassports and EU national ID cards",
		Long:  "Read ICAO Doc 9303 eMRTD chips (including Swedish nationellt identitetskort) over a contactless PC/SC NFC reader.",
	}
	root.SetOut(os.Stdout)
	root.SetErr(os.Stderr)

	root.AddCommand(
		newReadersCmd(),
		newInfoCmd(),
		newMRZCmd(),
		newReadCmd(),
		newVersionCmd(version, commit),
	)
	cobrax.ApplyNoFileCompletions(root)
	return root
}

func newVersionCmd(version, commit string) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "icao9303 %s (%s)\n", version, commit)
			return err
		},
	}
}

func newReadersCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "readers",
		Short: "List available PC/SC smartcard readers",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			names, err := listReaderNames(cmd.Context())
			if err != nil {
				return err
			}
			if len(names) == 0 {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "No PC/SC readers found.")
				return err
			}
			s := sheet.New(cmd.OutOrStdout())
			s.Header("#", "READER")
			for i, n := range names {
				s.Row(fmt.Sprintf("%d", i), n)
			}
			return s.Flush()
		},
	}
}

func newInfoCmd() *cobra.Command {
	var (
		reader string
		asJSON bool
	)
	cmd := &cobra.Command{
		Use:   "info",
		Short: "Read unprotected EF.CardAccess (supported PACE protocols)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var ca *icao9303.CardAccess
			if err := withCard(cmd.Context(), reader, func(card *icao9303.Card) error {
				var err error
				ca, err = card.CardAccess(cmd.Context())
				return err
			}); err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd, ca)
			}
			if len(ca.PACE) == 0 {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "No PACE protocols advertised in EF.CardAccess.")
				return err
			}
			s := sheet.New(cmd.OutOrStdout())
			s.Header("PROTOCOL", "OID", "PARAM", "CURVE", "SUPPORTED")
			for _, p := range ca.PACE {
				name := p.Name
				if name == "" {
					name = "-"
				}
				curve := p.CurveName
				if curve == "" {
					curve = "-"
				}
				sup := "no"
				if p.Supported {
					sup = "yes"
				}
				s.Row(name, p.Protocol.String(), fmt.Sprintf("%d", p.ParameterID), curve, sup)
			}
			return s.Flush()
		},
	}
	cmd.Flags().StringVarP(&reader, "reader", "r", "", "PC/SC reader index or substring")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output JSON")
	cobrax.RegisterFlagCompletions(cmd, map[string]cobrax.CompletionFunc{
		"reader": cobrax.CompleteDynamicList(cobrax.DefaultCompletionTimeout, listReaderNames),
	})
	return cmd
}

func newMRZCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "mrz <raw-mrz>",
		Short: "Parse and validate a TD1 or TD3 MRZ offline",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			m, err := icao9303.ParseMRZ(args[0])
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd, m)
			}
			s := sheet.New(cmd.OutOrStdout())
			s.Row("Format", m.Format.String())
			s.Row("Document", m.DocumentCode)
			s.Row("Issuing State", m.IssuingState)
			s.Row("Document Number", m.DocumentNumber)
			s.Row("Surname", m.Surname)
			s.Row("Given Names", m.GivenNames)
			s.Row("Nationality", m.Nationality)
			s.Row("Date of Birth", m.DateOfBirth)
			s.Row("Sex", m.Sex)
			s.Row("Expiry Date", m.ExpiryDate)
			if m.OptionalData != "" {
				s.Row("Optional Data", m.OptionalData)
			}
			if m.OptionalData2 != "" {
				s.Row("Optional Data 2", m.OptionalData2)
			}
			return s.Flush()
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output JSON")
	return cmd
}

type readOutput struct {
	Auth   string                 `json:"auth"`
	COM    *icao9303.COM          `json:"com,omitempty"`
	MRZ    icao9303.MRZ           `json:"mrz"`
	DG11   *icao9303.DG11         `json:"dg11,omitempty"`
	DG12   *icao9303.DG12         `json:"dg12,omitempty"`
	Photo  string                 `json:"photo,omitempty"`
	Verify *icao9303.VerifyResult `json:"verify,omitempty"`
}

func newReadCmd() *cobra.Command {
	var (
		reader  string
		can     string
		mrzRaw  string
		docNo   string
		dob     string
		expiry  string
		bacOnly bool
		photo   string
		csca    string
		asJSON  bool
	)
	cmd := &cobra.Command{
		Use:   "read",
		Short: "Authenticate and read an eMRTD chip",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var key icao9303.AccessKey
			switch {
			case can != "":
				key.CAN = strings.TrimSpace(can)
			case mrzRaw != "":
				m, err := icao9303.ParseMRZ(mrzRaw)
				if err != nil {
					return err
				}
				key.MRZ = m.KeyInput()
				key.BACOnly = bacOnly
			case docNo != "" && dob != "" && expiry != "":
				key.MRZ = icao9303.MRZKeyInput{
					DocumentNumber: docNo,
					DateOfBirth:    dob,
					ExpiryDate:     expiry,
				}
				key.BACOnly = bacOnly
			default:
				return clierr.Usage("provide --can, --mrz, or --doc-no/--dob/--expiry")
			}

			var out readOutput
			rawDGs := make(map[int][]byte)
			var sod *icao9303.SOD
			var face *icao9303.FaceImage

			ctx := cmd.Context()
			if err := withCard(ctx, reader, func(card *icao9303.Card) error {
				if err := card.Authenticate(ctx, key); err != nil {
					return err
				}
				out.Auth = card.AuthMethod()

				if com, err := card.COM(ctx); err == nil {
					out.COM = com
				}
				dg1Raw, err := card.ReadRaw(ctx, icao9303.FIDDG1)
				if err != nil {
					return err
				}
				rawDGs[1] = dg1Raw
				out.MRZ, err = icao9303.ParseDG1(dg1Raw)
				if err != nil {
					return err
				}
				if photo != "" {
					dg2Raw, err := card.ReadRaw(ctx, icao9303.FIDDG2)
					if err != nil {
						return err
					}
					rawDGs[2] = dg2Raw
					faces, err := icao9303.ParseDG2(dg2Raw)
					if err != nil {
						return err
					}
					face = &faces[0]
				}
				if dg11Raw, err := card.ReadRaw(ctx, icao9303.FIDDG11); err == nil {
					rawDGs[11] = dg11Raw
					out.DG11, _ = icao9303.ParseDG11(dg11Raw)
				} else if !errors.Is(err, icao9303.ErrFileNotFound) {
					return err
				}
				if dg12Raw, err := card.ReadRaw(ctx, icao9303.FIDDG12); err == nil {
					rawDGs[12] = dg12Raw
					out.DG12, _ = icao9303.ParseDG12(dg12Raw)
				} else if !errors.Is(err, icao9303.ErrFileNotFound) {
					return err
				}
				if s, err := card.SOD(ctx); err == nil {
					sod = s
				}
				return nil
			}); err != nil {
				return err
			}

			if sod != nil {
				var opts icao9303.VerifyOptions
				if csca != "" {
					pool, err := icao9303.LoadCSCA(csca)
					if err != nil {
						return err
					}
					opts.Roots = pool
				}
				res, err := sod.Verify(rawDGs, opts)
				out.Verify = res
				if err != nil {
					return err
				}
			}

			if face != nil && photo != "" {
				if err := savePhoto(photo, *face); err != nil {
					return err
				}
				out.Photo = photo
			}

			if asJSON {
				return writeJSON(cmd, out)
			}
			s := sheet.New(cmd.OutOrStdout())
			s.Row("Auth", out.Auth)
			s.Row("Format", out.MRZ.Format.String())
			s.Row("Issuing State", out.MRZ.IssuingState)
			s.Row("Document Number", out.MRZ.DocumentNumber)
			s.Row("Surname", out.MRZ.Surname)
			s.Row("Given Names", out.MRZ.GivenNames)
			s.Row("Nationality", out.MRZ.Nationality)
			s.Row("Date of Birth", out.MRZ.DateOfBirth)
			s.Row("Sex", out.MRZ.Sex)
			s.Row("Expiry Date", out.MRZ.ExpiryDate)
			if out.DG11 != nil {
				if out.DG11.PersonalNumber != "" {
					s.Row("Personal Number", out.DG11.PersonalNumber)
				}
				if out.DG11.FullDOB != "" {
					s.Row("Full DOB", out.DG11.FullDOB)
				}
				if out.DG11.PlaceOfBirth != "" {
					s.Row("Place of Birth", out.DG11.PlaceOfBirth)
				}
			}
			if out.DG12 != nil {
				if out.DG12.IssuingAuthority != "" {
					s.Row("Issuing Authority", out.DG12.IssuingAuthority)
				}
				if out.DG12.DateOfIssue != "" {
					s.Row("Date of Issue", out.DG12.DateOfIssue)
				}
			}
			if out.Photo != "" {
				s.Row("Photo Saved", out.Photo)
			}
			if out.Verify != nil {
				status := "signature OK (no CSCA provided)"
				if out.Verify.ChainVerified {
					status = "signature + CSCA chain OK"
				}
				s.Row("Passive Auth", status)
				s.Row("Document Signer", out.Verify.SignerSubject)
			}
			return s.Flush()
		},
	}

	cmd.Flags().StringVarP(&reader, "reader", "r", "", "PC/SC reader index or substring")
	cmd.Flags().StringVar(&can, "can", "", "6-digit Card Access Number (uses PACE-CAN)")
	cmd.Flags().StringVar(&mrzRaw, "mrz", "", "Full TD1 or TD3 MRZ string")
	cmd.Flags().StringVar(&docNo, "doc-no", "", "Document number")
	cmd.Flags().StringVar(&dob, "dob", "", "Date of birth (YYMMDD)")
	cmd.Flags().StringVar(&expiry, "expiry", "", "Expiry date (YYMMDD)")
	cmd.Flags().BoolVar(&bacOnly, "bac-only", false, "Force BAC instead of PACE-MRZ")
	cmd.Flags().StringVar(&photo, "photo", "", "Save DG2 portrait to path (.png, .jpg, or .jp2)")
	cmd.Flags().StringVar(&csca, "csca", "", "CSCA certificate file or directory (PEM/DER)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output JSON")
	cobrax.RegisterFlagCompletions(cmd, map[string]cobrax.CompletionFunc{
		"reader": cobrax.CompleteDynamicList(cobrax.DefaultCompletionTimeout, listReaderNames),
		"photo":  cobrax.CompleteFileExts("png", "jpg", "jpeg", "jp2"),
		"csca":   cobrax.CompleteFileExts("pem", "crt", "cer", "der"),
	})
	return cmd
}

func savePhoto(path string, face icao9303.FaceImage) error {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".jp2" || ext == ".j2k" || (ext == ".jpg" || ext == ".jpeg") && face.Format == "jpeg" {
		return os.WriteFile(path, face.Data, 0o600)
	}
	img, _, err := face.Decode()
	if err != nil {
		return fmt.Errorf("decode %s portrait: %w", face.Format, err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	switch ext {
	case ".jpg", ".jpeg":
		return jpeg.Encode(f, img, &jpeg.Options{Quality: 95})
	default:
		return png.Encode(f, img)
	}
}

func writeJSON(cmd *cobra.Command, v any) error {
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
