# icao9303

Pure-Go (`CGO_ENABLED=0`) library and CLI for reading and verifying ICAO Doc 9303 eMRTDs (ePassports and EU national identity cards, including the Swedish *nationellt identitetskort*) over a contactless PC/SC NFC reader.

## Features

- **Access protocols:** PACE-ECDH-GM (CAN or MRZ; 3DES, AES-128/192/256; NIST P-256/384/521 and Brainpool P-256r1/384r1/512r1) and BAC (3DES-CBC + Retail MAC), with automatic negotiation from `EF.CardAccess`.
- **Secure Messaging:** Fail-closed ISO/IEC 7816-4 Secure Messaging (`DO'87`/`DO'85`, `DO'97`, `DO'99`, `DO'8E`) implementing `iso7816.Transmitter`.
- **LDS files:** `EF.CardAccess`, `EF.COM`, `DG1` (TD1 3×30 & TD3 2×44 MRZ), `DG2` (facial portrait — JPEG and JPEG 2000 via `smartcard-go/jpeg2000`, including odd-INS `0xB1` reads for files over 32 KiB), `DG11`, `DG12`, and `EF.SOD`.
- **Passive Authentication:** Verifies `EF.SOD` CMS signatures and Data Group hashes via `smartcard-go/cms`, and optionally validates the Document Signer chain against a CSCA certificate file or directory (e.g. Sweden's CSCA certificates from `https://cert.polisen.se/CSCA`).
- **Idiomatic Go 1.27:** Generic `Card.Read[T]` and `Card.Do[T]` methods, plus an in-memory simulator in `emrtdtest`.

## Requirements

- Go 1.27+ (to build from source)
- A **contactless (NFC)** PC/SC reader and `pcscd` running (built-in contact-only smartcard slots cannot read eMRTD chips)

## CLI Usage

```sh
# List readers
icao9303 readers

# Inspect supported PACE protocols (no CAN/MRZ required)
icao9303 info

# Read a Swedish national ID using its 6-digit CAN (front of card)
icao9303 read --can 123456 --photo portrait.png --csca ./csca/

# Or using MRZ fields (PACE-MRZ with automatic BAC fallback)
icao9303 read --doc-no 123456789 --dob 900101 --expiry 290515 --json

# Parse and validate an MRZ offline
icao9303 mrz 'P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<
L898902C<3UTO6908061F9406236ZE184226B<<<<<14'
```

## Library Usage

```go
card := icao9303.Open(tx)
defer card.Close()

if err := card.Authenticate(ctx, icao9303.AccessKey{CAN: "123456"}); err != nil {
    return err
}
mrz, err := card.Read[icao9303.MRZ](ctx, icao9303.FIDDG1, icao9303.ParseDG1)
```

## License

MIT — see [LICENSE](LICENSE).
