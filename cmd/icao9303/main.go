package main

import (
	"os"

	"github.com/smartcard-go/icao9303/cmd/icao9303/internal/cli"
)

var (
	version = "dev"
	commit  = "none"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], version, commit))
}
