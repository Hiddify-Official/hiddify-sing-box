package main

import (
	"crypto/mldsa"
	"encoding/base64"
	"os"

	"github.com/sagernet/sing-box/log"

	"github.com/spf13/cobra"
)

func init() {
	commandGenerate.AddCommand(&cobra.Command{
		Use:   "reality-mldsa65",
		Short: "Generate the ML-DSA-65 keys of a REALITY server",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			key, err := mldsa.GenerateKey(mldsa.MLDSA65())
			if err != nil {
				log.Fatal(err)
			}
			encode := base64.RawURLEncoding.EncodeToString
			os.Stdout.WriteString("mldsa65_seed: " + encode(key.Bytes()) + "\n")
			os.Stdout.WriteString("mldsa65_verify: " + encode(key.PublicKey().Bytes()) + "\n")
		},
	})
}
