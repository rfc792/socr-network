package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"github.com/flynn/noise"
)

func main() {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}

	x25519, err := noise.DH25519.GenerateKeypair(rand.Reader)
	if err != nil {
		panic(err)
	}

	fmt.Printf("for ps = \"%s%s%s\"\n", hex.EncodeToString(priv), hex.EncodeToString(x25519.Private), hex.EncodeToString(x25519.Public))
	fmt.Printf("for c = \"%s%s\"\n", hex.EncodeToString(pub), hex.EncodeToString(x25519.Public))
}
