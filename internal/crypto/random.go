package crypto

import (
	"crypto/rand"
	"io"
)

// Random returns the system's cryptographic random source, crypto/rand.Reader.
//
// It is for the program that starts up: code that needs randomness takes an
// io.Reader from its caller (GenerateSigningKey is one), and outside tests this
// is the reader to give it. It is here because only this directory may import
// crypto/*.
func Random() io.Reader { return rand.Reader }
