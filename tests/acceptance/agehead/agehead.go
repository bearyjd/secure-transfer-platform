// Package agehead reads the header of a package's ciphertext, which is age
// encryption (docs/PROTOCOL.md section 4a), and says how long the whole
// ciphertext of a plaintext of a given length is.
//
// It decrypts nothing and checks no MAC: that takes a private key, which
// package ageopen uses where a test opens a ciphertext. What it can say is how many
// recipient stanzas a header holds, that each is an X25519 stanza, the only
// kind internal/crypto writes and reads, and how many bytes follow the header.
// It cannot say which keys the stanzas are for, nor what the bytes hold.
package agehead

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
)

const (
	intro = "age-encryption.org/v1\n"
	// stanzaStart begins a recipient stanza, which is the only kind here.
	stanzaStart = "-> X25519 "
	macStart    = "--- "
	// encoded is the length of 32 bytes in unpadded base64: an ephemeral share,
	// a wrapped file key and the header's MAC each take one such line.
	encoded = 43
	// MaxStanzas is the most recipients one ciphertext may have: the number of
	// trust entries one appliance record can hold.
	MaxStanzas = 64

	nonce = 16
	chunk = 64 << 10
	tag   = 16
)

// Header is what a ciphertext shows without a key.
type Header struct {
	// Stanzas is the number of X25519 recipient stanzas.
	Stanzas int
	// Payload is the number of bytes after the header.
	Payload int
}

// PayloadLength is the number of bytes that follow the header for a plaintext
// of n bytes: a nonce, then the plaintext in chunks of 64 KiB with a tag for
// each, and one chunk even for an empty plaintext.
func PayloadLength(n int) int {
	chunks := (n + chunk - 1) / chunk
	if chunks == 0 {
		chunks = 1
	}
	return nonce + n + chunks*tag
}

var strict = base64.RawStdEncoding.Strict()

// line takes one line off b that is prefix and then 32 bytes in canonical
// unpadded base64.
func line(b []byte, prefix string) (value, rest []byte, err error) {
	rest, ok := bytes.CutPrefix(b, []byte(prefix))
	if !ok {
		return nil, nil, fmt.Errorf("a line does not start with %q", prefix)
	}
	if len(rest) <= encoded || rest[encoded] != '\n' {
		return nil, nil, fmt.Errorf("a line is not %d characters of base64 and a newline", encoded)
	}
	text := rest[:encoded]
	// The decoder skips line endings, which no such line holds.
	if bytes.ContainsAny(text, "\r\n") {
		return nil, nil, errors.New("a line breaks early")
	}
	value, err = strict.DecodeString(string(text))
	if err != nil {
		return nil, nil, fmt.Errorf("not canonical base64: %w", err)
	}
	if len(value) != 32 {
		return nil, nil, errors.New("not 32 bytes")
	}
	return value, rest[encoded+1:], nil
}

// Parse reads a ciphertext in the binary form: the version line, one to
// MaxStanzas X25519 stanzas, no two with the same share or the same wrapped key,
// the MAC line, and a payload long enough for a nonce and one chunk's tag.
func Parse(ciphertext []byte) (Header, error) {
	rest, ok := bytes.CutPrefix(ciphertext, []byte(intro))
	if !ok {
		return Header{}, errors.New("age header: not an age v1 file in its binary form")
	}
	var header Header
	var shares, keys [][]byte
	same := func(list [][]byte, value []byte) bool {
		return slices.ContainsFunc(list, func(v []byte) bool { return bytes.Equal(v, value) })
	}
	for !bytes.HasPrefix(rest, []byte(macStart)) {
		if header.Stanzas == MaxStanzas {
			return Header{}, fmt.Errorf("age header: more than %d stanzas", MaxStanzas)
		}
		share, after, err := line(rest, stanzaStart)
		if err != nil {
			return Header{}, fmt.Errorf("age header: stanza %d is not an X25519 stanza: %w", header.Stanzas+1, err)
		}
		key, after, err := line(after, "")
		if err != nil {
			return Header{}, fmt.Errorf("age header: the body of stanza %d: %w", header.Stanzas+1, err)
		}
		if same(shares, share) || same(keys, key) {
			return Header{}, fmt.Errorf("age header: stanza %d repeats an earlier one", header.Stanzas+1)
		}
		shares, keys, rest = append(shares, share), append(keys, key), after
		header.Stanzas++
	}
	if header.Stanzas == 0 {
		return Header{}, errors.New("age header: no recipient stanza")
	}
	_, rest, err := line(rest, macStart)
	if err != nil {
		return Header{}, fmt.Errorf("age header: the last line: %w", err)
	}
	if len(rest) < PayloadLength(0) {
		return Header{}, fmt.Errorf("age header: %d bytes follow it, too few for a payload", len(rest))
	}
	header.Payload = len(rest)
	return header, nil
}
