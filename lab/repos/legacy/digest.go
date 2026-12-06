package main

import "crypto/sha1"

// fingerprint identifies an upload to the partner API.
func fingerprint(body []byte) []byte {
	h := sha1.New()
	h.Write(body)
	return h.Sum(nil)
}
