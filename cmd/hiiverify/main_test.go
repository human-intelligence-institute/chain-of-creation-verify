package main

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/human-intelligence-institute/chain-of-creation-verify/internal/provenance"
	"github.com/human-intelligence-institute/chain-of-creation-verify/pkg/attest"
	"github.com/human-intelligence-institute/chain-of-creation-verify/pkg/fuzzy"
	"github.com/human-intelligence-institute/chain-of-creation-verify/pkg/identity"
	"github.com/human-intelligence-institute/chain-of-creation-verify/pkg/leaf"
)

// A directory of leaves copied from a log holds every kind. Kinds this command
// has no use for must be skipped (spec §3), not stop the whole report.
func TestIngestSkipsOtherKinds(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	att, err := attest.Build([]byte("some text to attest"), attest.Params{
		WorkID: [16]byte{3}, EventType: leaf.EventPublish, MediaType: leaf.MediaText,
	}, fuzzy.Default())
	if err != nil {
		t.Fatal(err)
	}
	att.Sign(priv)
	iss := identity.NewIssuer(priv)
	batch := &leaf.AnchorBatch{SchemaVersion: 1, Hour: 1, Count: 1}
	batch.Sign(priv)
	anchor := &leaf.StatusAnchor{SchemaVersion: 1}
	anchor.Sign(priv)

	index := provenance.NewIndex()
	for _, c := range []struct {
		name  string
		raw   []byte
		known bool
	}{
		{"attestation", att.Marshal(), true},
		{"identity binding", iss.Issue("c", att.SignerPubKey, leaf.KeyHIICustodial, time.Now()).Marshal(), true},
		{"status anchor", anchor.Marshal(), false},
		{"anchor batch", batch.Marshal(), false},
		{"a kind from the future", []byte{200, 1}, false},
	} {
		if known, err := ingest(c.raw, index, nil); err != nil || known != c.known {
			t.Errorf("%s: known = %v, err = %v; want %v, nil", c.name, known, err, c.known)
		}
	}
	if n := len(index.Works()); n != 1 {
		t.Errorf("%d works, want 1", n)
	}
	// Skipping is only for other kinds: a damaged attestation is still an error.
	if _, err := ingest(att.Marshal()[:40], index, nil); err == nil {
		t.Error("a truncated attestation was accepted")
	}
	if _, err := ingest(nil, index, nil); err == nil {
		t.Error("an empty file was accepted")
	}
}
