package leaf

import (
	"bytes"
	"testing"
)

func sampleAnchorBatch() *AnchorBatch {
	return &AnchorBatch{
		SchemaVersion: AnchorBatchSchemaV1,
		Hour:          499390,
		Count:         3,
		MerkleRoot:    [32]byte{1, 2, 3},
		ArtifactHash:  Hash{4, 5, 6},
		IssuedAt:      1797807900000,
	}
}

func TestAnchorBatchRoundTrip(t *testing.T) {
	_, priv := mustKey(t)
	b := sampleAnchorBatch()
	b.Sign(priv)
	raw := b.Marshal()
	if k, err := PeekKind(raw); err != nil || k != KindAnchorBatch || raw[0] != 4 {
		t.Fatalf("kind = %v, %v; first byte %d", k, err, raw[0])
	}
	// 1 + 4 + 8 + 4 + 32 + 32 + 8 + 32 + 64
	if len(raw) != 185 {
		t.Fatalf("leaf is %d bytes, spec says 185", len(raw))
	}
	got, err := UnmarshalAnchorBatch(raw)
	if err != nil {
		t.Fatal(err)
	}
	if *got != *b {
		t.Fatalf("round trip: got %+v, want %+v", got, b)
	}
	if !got.Verify() {
		t.Fatal("signature does not verify after a round trip")
	}
}

// Every field must be inside the signature, or it could be changed after signing.
func TestAnchorBatchEveryFieldIsSigned(t *testing.T) {
	_, priv := mustKey(t)
	other, _ := mustKey(t)
	for name, change := range map[string]func(*AnchorBatch){
		"SchemaVersion": func(b *AnchorBatch) { b.SchemaVersion++ },
		"Hour":          func(b *AnchorBatch) { b.Hour++ },
		"Count":         func(b *AnchorBatch) { b.Count++ },
		"MerkleRoot":    func(b *AnchorBatch) { b.MerkleRoot[31] ^= 1 },
		"ArtifactHash":  func(b *AnchorBatch) { b.ArtifactHash[31] ^= 1 },
		"IssuedAt":      func(b *AnchorBatch) { b.IssuedAt++ },
		"IssuerPubKey":  func(b *AnchorBatch) { copy(b.IssuerPubKey[:], other) },
	} {
		b := sampleAnchorBatch()
		b.Sign(priv)
		change(b)
		if b.Verify() {
			t.Errorf("%s can be changed without breaking the signature", name)
		}
	}
}

func TestAnchorBatchPayloadStartsWithItsDomain(t *testing.T) {
	want := append([]byte{0, 0, 0, 19}, "coc-anchor-batch-v1"...)
	if !bytes.HasPrefix(sampleAnchorBatch().signingPayload(), want) {
		t.Fatal("signing payload does not start with the length-prefixed domain")
	}
}

func TestAnchorBatchRejectsMalformedBytes(t *testing.T) {
	_, priv := mustKey(t)
	b := sampleAnchorBatch()
	b.Sign(priv)
	raw := b.Marshal()
	for n := 0; n < len(raw); n++ {
		if _, err := UnmarshalAnchorBatch(raw[:n]); err == nil {
			t.Fatalf("accepted a leaf truncated to %d bytes", n)
		}
	}
	if _, err := UnmarshalAnchorBatch(append(bytes.Clone(raw), 0)); err == nil {
		t.Fatal("accepted a trailing byte")
	}
	s := sampleStatusAnchor()
	s.Sign(priv)
	if _, err := UnmarshalAnchorBatch(s.Marshal()); err == nil {
		t.Fatal("accepted a StatusAnchor")
	}
	if _, err := UnmarshalStatusAnchor(raw); err == nil {
		t.Fatal("UnmarshalStatusAnchor accepted an AnchorBatch")
	}
}
