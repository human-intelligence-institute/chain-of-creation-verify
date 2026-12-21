package anchorbatch

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/human-intelligence-institute/chain-of-creation-verify/pkg/leaf"
	"github.com/zeebo/blake3"
)

// Artifact is the published list of one batch's leaf hashes. It holds nothing
// else about any document.
//
// The fields are declared in the order they are encoded. The bytes are a pure
// function of the hour and the leaves, so publishing the same batch twice writes
// the same object.
type Artifact struct {
	Count  uint32   `json:"count"`
	Hour   uint64   `json:"hour"`
	Leaves []string `json:"leaves"` // lowercase hex, ascending
	Root   string   `json:"root"`   // lowercase hex
}

// ArtifactPath is where a batch's artifact is published, relative to the log's
// read base URL.
func ArtifactPath(hour uint64) string { return fmt.Sprintf("anchor-batch/%d.json", hour) }

// BuildArtifact returns the exact artifact bytes for a batch, and its root.
//
// These bytes are what AnchorBatch.ArtifactHash commits to, so any change to the
// encoding is a change of wire format.
func BuildArtifact(hour uint64, leaves [][32]byte) (raw []byte, root [32]byte, err error) {
	if root, err = Root(leaves); err != nil {
		return nil, root, err
	}
	a := Artifact{
		Count:  uint32(len(leaves)),
		Hour:   hour,
		Leaves: make([]string, len(leaves)),
		Root:   hex.EncodeToString(root[:]),
	}
	for i := range leaves {
		a.Leaves[i] = hex.EncodeToString(leaves[i][:])
	}
	raw, err = json.Marshal(a)
	return raw, root, err
}

// VerifyArtifact checks artifact bytes, exactly as received, against a batch
// leaf and returns the leaf hashes they list. The caller must already trust the
// leaf (see VerifyBatch).
func VerifyArtifact(raw []byte, b *leaf.AnchorBatch) ([][32]byte, error) {
	if leaf.Hash(blake3.Sum256(raw)) != b.ArtifactHash {
		return nil, errors.New("anchorbatch: artifact does not hash to the batch's ArtifactHash")
	}
	var a Artifact
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("anchorbatch: parse artifact: %w", err)
	}
	leaves := make([][32]byte, len(a.Leaves))
	for i, s := range a.Leaves {
		h, err := ParseHash(s)
		if err != nil {
			return nil, fmt.Errorf("anchorbatch: leaves[%d]: %w", i, err)
		}
		leaves[i] = h
	}
	// Re-encoding covers the order, the count, the root and the hour at once.
	want, root, err := BuildArtifact(b.Hour, leaves)
	if err != nil {
		return nil, err
	}
	if root != b.MerkleRoot || uint64(len(leaves)) != uint64(b.Count) {
		return nil, errors.New("anchorbatch: artifact's leaves do not give the batch's root and count")
	}
	if !bytes.Equal(raw, want) {
		return nil, errors.New("anchorbatch: artifact is not in canonical form for the batch")
	}
	return leaves, nil
}

// ParseHash decodes a 32-byte hash written as 64 lowercase hex characters.
func ParseHash(s string) ([32]byte, error) {
	var h [32]byte
	if len(s) != 64 {
		return h, errors.New("want 64 hex characters")
	}
	if _, err := hex.Decode(h[:], []byte(s)); err != nil {
		return h, err
	}
	if hex.EncodeToString(h[:]) != s {
		return h, errors.New("hex must be lowercase")
	}
	return h, nil
}

// VerifyBatch checks a batch leaf on its own: a known schema, at least one
// anchor, and a signature by one of the pinned identity roots. That the leaf is
// in the log is a separate check (cocverify.VerifyInclusion).
func VerifyBatch(b *leaf.AnchorBatch, roots [][32]byte) error {
	if b.SchemaVersion != leaf.AnchorBatchSchemaV1 {
		return fmt.Errorf("anchorbatch: unknown schema version %d", b.SchemaVersion)
	}
	if b.Count == 0 {
		return ErrEmpty
	}
	pinned := false
	for _, r := range roots {
		pinned = pinned || r == b.IssuerPubKey
	}
	if !pinned {
		return errors.New("anchorbatch: batch is not signed by a pinned identity root")
	}
	if !b.Verify() {
		return errors.New("anchorbatch: batch signature is not valid")
	}
	return nil
}

// VerifyAnchor checks that a batch leaf commits to an anchor: the batch itself
// (VerifyBatch), the anchor's receipt time against the batch hour, and the
// inclusion proof. index is the anchor's position in the batch, not in the log.
//
// It does not check that the batch is in the log (cocverify.VerifyInclusion),
// and success is not independent evidence of time: see docs/verification-spec.md
// §13.5.
func VerifyAnchor(a Anchor, index uint64, inclusion [][32]byte, b *leaf.AnchorBatch, roots [][32]byte) error {
	if err := VerifyBatch(b, roots); err != nil {
		return err
	}
	if a.Hour() != b.Hour {
		return fmt.Errorf("anchorbatch: anchor belongs to hour %d, not the batch's %d", a.Hour(), b.Hour)
	}
	return VerifyInclusion(a.LeafHash(), index, b.Count, inclusion, b.MerkleRoot)
}
