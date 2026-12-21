// Package anchorbatch checks document anchors that HII commits to the
// transparency log in hourly batches.
//
// An anchor records the state of a document's edit ledger at one moment. Its
// leaf hash goes into an RFC 6962 Merkle tree with the hour's other anchors, and
// an AnchorBatch log leaf commits to the tree's root. Only the hashes are ever
// published. See docs/verification-spec.md §13.
package anchorbatch

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
)

// MillisPerHour converts between unix milliseconds and a batch hour.
const MillisPerHour = 3_600_000

// anchorPrefix starts the leaf data of every anchor.
const anchorPrefix = "hii-anchor-v1\n"

var (
	ErrEmpty     = errors.New("anchorbatch: a batch needs at least one leaf")
	ErrUnsorted  = errors.New("anchorbatch: leaf hashes must be in ascending order")
	ErrDuplicate = errors.New("anchorbatch: leaf hashes must be distinct")
)

// Anchor is one document anchor, in the form its leaf hash is computed over.
type Anchor struct {
	DocID   [32]byte
	Seq     uint64   // index of the anchored ledger record
	Head    [32]byte // ledger hash-chain value at Seq
	Len     uint64   // document length there, in UTF-16 code units
	Sim     [8]byte  // simhash64-v1 of the text there
	TServer uint64   // when HII received the anchor, unix milliseconds
}

// LeafData is the byte string the anchor's Merkle leaf hash is taken over.
func (a Anchor) LeafData() []byte {
	b := make([]byte, 0, len(anchorPrefix)+32+8+32+8+8+8)
	b = append(b, anchorPrefix...)
	b = append(b, a.DocID[:]...)
	b = binary.BigEndian.AppendUint64(b, a.Seq)
	b = append(b, a.Head[:]...)
	b = binary.BigEndian.AppendUint64(b, a.Len)
	b = append(b, a.Sim[:]...)
	return binary.BigEndian.AppendUint64(b, a.TServer)
}

// LeafHash is SHA-256(0x00 || LeafData()), the RFC 6962 leaf hash.
func (a Anchor) LeafHash() [32]byte {
	return [32]byte(rfc6962.DefaultHasher.HashLeaf(a.LeafData()))
}

// Hour is the batch the anchor belongs to.
func (a Anchor) Hour() uint64 { return a.TServer / MillisPerHour }

// ValidateLeaves reports whether leaves can form a batch: at least one, strictly
// ascending, and few enough to be counted by the log leaf.
func ValidateLeaves(leaves [][32]byte) error {
	if len(leaves) == 0 {
		return ErrEmpty
	}
	if uint64(len(leaves)) > math.MaxUint32 {
		return fmt.Errorf("anchorbatch: %d leaves is more than a batch can count", len(leaves))
	}
	for i := 1; i < len(leaves); i++ {
		switch c := bytes.Compare(leaves[i-1][:], leaves[i][:]); {
		case c == 0:
			return fmt.Errorf("%w (at %d)", ErrDuplicate, i)
		case c > 0:
			return fmt.Errorf("%w (at %d)", ErrUnsorted, i)
		}
	}
	return nil
}

// Root returns the RFC 6962 root over leaf hashes that satisfy ValidateLeaves.
func Root(leaves [][32]byte) ([32]byte, error) {
	if err := ValidateLeaves(leaves); err != nil {
		return [32]byte{}, err
	}
	return subtree(leaves), nil
}

func subtree(l [][32]byte) [32]byte {
	if len(l) == 1 {
		return l[0]
	}
	k := split(len(l))
	return node(subtree(l[:k]), subtree(l[k:]))
}

// split returns the largest power of two smaller than n, for n > 1.
func split(n int) int {
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}

func node(l, r [32]byte) [32]byte {
	var b [65]byte
	b[0] = 0x01
	copy(b[1:], l[:])
	copy(b[33:], r[:])
	return sha256.Sum256(b[:])
}

// Proof returns the RFC 6962 inclusion proof for leaves[index], ordered from the
// leaf's sibling up to the root.
func Proof(leaves [][32]byte, index int) ([][32]byte, error) {
	if err := ValidateLeaves(leaves); err != nil {
		return nil, err
	}
	if index < 0 || index >= len(leaves) {
		return nil, fmt.Errorf("anchorbatch: index %d is outside a batch of %d", index, len(leaves))
	}
	return path(leaves, index), nil
}

func path(l [][32]byte, i int) [][32]byte {
	if len(l) == 1 {
		return nil
	}
	k := split(len(l))
	if i < k {
		return append(path(l[:k], i), subtree(l[k:]))
	}
	return append(path(l[k:], i-k), subtree(l[:k]))
}

// VerifyInclusion checks that leafHash is at index in the batch of count leaves
// with the given root.
//
// Take count and root from a verified AnchorBatch leaf, and compute leafHash
// from the anchor itself (Anchor.LeafHash). A hash supplied by someone else could
// be an interior node of the tree.
func VerifyInclusion(leafHash [32]byte, index uint64, count uint32, inclusion [][32]byte, root [32]byte) error {
	p := make([][]byte, len(inclusion))
	for i := range inclusion {
		p[i] = inclusion[i][:]
	}
	if err := proof.VerifyInclusion(rfc6962.DefaultHasher, index, uint64(count), leafHash[:], p, root[:]); err != nil {
		return fmt.Errorf("anchorbatch: inclusion: %w", err)
	}
	return nil
}
