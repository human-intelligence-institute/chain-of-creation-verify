package leaf

import "crypto/ed25519"

// domainAnchorBatch separates anchor-batch signatures from every other use of
// the identity-root key.
const domainAnchorBatch = "coc-anchor-batch-v1"

// AnchorBatchSchemaV1 is the only AnchorBatch.SchemaVersion defined so far.
const AnchorBatchSchemaV1 = 1

// AnchorBatch commits the log to one hour's document anchors: the RFC 6962 root
// over their leaf hashes, and the hash of the published artifact listing them.
//
// HII signs it with the identity-root key, as it does a StatusAnchor, so it
// introduces no new trust anchor. The artifact carries no signature of its own;
// its authenticity is transitive from this leaf.
//
// Hour and IssuedAt are HII's own statements about time. Only a checkpoint
// cosigned by an independent witness gives a time that does not depend on HII.
// See docs/verification-spec.md §13.
type AnchorBatch struct {
	SchemaVersion   uint32
	Hour            uint64   // floor(unix milliseconds / 3600000) of the anchors
	Count           uint32   // number of anchors in the batch; never zero
	MerkleRoot      [32]byte // RFC 6962 (SHA-256) root over the sorted anchor leaf hashes
	ArtifactHash    Hash     // BLAKE3-256 over the artifact bytes as published
	IssuedAt        uint64   // unix milliseconds
	IssuerPubKey    [32]byte // HII identity-root public key
	IssuerSignature [64]byte
}

// body writes the fields shared by the signing payload and the marshaled leaf.
func (b *AnchorBatch) body(e *encoder) {
	e.u32(b.SchemaVersion)
	e.u64(b.Hour)
	e.u32(b.Count)
	e.fixed(b.MerkleRoot[:])
	e.fixed(b.ArtifactHash[:])
	e.u64(b.IssuedAt)
	e.fixed(b.IssuerPubKey[:])
}

// signingPayload is the deterministic byte string covered by IssuerSignature:
// every field except the signature, behind the domain string.
func (b *AnchorBatch) signingPayload() []byte {
	e := &encoder{}
	e.str(domainAnchorBatch)
	b.body(e)
	return e.buf
}

// Sign sets IssuerPubKey and IssuerSignature from the HII identity-root key.
func (b *AnchorBatch) Sign(issuer ed25519.PrivateKey) {
	copy(b.IssuerPubKey[:], issuer.Public().(ed25519.PublicKey))
	copy(b.IssuerSignature[:], ed25519.Sign(issuer, b.signingPayload()))
}

// Verify reports whether IssuerSignature is valid by IssuerPubKey. It does NOT
// establish that IssuerPubKey is a trusted identity root; the caller must check
// that against its pinned set.
func (b *AnchorBatch) Verify() bool {
	return ed25519.Verify(b.IssuerPubKey[:], b.signingPayload(), b.IssuerSignature[:])
}

func (b *AnchorBatch) Marshal() []byte {
	e := &encoder{}
	e.u8(uint8(KindAnchorBatch))
	b.body(e)
	e.fixed(b.IssuerSignature[:])
	return e.buf
}

func (b *AnchorBatch) LeafHash() Hash { return hashBytes(b.Marshal()) }

// UnmarshalAnchorBatch decodes leaf bytes produced by AnchorBatch.Marshal.
func UnmarshalAnchorBatch(buf []byte) (*AnchorBatch, error) {
	d := &decoder{buf: buf}
	kind, err := d.u8()
	if err != nil {
		return nil, err
	}
	if LeafKind(kind) != KindAnchorBatch {
		return nil, errWrongKind
	}
	b := &AnchorBatch{}
	if b.SchemaVersion, err = d.u32(); err != nil {
		return nil, err
	}
	if b.Hour, err = d.u64(); err != nil {
		return nil, err
	}
	if b.Count, err = d.u32(); err != nil {
		return nil, err
	}
	if err := d.into(b.MerkleRoot[:]); err != nil {
		return nil, err
	}
	if err := d.into(b.ArtifactHash[:]); err != nil {
		return nil, err
	}
	if b.IssuedAt, err = d.u64(); err != nil {
		return nil, err
	}
	if err := d.into(b.IssuerPubKey[:]); err != nil {
		return nil, err
	}
	if err := d.into(b.IssuerSignature[:]); err != nil {
		return nil, err
	}
	if err := d.finish(); err != nil {
		return nil, err
	}
	return b, nil
}

// into fills dst with the next len(dst) bytes.
func (d *decoder) into(dst []byte) error {
	b, err := d.fixed(len(dst))
	if err != nil {
		return err
	}
	copy(dst, b)
	return nil
}
