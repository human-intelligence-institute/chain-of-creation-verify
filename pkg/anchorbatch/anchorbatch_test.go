package anchorbatch

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/rand"
	"os"
	"slices"
	"testing"

	"github.com/human-intelligence-institute/chain-of-creation-verify/pkg/leaf"
	"github.com/transparency-dev/merkle/compact"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/zeebo/blake3"
)

// vectors holds reference values from an independent implementation. A mismatch is
// a bug here, never a reason to change a value in the file.
type vectors struct {
	DocID   string `json:"doc_id"`
	Anchors []struct {
		Seq     uint64 `json:"seq"`
		Head    string `json:"head"`
		Len     uint64 `json:"len"`
		Sim     string `json:"sim"`
		TServer uint64 `json:"t_server"`
		Leaf    string `json:"leaf"`
	} `json:"anchors"`
	Batches []struct {
		Leaves []string   `json:"leaves"`
		Root   string     `json:"root"`
		Proofs [][]string `json:"proofs"`
	} `json:"batches"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields() // the file holds only what this package specifies
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	if len(v.Anchors) == 0 || len(v.Batches) == 0 {
		t.Fatal("the vectors file holds no anchors or no batches")
	}
	return v
}

func hash(t *testing.T, s string) [32]byte {
	t.Helper()
	h, err := ParseHash(s)
	if err != nil {
		t.Fatalf("%q: %v", s, err)
	}
	return h
}

func hashes(t *testing.T, in []string) [][32]byte {
	t.Helper()
	var out [][32]byte
	for _, s := range in {
		out = append(out, hash(t, s))
	}
	return out
}

func vectorAnchor(t *testing.T, v vectors, i int) Anchor {
	t.Helper()
	a := v.Anchors[i]
	id, err := base64.RawURLEncoding.DecodeString(v.DocID)
	if err != nil {
		t.Fatal(err)
	}
	sim, err := hex.DecodeString(a.Sim)
	if err != nil {
		t.Fatal(err)
	}
	return Anchor{
		DocID: [32]byte(id), Seq: a.Seq, Head: hash(t, a.Head),
		Len: a.Len, Sim: [8]byte(sim), TServer: a.TServer,
	}
}

func TestGoldenAnchorLeafHashes(t *testing.T) {
	v := loadVectors(t)
	for i := range v.Anchors {
		if got := vectorAnchor(t, v, i).LeafHash(); got != hash(t, v.Anchors[i].Leaf) {
			t.Errorf("anchor %d: leaf hash %x, want %s", i, got, v.Anchors[i].Leaf)
		}
	}
}

func TestGoldenBatchRootsAndProofs(t *testing.T) {
	for _, b := range loadVectors(t).Batches {
		leaves, want := hashes(t, b.Leaves), hash(t, b.Root)
		root, err := Root(leaves)
		if err != nil || root != want {
			t.Fatalf("%d leaves: root %x, %v; want %x", len(leaves), root, err, want)
		}
		for i := range leaves {
			p, err := Proof(leaves, i)
			if err != nil || !slices.Equal(p, hashes(t, b.Proofs[i])) {
				t.Fatalf("%d leaves: proof %d differs from the vector (%v)", len(leaves), i, err)
			}
			if err := VerifyInclusion(leaves[i], uint64(i), uint32(len(leaves)), p, root); err != nil {
				t.Fatalf("%d leaves: proof %d: %v", len(leaves), i, err)
			}
		}
	}
}

// randomLeaves returns n sorted, distinct hashes.
func randomLeaves(r *rand.Rand, n int) [][32]byte {
	out := make([][32]byte, n)
	for i := range out {
		r.Read(out[i][:])
	}
	slices.SortFunc(out, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	return out
}

// Every shape of tree up to 70 leaves, against the merkle library's own root.
func TestRootAgreesWithTheMerkleLibrary(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for n := 1; n <= 70; n++ {
		leaves := randomLeaves(r, n)
		cr := (&compact.RangeFactory{Hash: rfc6962.DefaultHasher.HashChildren}).NewEmptyRange(0)
		for i := range leaves {
			if err := cr.Append(leaves[i][:], nil); err != nil {
				t.Fatal(err)
			}
		}
		want, err := cr.GetRootHash(nil)
		if err != nil {
			t.Fatal(err)
		}
		root, err := Root(leaves)
		if err != nil || !bytes.Equal(root[:], want) {
			t.Fatalf("n=%d: root %x, %v; want %x", n, root, err, want)
		}
		for i := range leaves {
			p, err := Proof(leaves, i)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyInclusion(leaves[i], uint64(i), uint32(n), p, root); err != nil {
				t.Fatalf("n=%d i=%d: %v", n, i, err)
			}
		}
	}
}

func TestVerifyInclusionRejects(t *testing.T) {
	leaves := randomLeaves(rand.New(rand.NewSource(2)), 5)
	root, _ := Root(leaves)
	p, _ := Proof(leaves, 1)
	if err := VerifyInclusion(leaves[1], 1, 5, p, root); err != nil {
		t.Fatalf("control: %v", err)
	}
	bad := slices.Clone(p)
	bad[0][0] ^= 1
	badRoot := root
	badRoot[0] ^= 1
	for name, err := range map[string]error{
		"another leaf":     VerifyInclusion(leaves[2], 1, 5, p, root),
		"another index":    VerifyInclusion(leaves[1], 0, 5, p, root),
		"index past count": VerifyInclusion(leaves[1], 5, 5, p, root),
		"another count":    VerifyInclusion(leaves[1], 1, 2, p, root),
		"empty batch":      VerifyInclusion(leaves[1], 0, 0, nil, root),
		"changed proof":    VerifyInclusion(leaves[1], 1, 5, bad, root),
		"short proof":      VerifyInclusion(leaves[1], 1, 5, p[:len(p)-1], root),
		"long proof":       VerifyInclusion(leaves[1], 1, 5, append(slices.Clone(p), root), root),
		"changed root":     VerifyInclusion(leaves[1], 1, 5, p, badRoot),
	} {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLeavesMustBeSortedDistinctAndPresent(t *testing.T) {
	a, b := [32]byte{1}, [32]byte{2}
	for _, c := range []struct {
		name   string
		leaves [][32]byte
		want   error
	}{
		{"nil", nil, ErrEmpty},
		{"empty", [][32]byte{}, ErrEmpty},
		{"unsorted", [][32]byte{b, a}, ErrUnsorted},
		{"duplicate", [][32]byte{a, a}, ErrDuplicate},
	} {
		if _, err := Root(c.leaves); !errors.Is(err, c.want) {
			t.Errorf("%s: Root gave %v, want %v", c.name, err, c.want)
		}
		if _, err := Proof(c.leaves, 0); !errors.Is(err, c.want) {
			t.Errorf("%s: Proof gave %v, want %v", c.name, err, c.want)
		}
		if _, _, err := BuildArtifact(1, c.leaves); !errors.Is(err, c.want) {
			t.Errorf("%s: BuildArtifact gave %v, want %v", c.name, err, c.want)
		}
	}
	if _, err := Proof([][32]byte{a}, 1); err == nil {
		t.Error("Proof accepted an index past the end")
	}
	if _, err := Proof([][32]byte{a}, -1); err == nil {
		t.Error("Proof accepted a negative index")
	}
}

func TestParseHash(t *testing.T) {
	good := "14790596ef18fca818a0cb90e4ea3abdca5959bed0390424d8fae5dea471d3ab"
	if _, err := ParseHash(good); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"", good[:62], good + "00", "zz" + good[2:], "14790596EF" + good[10:]} {
		if _, err := ParseHash(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

// The spec §13.6 vector. The bytes below appear in docs/verification-spec.md;
// changing one without the other is a spec break.
const (
	vecSeed     = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	vecArtifact = `{"count":3,"hour":499390,"leaves":["14790596ef18fca818a0cb90e4ea3abdca5959bed0390424d8fae5dea471d3ab",` +
		`"96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",` +
		`"b413f47d13ee2fe6c845b2ee141af81de858df4ec549a58b7970bb96645bc8d2"],` +
		`"root":"dbf374f6430ae4ce03b03081970563703334a661be0be452605837c5f30aa554"}`
	vecArtifactHash = "00ce38b393d02a1c04f9046dba8d0a812d97ef852c91d30a34e1ee939dca135f"
	vecLeaf         = "BAAAAAEAAAAAAAeevgAAAAPb83T2QwrkzgOwMIGXBWNwMzSmYb4L5FJgWDfF8wqlVADOOLOT0CocBPkEbbqNCoEtl++FLJHTCjTh7pOdyhNfAAABopWzhWB5tVYuj+ZU+UB4sRLoqYunkB+FOuaVvtfg45ELrQSWZKqdDknlluYrcb6zKn+PqLeHdMEVitQP+G7PLbXhXoPjwyoqbcXDid0XBkA1YbN0pHv42Mq3+clUEfuEhagHowY="
)

func vectorBatch(t *testing.T) (*leaf.AnchorBatch, [][32]byte, [][32]byte) {
	t.Helper()
	leaves := hashes(t, []string{
		"14790596ef18fca818a0cb90e4ea3abdca5959bed0390424d8fae5dea471d3ab", // the first vector anchor
		"96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
		"b413f47d13ee2fe6c845b2ee141af81de858df4ec549a58b7970bb96645bc8d2",
	})
	raw, root, err := BuildArtifact(499390, leaves)
	if err != nil {
		t.Fatal(err)
	}
	b := &leaf.AnchorBatch{
		SchemaVersion: 1, Hour: 499390, Count: 3, MerkleRoot: root,
		ArtifactHash: leaf.Hash(blake3.Sum256(raw)), IssuedAt: 1797807900000,
	}
	seed, _ := hex.DecodeString(vecSeed)
	b.Sign(ed25519.NewKeyFromSeed(seed))
	return b, leaves, [][32]byte{b.IssuerPubKey}
}

func TestGoldenBatchVector(t *testing.T) {
	b, leaves, _ := vectorBatch(t)
	raw, _, err := BuildArtifact(499390, leaves)
	if err != nil || string(raw) != vecArtifact {
		t.Fatalf("artifact = %s, %v\nspec says   %s", raw, err, vecArtifact)
	}
	if got := hex.EncodeToString(b.ArtifactHash[:]); got != vecArtifactHash {
		t.Errorf("artifact hash = %s, spec says %s", got, vecArtifactHash)
	}
	if got := base64.StdEncoding.EncodeToString(b.Marshal()); got != vecLeaf {
		t.Errorf("leaf = %s\nspec says %s", got, vecLeaf)
	}
}

func TestVerifyArtifact(t *testing.T) {
	b, leaves, _ := vectorBatch(t)
	raw, _, _ := BuildArtifact(b.Hour, leaves)
	got, err := VerifyArtifact(raw, b)
	if err != nil || !slices.Equal(got, leaves) {
		t.Fatalf("got %x, %v", got, err)
	}
	otherHash := *b
	otherHash.ArtifactHash[0] ^= 1
	if _, err := VerifyArtifact(raw, &otherHash); err == nil {
		t.Error("accepted an artifact that does not match ArtifactHash")
	}

	// From here the hash always matches, so only the content checks can object.
	reject := func(name string, raw []byte, change func(*leaf.AnchorBatch)) {
		t.Helper()
		c := *b
		c.ArtifactHash = leaf.Hash(blake3.Sum256(raw))
		if change != nil {
			change(&c)
		}
		if _, err := VerifyArtifact(raw, &c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	reject("another hour", raw, func(c *leaf.AnchorBatch) { c.Hour++ })
	reject("another count", raw, func(c *leaf.AnchorBatch) { c.Count++ })
	reject("another root", raw, func(c *leaf.AnchorBatch) { c.MerkleRoot[0] ^= 1 })
	reject("trailing newline", append(bytes.Clone(raw), '\n'), nil)
	reject("not JSON", []byte("nope"), nil)
	reject("extra field", bytes.Replace(raw, []byte(`{"count"`), []byte(`{"doc":"x","count"`), 1), nil)
	reject("wrong stated root", bytes.Replace(raw, []byte(`"root":"`), []byte(`"root":"00`), 1), nil)
	reject("uppercase leaf", bytes.Replace(raw, []byte("14790596ef"), []byte("14790596EF"), 1), nil)
	fewer, _, _ := BuildArtifact(b.Hour, leaves[:2])
	reject("a leaf missing", fewer, nil)
}

func TestVerifyAnchor(t *testing.T) {
	a := vectorAnchor(t, loadVectors(t), 0)
	b, leaves, roots := vectorBatch(t)
	p, _ := Proof(leaves, 0)
	if err := VerifyAnchor(a, 0, p, b, roots); err != nil {
		t.Fatalf("control: %v", err)
	}

	seed, _ := hex.DecodeString(vecSeed)
	resign := func(change func(*leaf.AnchorBatch)) *leaf.AnchorBatch {
		c := *b
		change(&c)
		c.Sign(ed25519.NewKeyFromSeed(seed))
		return &c
	}
	unsigned := *b
	unsigned.IssuedAt++
	later := a
	later.TServer += MillisPerHour
	longer := a
	longer.Len++
	for name, err := range map[string]error{
		"no pinned root":      VerifyAnchor(a, 0, p, b, nil),
		"another root pinned": VerifyAnchor(a, 0, p, b, [][32]byte{{9}}),
		"bad signature":       VerifyAnchor(a, 0, p, &unsigned, roots),
		"unknown schema":      VerifyAnchor(a, 0, p, resign(func(c *leaf.AnchorBatch) { c.SchemaVersion = 2 }), roots),
		"zero count":          VerifyAnchor(a, 0, p, resign(func(c *leaf.AnchorBatch) { c.Count = 0 }), roots),
		"changed anchor":      VerifyAnchor(longer, 0, p, b, roots),
		"wrong index":         VerifyAnchor(a, 1, p, b, roots),
	} {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// An anchor genuinely in the tree, but received in another hour than the batch
	// claims: everything except the hour checks out.
	one := [][32]byte{later.LeafHash()}
	root, _ := Root(one)
	wrongHour := resign(func(c *leaf.AnchorBatch) { c.Count, c.MerkleRoot = 1, root })
	if err := VerifyAnchor(later, 0, nil, wrongHour, roots); err == nil {
		t.Error("accepted an anchor from another hour")
	}
}

// The published page is generated from the spec, so the vectors in it must be the
// ones tested here.
func TestGoldenVectorsAreTheOnesInTheSpec(t *testing.T) {
	spec, err := os.ReadFile("../../docs/verification-spec.md")
	if err != nil {
		t.Fatal(err)
	}
	a := vectorAnchor(t, loadVectors(t), 0)
	lh := a.LeafHash()
	for _, want := range []string{
		vecArtifact, vecArtifactHash, vecLeaf,
		hex.EncodeToString(a.DocID[:]), hex.EncodeToString(a.Head[:]), hex.EncodeToString(lh[:]),
	} {
		if !bytes.Contains(spec, []byte(want)) {
			t.Errorf("docs/verification-spec.md does not contain %s", want)
		}
	}
	if n := len(a.LeafData()); n != 110 {
		t.Errorf("leaf data is %d bytes, the spec says 110", n)
	}
}
