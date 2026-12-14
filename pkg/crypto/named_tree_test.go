package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"geopki/pkg/comm"

	"google.golang.org/protobuf/proto"
)

// the tree computed level by level without any shortcut, to check NamedTree
func naiveNamedRoot(leaves []NamedLeaf, depth int) SHA256Hash {
	if len(leaves) == 0 {
		return NAMED_EMPTY_HASHES[depth]
	}
	if depth == NamedTreeDepth {
		return NamedLeafHash(leaves[0].Key, leaves[0].RecordHashes)
	}
	var left, right []NamedLeaf
	for _, leaf := range leaves {
		if keyBit(leaf.Key, depth) == 0 {
			left = append(left, leaf)
		} else {
			right = append(right, leaf)
		}
	}
	return namedInnerHash(naiveNamedRoot(left, depth+1), naiveNamedRoot(right, depth+1))
}

func recordHash(s string) SHA256Hash {
	return sha256.Sum256([]byte(s))
}

func randomLeaves(n int) []NamedLeaf {
	leaves := make([]NamedLeaf, n)
	for i := range leaves {
		leaves[i] = NamedLeaf{
			Key:          NamedKey("realm", fmt.Sprintf("uni-%d.example", i)),
			RecordHashes: []SHA256Hash{recordHash(fmt.Sprintf("record %d", i))},
		}
		if i%3 == 0 {
			// a name with records in two federations
			leaves[i].RecordHashes = append(leaves[i].RecordHashes, recordHash(fmt.Sprintf("record %d b", i)))
		}
	}
	return leaves
}

// keys that share long prefixes, so proofs part deep in the tree
func adjacentLeaves() []NamedLeaf {
	var base SHA256Hash
	base[0] = 0xa5
	keys := []SHA256Hash{base, base, base, base}
	keys[1][31] ^= 0x01 // differs in the last bit
	keys[2][31] ^= 0x02
	keys[3][16] ^= 0x80 // differs at bit 128
	leaves := make([]NamedLeaf, len(keys))
	for i, key := range keys {
		leaves[i] = NamedLeaf{Key: key, RecordHashes: []SHA256Hash{recordHash(fmt.Sprint(i))}}
	}
	return leaves
}

func TestNamedTreeRootMatchesNaive(t *testing.T) {
	for _, leaves := range [][]NamedLeaf{nil, randomLeaves(1), randomLeaves(2), randomLeaves(50), adjacentLeaves()} {
		tree, err := NewNamedTree(leaves)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := tree.Root(), naiveNamedRoot(leaves, 0); got != want {
			t.Errorf("%d leaves: root %x, naive %x", len(leaves), got, want)
		}
	}
	empty, _ := NewNamedTree(nil)
	if empty.Root() != NAMED_EMPTY_HASHES[0] {
		t.Errorf("empty tree has root %x", empty.Root())
	}
}

func TestNamedTreeProofs(t *testing.T) {
	for _, leaves := range [][]NamedLeaf{nil, randomLeaves(1), randomLeaves(2), randomLeaves(200), adjacentLeaves()} {
		tree, err := NewNamedTree(leaves)
		if err != nil {
			t.Fatal(err)
		}
		root := tree.Root()

		for _, leaf := range leaves {
			proof := tree.Prove(leaf.Key)
			if got, err := proof.RootFor(leaf.Key, leaf.RecordHashes); err != nil || got != root {
				t.Fatalf("inclusion proof for %x fails: %v", leaf.Key, err)
			}
			// the records in another order are the same leaf
			reversed := append([]SHA256Hash(nil), leaf.RecordHashes...)
			for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
				reversed[i], reversed[j] = reversed[j], reversed[i]
			}
			if got, _ := proof.RootFor(leaf.Key, reversed); got != root {
				t.Fatalf("record order changes the leaf of %x", leaf.Key)
			}
			// withholding a record, claiming absence, or adding one: all fail
			if len(leaf.RecordHashes) > 1 {
				if got, _ := proof.RootFor(leaf.Key, leaf.RecordHashes[1:]); got == root {
					t.Fatalf("proof accepts a withheld record at %x", leaf.Key)
				}
			}
			if got, _ := proof.RootFor(leaf.Key, nil); got == root {
				t.Fatalf("proof of %x also proves absence", leaf.Key)
			}
			if got, _ := proof.RootFor(leaf.Key, append(leaf.RecordHashes, recordHash("forged"))); got == root {
				t.Fatalf("proof accepts a forged record at %x", leaf.Key)
			}
		}

		// absent names, including ones next to present keys
		absent := []SHA256Hash{NamedKey("realm", "absent.example"), NamedKey("other-type", "uni-1.example")}
		if len(leaves) > 0 {
			near := leaves[0].Key
			near[31] ^= 0x04
			absent = append(absent, near)
		}
		for _, key := range absent {
			proof := tree.Prove(key)
			if got, err := proof.RootFor(key, nil); err != nil || got != root {
				t.Fatalf("absence proof for %x fails: %v", key, err)
			}
			if got, _ := proof.RootFor(key, []SHA256Hash{recordHash("forged")}); got == root {
				t.Fatalf("absence proof for %x accepts a forged record", key)
			}
		}
	}
}

func TestNamedProofSize(t *testing.T) {
	tree, _ := NewNamedTree(randomLeaves(10000))
	key := NamedKey("realm", "uni-42.example")
	proof := tree.Prove(key)
	// about log2(10000) = 13 non-empty siblings
	if n := len(proof.Siblings); n < 8 || n > 25 {
		t.Errorf("proof in a tree of 10000 names has %d siblings", n)
	}
}

func TestNamedProofRejectsMalformed(t *testing.T) {
	leaves := randomLeaves(20)
	tree, _ := NewNamedTree(leaves)
	proof := tree.Prove(leaves[0].Key)

	short := *proof
	short.Siblings = short.Siblings[1:]
	if _, err := short.RootFor(leaves[0].Key, leaves[0].RecordHashes); err == nil {
		t.Error("a proof with a missing sibling is accepted")
	}

	tampered := *proof
	tampered.Siblings = append([]SHA256Hash(nil), proof.Siblings...)
	tampered.Siblings[0][0] ^= 1
	if got, _ := tampered.RootFor(leaves[0].Key, leaves[0].RecordHashes); got == tree.Root() {
		t.Error("a tampered sibling still leads to the root")
	}

	if _, err := proof.RootFor(leaves[0].Key, []SHA256Hash{recordHash("x"), recordHash("x")}); err == nil {
		t.Error("a record listed twice is accepted")
	}
}

func TestNewNamedTreeRejects(t *testing.T) {
	key := NamedKey("realm", "a.example")
	cases := map[string][]NamedLeaf{
		"key twice":    {{key, []SHA256Hash{recordHash("1")}}, {key, []SHA256Hash{recordHash("2")}}},
		"no records":   {{key, nil}},
		"record twice": {{key, []SHA256Hash{recordHash("1"), recordHash("1")}}},
	}
	for name, leaves := range cases {
		if _, err := NewNamedTree(leaves); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestNamedKeyIsLengthPrefixed(t *testing.T) {
	if NamedKey("ab", "c") == NamedKey("a", "bc") {
		t.Error("type and name are ambiguous")
	}
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func signedRecord(t *testing.T, authority *ecdsa.PrivateKey, name, payload string) *NamedRecord {
	record := &NamedRecord{
		Version:       NamedRecordVersion,
		Type:          "realm",
		Name:          name,
		Authority:     "switch",
		NotValidAfter: "2030-01-01T00:00:00Z",
		Payload:       json.RawMessage(payload),
	}
	if err := record.Sign(authority); err != nil {
		t.Fatal(err)
	}
	return record
}

func TestNamedRecordSignature(t *testing.T) {
	authority := newKey(t)
	record := signedRecord(t, authority, "ethz.ch", `{ "federation": "eduroam" }`)

	parsed, err := UnmarshalNamedRecord(record.Marshaled)
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.CheckStructure(); err != nil {
		t.Fatal(err)
	}
	if string(parsed.Payload) != `{"federation":"eduroam"}` {
		t.Errorf("payload not compacted: %s", parsed.Payload)
	}
	if !parsed.VerifySignature(&authority.PublicKey) {
		t.Fatal("signature doesn't verify")
	}
	if parsed.VerifySignature(&newKey(t).PublicKey) {
		t.Error("signature verifies with another key")
	}
	if parsed.Hash() != sha256.Sum256(record.Marshaled) {
		t.Error("hash isn't over the submitted bytes")
	}

	// changing any signed field breaks the signature
	for field, change := range map[string]func(r *NamedRecord){
		"name":      func(r *NamedRecord) { r.Name = "evil.ch" },
		"type":      func(r *NamedRecord) { r.Type = "realms" },
		"authority": func(r *NamedRecord) { r.Authority = "other" },
		"expiry":    func(r *NamedRecord) { r.NotValidAfter = "2040-01-01T00:00:00Z" },
		"payload":   func(r *NamedRecord) { r.Payload = json.RawMessage(`{"federation":"govroam"}`) },
	} {
		changed := *parsed
		change(&changed)
		if changed.VerifySignature(&authority.PublicKey) {
			t.Errorf("signature still verifies after changing the %s", field)
		}
	}

	if !parsed.ValidAt(time.Date(2029, 1, 1, 0, 0, 0, 0, time.UTC)) || parsed.ValidAt(time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Error("validity period is wrong")
	}
}

func TestUnmarshalNamedRecordRejects(t *testing.T) {
	valid := `"version":1,"type":"realm","name":"ethz.ch","authority":"switch","not_valid_after":"2030-01-01T00:00:00Z","payload":{},"signature":"AA=="`
	cases := map[string]string{
		"unknown field": `{` + valid + `,"extra":1}`,
		"duplicate key": `{` + valid + `,"name":"evil.ch"}`,
		"miscased key":  `{` + valid + `,"Name":"evil.ch"}`,
		"trailing data": `{` + valid + `} {}`,
	}
	for name, raw := range cases {
		if _, err := UnmarshalNamedRecord([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	structural := map[string]string{
		"wrong version":    strings.Replace(valid, `"version":1`, `"version":2`, 1),
		"no name":          strings.Replace(valid, `"name":"ethz.ch"`, `"name":""`, 1),
		"no authority":     strings.Replace(valid, `"authority":"switch"`, `"authority":""`, 1),
		"bad expiry":       strings.Replace(valid, `2030-01-01T00:00:00Z`, `soon`, 1),
		"no signature":     strings.Replace(valid, `"signature":"AA=="`, `"signature":""`, 1),
		"starts after end": valid + `,"not_valid_before":"2031-01-01T00:00:00Z"`,
	}
	for name, body := range structural {
		record, err := UnmarshalNamedRecord([]byte(`{` + body + `}`))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := record.CheckStructure(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// a map server's answer for name, from a tree over records
func namedResponse(t *testing.T, mapKey *ecdsa.PrivateKey, records []*NamedRecord, name string, version uint32) *comm.NamedResponse {
	byKey := map[SHA256Hash]*NamedLeaf{}
	var raw [][]byte
	for _, record := range records {
		leaf, ok := byKey[record.Key()]
		if !ok {
			leaf = &NamedLeaf{Key: record.Key()}
			byKey[record.Key()] = leaf
		}
		leaf.RecordHashes = append(leaf.RecordHashes, record.Hash())
		if record.Name == name {
			raw = append(raw, record.Marshaled)
		}
	}
	var leaves []NamedLeaf
	for _, leaf := range byKey {
		leaves = append(leaves, *leaf)
	}
	tree, err := NewNamedTree(leaves)
	if err != nil {
		t.Fatal(err)
	}

	smh := &SignedMapHead{MapHead: MapHead{Version: version, RootHash: DEFAULT_HASH, NamedRootHash: tree.Root(), Timestamp: 1}}
	if err := smh.Sign(mapKey); err != nil {
		t.Fatal(err)
	}
	return &comm.NamedResponse{
		SignedMapHead: smh.Proto(),
		Records:       raw,
		Proof:         tree.Prove(NamedKey("realm", name)).Proto(),
	}
}

func TestVerifyNamedResponse(t *testing.T) {
	mapKey, authority := newKey(t), newKey(t)
	records := []*NamedRecord{
		signedRecord(t, authority, "ethz.ch", `{"federation":"eduroam"}`),
		signedRecord(t, authority, "ethz.ch", `{"federation":"govroam"}`),
		signedRecord(t, authority, "uzh.ch", `{"federation":"eduroam"}`),
	}

	response := namedResponse(t, mapKey, records, "ethz.ch", MapHeadVersion)
	got, smh, err := VerifyNamedResponse(response, "realm", "ethz.ch", &mapKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || smh.Version != MapHeadVersion {
		t.Fatalf("got %d records, version %d", len(got), smh.Version)
	}

	// survives serialization
	parsed := new(comm.NamedResponse)
	if bytes, err := proto.Marshal(response); err != nil {
		t.Fatal(err)
	} else if err := proto.Unmarshal(bytes, parsed); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyNamedResponse(parsed, "realm", "ethz.ch", &mapKey.PublicKey); err != nil {
		t.Fatalf("after serialization: %v", err)
	}

	absent := namedResponse(t, mapKey, records, "absent.ch", MapHeadVersion)
	if got, _, err := VerifyNamedResponse(absent, "realm", "absent.ch", &mapKey.PublicKey); err != nil || len(got) != 0 {
		t.Fatalf("absence: %d records, %v", len(got), err)
	}

	failures := map[string]func() (*comm.NamedResponse, string, *ecdsa.PublicKey){
		"withheld record": func() (*comm.NamedResponse, string, *ecdsa.PublicKey) {
			r := namedResponse(t, mapKey, records, "ethz.ch", MapHeadVersion)
			r.Records = r.Records[:1]
			return r, "ethz.ch", &mapKey.PublicKey
		},
		"withheld all (false absence)": func() (*comm.NamedResponse, string, *ecdsa.PublicKey) {
			r := namedResponse(t, mapKey, records, "ethz.ch", MapHeadVersion)
			r.Records = nil
			return r, "ethz.ch", &mapKey.PublicKey
		},
		"record of another name": func() (*comm.NamedResponse, string, *ecdsa.PublicKey) {
			r := namedResponse(t, mapKey, records, "ethz.ch", MapHeadVersion)
			r.Records = append(r.Records, records[2].Marshaled)
			return r, "ethz.ch", &mapKey.PublicKey
		},
		"forged record": func() (*comm.NamedResponse, string, *ecdsa.PublicKey) {
			r := namedResponse(t, mapKey, records, "ethz.ch", MapHeadVersion)
			r.Records[0] = signedRecord(t, newKey(t), "ethz.ch", `{"federation":"eduroam"}`).Marshaled
			return r, "ethz.ch", &mapKey.PublicKey
		},
		"proof for another name": func() (*comm.NamedResponse, string, *ecdsa.PublicKey) {
			return namedResponse(t, mapKey, records, "ethz.ch", MapHeadVersion), "uzh.ch", &mapKey.PublicKey
		},
		"other map key": func() (*comm.NamedResponse, string, *ecdsa.PublicKey) {
			return namedResponse(t, mapKey, records, "ethz.ch", MapHeadVersion), "ethz.ch", &newKey(t).PublicKey
		},
		"version 2 head": func() (*comm.NamedResponse, string, *ecdsa.PublicKey) {
			return namedResponse(t, mapKey, records, "ethz.ch", 2), "ethz.ch", &mapKey.PublicKey
		},
		"no proof": func() (*comm.NamedResponse, string, *ecdsa.PublicKey) {
			r := namedResponse(t, mapKey, records, "ethz.ch", MapHeadVersion)
			r.Proof = nil
			return r, "ethz.ch", &mapKey.PublicKey
		},
	}
	for name, makeCase := range failures {
		response, queried, key := makeCase()
		if _, _, err := VerifyNamedResponse(response, "realm", queried, key); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// the named root is signed from version 3 on; a version 2 head still verifies
// over its own bytes, for the server's upgrade
func TestMapHeadSignsNamedRoot(t *testing.T) {
	key := newKey(t)
	smh := &SignedMapHead{MapHead: MapHead{Version: MapHeadVersion, RootHash: DEFAULT_HASH, NamedRootHash: NAMED_EMPTY_HASHES[0], Timestamp: 7}}
	if err := smh.Sign(key); err != nil {
		t.Fatal(err)
	}
	if !smh.Verify(&key.PublicKey) {
		t.Fatal("version 3 head doesn't verify")
	}
	roundTrip := NewSMHFromCommSMH(smh.Proto())
	if roundTrip.NamedRootHash != smh.NamedRootHash || !roundTrip.Verify(&key.PublicKey) {
		t.Fatal("named root lost in serialization")
	}
	changed := *smh
	changed.NamedRootHash[0] ^= 1
	if changed.Verify(&key.PublicKey) {
		t.Fatal("the named root isn't signed")
	}

	old := &SignedMapHead{MapHead: MapHead{Version: 2, RootHash: DEFAULT_HASH, Timestamp: 7}}
	if err := old.Sign(key); err != nil {
		t.Fatal(err)
	}
	if old.Verify(&key.PublicKey) || !old.VerifySignature(&key.PublicKey) {
		t.Fatal("version 2 head: Verify must refuse it, VerifySignature accept it")
	}
	if NewSMHFromCommSMH(old.Proto()).Proto().NamedRootHash != nil {
		t.Fatal("version 2 head serialized with a named root")
	}
}
