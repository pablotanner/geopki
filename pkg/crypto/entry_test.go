package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"testing"
)

func TestEntryRoundTrip(t *testing.T) {
	hash := sha256.Sum256([]byte("certificate"))
	for _, certificateType := range []string{"", "wifi", "payment"} {
		entry := NewEntry(certificateType, hash)
		if len(entry) != 1+len(certificateType)+32 {
			t.Fatalf("%q: entry has %d bytes", certificateType, len(entry))
		}
		gotType, gotHash, err := ParseEntry(entry)
		if err != nil || gotType != certificateType || gotHash != hash {
			t.Fatalf("%q: parsed (%q, %x, %v)", certificateType, gotType, gotHash, err)
		}
	}
}

func TestParseEntryRejectsWrongLengths(t *testing.T) {
	hash := sha256.Sum256([]byte("certificate"))
	entry := NewEntry("wifi", hash)
	for _, bad := range [][]byte{nil, entry[:len(entry)-1], append(entry, 0), {4, 'w', 'i'}} {
		if _, _, err := ParseEntry(bad); err == nil {
			t.Fatalf("accepted %x", bad)
		}
	}
}

func TestCertificateEntriesFollowItsExtensions(t *testing.T) {
	cert, err := UnmarshalGeoCertificate([]byte(`{"certificate_id":"c","domain":"d.example",
		"extensions":{"wifi":{},"payment":{}}}`))
	if err != nil {
		t.Fatal(err)
	}
	entries := cert.Entries()
	if len(entries) != 2 {
		t.Fatalf("%d entries", len(entries))
	}
	// sorted by type, both for the same certificate hash
	for i, want := range []string{"payment", "wifi"} {
		gotType, gotHash, _ := ParseEntry(entries[i])
		if gotType != want || gotHash != cert.Hash() {
			t.Fatalf("entry %d: (%q, %x)", i, gotType, gotHash)
		}
	}

	plain, _ := UnmarshalGeoCertificate([]byte(`{"certificate_id":"p","domain":"d.example"}`))
	if gotType, _, _ := ParseEntry(plain.Entries()[0]); len(plain.Entries()) != 1 || gotType != "" {
		t.Fatalf("a certificate without extensions should have one entry with the empty type")
	}
}

func TestNodeHashCoversEntryTypes(t *testing.T) {
	hash := sha256.Sum256([]byte("certificate"))
	node := func(entry []byte) SHA256Hash {
		return NewNode(0, 0, 0, 0, nil, nil, nil, nil, [][]byte{entry}).Hash()
	}
	if node(NewEntry("wifi", hash)) == node(NewEntry("shop", hash)) {
		t.Fatal("relabelling an entry must change the node hash")
	}
	// entry order doesn't matter
	a, b := NewEntry("wifi", hash), NewEntry("payment", hash)
	h1 := NewNode(0, 0, 0, 0, nil, nil, nil, nil, [][]byte{a, b}).Hash()
	h2 := NewNode(0, 0, 0, 0, nil, nil, nil, nil, [][]byte{b, a}).Hash()
	if h1 != h2 {
		t.Fatal("node hash depends on entry order")
	}
}

// map version 2 signs the SHA-256 of the map head; version 1 signed the raw
// bytes, of which ECDSA on P-256 only used the first 32 (the root hash)
func TestMapHeadSignatureCoversEveryField(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed := func() *SignedMapHead {
		smh := &SignedMapHead{MapHead: MapHead{
			Version: MapHeadVersion, RootHash: sha256.Sum256([]byte("root")), Timestamp: 1000,
			CoveredCTLogServers: []CTLogServer{{LogId: []byte("log"), SignedTreeHead: []byte("sth")}},
		}}
		if err := smh.Sign(key); err != nil {
			t.Fatal(err)
		}
		return smh
	}
	if !signed().Verify(&key.PublicKey) {
		t.Fatal("a fresh signature doesn't verify")
	}
	for name, change := range map[string]func(*SignedMapHead){
		"root hash": func(s *SignedMapHead) { s.RootHash[0] ^= 1 },
		"timestamp": func(s *SignedMapHead) { s.Timestamp++ },
		"version":   func(s *SignedMapHead) { s.Version++ },
		"ct log":    func(s *SignedMapHead) { s.CoveredCTLogServers[0].SignedTreeHead[0] ^= 1 },
	} {
		smh := signed()
		change(smh)
		if smh.Verify(&key.PublicKey) {
			t.Fatalf("changed %s still verifies", name)
		}
	}

	// a map head of another version is refused even if correctly signed
	other := &SignedMapHead{MapHead: MapHead{Version: 1, RootHash: sha256.Sum256([]byte("root"))}}
	if err := other.Sign(key); err != nil {
		t.Fatal(err)
	}
	if other.Verify(&key.PublicKey) {
		t.Fatal("a map head of version 1 verifies")
	}

	// the consistency head's timestamp and size are covered too
	sch := &SignedConsistencyHead{ConsistencyHead: ConsistencyHead{RootHash: sha256.Sum256([]byte("log")), Timestamp: 5, Size: 7}}
	if err := sch.Sign(key); err != nil {
		t.Fatal(err)
	}
	sch.Size++
	if sch.Verify(&key.PublicKey) {
		t.Fatal("changed consistency head size still verifies")
	}
}
