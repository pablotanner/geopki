package crypto

import (
	"fmt"
	"sort"
)

// An entry lists a certificate in an SMT node under one of its types (map
// version 2): len(type) | type | SHA-256(certificate). A certificate gets one
// entry per extension it carries, so a client asking for any of its types
// finds it; a certificate without extensions gets one entry with the empty
// type. The node hash covers the entries, so a client can verify that it got
// every entry of a queried area and know each one's type, and the server only
// needs to send the certificates of the types a client asks for. The length
// prefix and the fixed-size hash keep a concatenation of entries unambiguous.
func NewEntry(certificateType string, hash SHA256Hash) []byte {
	entry := make([]byte, 0, 1+len(certificateType)+len(hash))
	entry = append(entry, byte(len(certificateType)))
	entry = append(entry, certificateType...)
	return append(entry, hash[:]...)
}

// splits an entry into its type and certificate hash
func ParseEntry(entry []byte) (string, SHA256Hash, error) {
	if len(entry) == 0 {
		return "", SHA256Hash{}, fmt.Errorf("empty entry")
	}
	n := int(entry[0])
	if len(entry) != 1+n+len(SHA256Hash{}) {
		return "", SHA256Hash{}, fmt.Errorf("invalid entry length %d", len(entry))
	}
	return string(entry[1 : 1+n]), BytesToHash(entry[1+n:]), nil
}

// the types of a certificate: the names of its extensions, sorted, or the empty
// type if it has none
func (cert *GeoCertificate) Types() []string {
	if len(cert.Extensions) == 0 {
		return []string{""}
	}
	types := make([]string, 0, len(cert.Extensions))
	for name := range cert.Extensions {
		types = append(types, name)
	}
	sort.Strings(types)
	return types
}

// the certificate's entries, one per type. Derived from the certificate alone,
// so anyone holding it can check where the map server listed it
func (cert *GeoCertificate) Entries() [][]byte {
	hash := cert.Hash()
	types := cert.Types()
	entries := make([][]byte, len(types))
	for i, t := range types {
		entries[i] = NewEntry(t, hash)
	}
	return entries
}
