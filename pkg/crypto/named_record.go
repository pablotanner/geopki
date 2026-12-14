package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// NamedRecordVersion is the version of the named record format below.
const NamedRecordVersion = 1

// A NamedRecord is what the named tree stores: a statement about a name, of
// some type, made by a registration authority. The map server only accepts a
// record from an authority accredited for its type (see pkg/named) and keeps
// the bytes it was submitted with, like a GeoCertificate's.
//
// What the record says is in Payload, whose format belongs to the type (e.g.
// the "realm" type in pkg/extension/wifi). Everything else here is common to
// all types, so the core can check signatures and expiry without knowing them.
//
//	{"version":1,"type":"realm","name":"ethz.ch","authority":"switch",
//	 "not_valid_after":"2027-12-31T00:00:00Z","payload":{...},"signature":"MEUC..."}
type NamedRecord struct {
	Version int `json:"version"`

	// the type, which says how to read the payload and who may register it
	Type string `json:"type"`
	// the name the record is about, e.g. a realm; looked up exactly as written
	Name string `json:"name"`
	// the id of the registration authority that signed the record
	Authority string `json:"authority"`

	// RFC 3339; not_valid_before is optional
	NotValidBefore string `json:"not_valid_before,omitempty"`
	NotValidAfter  string `json:"not_valid_after"`

	// the statement, in the type's format, exactly as it was signed
	Payload json.RawMessage `json:"payload"`

	// base64 ECDSA (P-256, SHA-256, ASN.1 DER) over TBSBytes, by the authority
	Signature string `json:"signature"`

	// the record as submitted
	Marshaled []byte `json:"-"`
}

// UnmarshalNamedRecord parses a record and keeps its bytes as they are. It
// rejects unknown fields, duplicate keys and trailing data, so every reader
// sees the same record.
func UnmarshalNamedRecord(raw []byte) (*NamedRecord, error) {
	if err := CheckKeys(raw); err != nil {
		return nil, err
	}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	record := new(NamedRecord)
	if err := decoder.Decode(record); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing data after the record")
	}

	record.Marshaled = append([]byte(nil), raw...)
	return record, nil
}

// CheckStructure checks the fields every record needs, independent of its type.
func (record *NamedRecord) CheckStructure() error {
	if record.Version != NamedRecordVersion {
		return fmt.Errorf("unsupported version %d, expected %d", record.Version, NamedRecordVersion)
	}
	// NamedKey stores the type's length in one byte
	if record.Type == "" || len(record.Type) > 255 {
		return fmt.Errorf("type must have 1 to 255 bytes")
	}
	if record.Name == "" || len(record.Name) > 255 {
		return fmt.Errorf("name must have 1 to 255 bytes")
	}
	if record.Authority == "" {
		return fmt.Errorf("authority is missing")
	}
	if _, _, err := record.Validity(); err != nil {
		return err
	}
	if len(bytes.TrimSpace(record.Payload)) == 0 {
		return fmt.Errorf("payload is missing")
	}
	if _, err := base64.StdEncoding.DecodeString(record.Signature); err != nil || record.Signature == "" {
		return fmt.Errorf("signature is not base64")
	}
	return nil
}

// Validity returns the record's validity period; notBefore is zero if open.
func (record *NamedRecord) Validity() (notBefore, notAfter time.Time, err error) {
	if record.NotValidAfter == "" {
		return time.Time{}, time.Time{}, fmt.Errorf("not_valid_after is missing")
	}
	notAfter, err = time.Parse(time.RFC3339, record.NotValidAfter)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("not_valid_after: %v", err)
	}
	if record.NotValidBefore != "" {
		notBefore, err = time.Parse(time.RFC3339, record.NotValidBefore)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("not_valid_before: %v", err)
		}
		if notBefore.After(notAfter) {
			return time.Time{}, time.Time{}, fmt.Errorf("not_valid_before is after not_valid_after")
		}
	}
	return notBefore, notAfter, nil
}

// ValidAt reports whether t lies in the record's validity period.
func (record *NamedRecord) ValidAt(t time.Time) bool {
	notBefore, notAfter, err := record.Validity()
	return err == nil && !t.Before(notBefore) && !t.After(notAfter)
}

// Hash is the record's hash in the named tree, over the submitted bytes.
func (record *NamedRecord) Hash() SHA256Hash {
	return sha256.Sum256(record.Marshaled)
}

// Key is the record's position in the named tree.
func (record *NamedRecord) Key() SHA256Hash {
	return NamedKey(record.Type, record.Name)
}

// the context of a record signature, so it can't pass for any other signature
const namedRecordSignatureContext = "geopki named record\x00"

// TBSBytes are the bytes the authority signs: a fixed context, the version,
// then every other field, each prefixed with its length. The payload is
// signed exactly as the record contains it.
func (record *NamedRecord) TBSBytes() []byte {
	tbs := []byte(namedRecordSignatureContext)
	tbs = binary.BigEndian.AppendUint32(tbs, uint32(record.Version))
	for _, field := range [][]byte{
		[]byte(record.Type),
		[]byte(record.Name),
		[]byte(record.Authority),
		[]byte(record.NotValidBefore),
		[]byte(record.NotValidAfter),
		record.Payload,
	} {
		tbs = binary.BigEndian.AppendUint32(tbs, uint32(len(field)))
		tbs = append(tbs, field...)
	}
	return tbs
}

// VerifySignature checks the authority's signature with its public key.
func (record *NamedRecord) VerifySignature(publicKey *ecdsa.PublicKey) bool {
	signature, err := base64.StdEncoding.DecodeString(record.Signature)
	if err != nil {
		return false
	}
	digest := sha256.Sum256(record.TBSBytes())
	return ecdsa.VerifyASN1(publicKey, digest[:], signature)
}

// Sign signs the record as its authority and sets Marshaled to the signed
// record. The payload is compacted first, as encoding/json would on output.
func (record *NamedRecord) Sign(privateKey *ecdsa.PrivateKey) error {
	var payload bytes.Buffer
	if err := json.Compact(&payload, record.Payload); err != nil {
		return fmt.Errorf("payload: %v", err)
	}
	record.Payload = payload.Bytes()

	digest := sha256.Sum256(record.TBSBytes())
	signature, err := ecdsa.SignASN1(rand.Reader, privateKey, digest[:])
	if err != nil {
		return err
	}
	record.Signature = base64.StdEncoding.EncodeToString(signature)

	marshaled, err := json.Marshal(record)
	if err != nil {
		return err
	}
	record.Marshaled = marshaled
	return nil
}
