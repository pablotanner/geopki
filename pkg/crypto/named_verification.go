package crypto

import (
	"crypto/ecdsa"
	"fmt"

	"geopki/pkg/comm"
)

// Proto serializes the proof.
func (proof *NamedProof) Proto() *comm.NamedProof {
	return &comm.NamedProof{
		Bitmap:   append([]byte(nil), proof.Bitmap[:]...),
		Siblings: HashesToBytesSlice(proof.Siblings),
	}
}

// NamedProofFromComm reads a received proof.
func NamedProofFromComm(p *comm.NamedProof) (*NamedProof, error) {
	if p == nil {
		return nil, fmt.Errorf("proof is missing")
	}
	proof := new(NamedProof)
	if len(p.GetBitmap()) != len(proof.Bitmap) {
		return nil, fmt.Errorf("proof bitmap has %d bytes, expected %d", len(p.GetBitmap()), len(proof.Bitmap))
	}
	copy(proof.Bitmap[:], p.GetBitmap())
	for i, sibling := range p.GetSiblings() {
		if len(sibling) != len(SHA256Hash{}) {
			return nil, fmt.Errorf("sibling %d has %d bytes", i, len(sibling))
		}
	}
	proof.Siblings = BytesSliceToHashes(p.GetSiblings())
	return proof, nil
}

// VerifyNamedResponse checks an answer to GET /v1/named/<type>/<name>: the
// map head is signed by the map server, and the proof shows that the records
// returned are exactly those the map holds under (type, name). No records
// means the map holds none (proof of absence).
//
// It returns the records, each of the requested type and name, and the map
// head. It doesn't check the records' validity periods or their authorities'
// signatures: the map server checked those on insertion, and a client that
// wants to check them as well needs the authorities' keys (see pkg/named).
// Like VerifyResponse, it doesn't check the map head's consistency.
func VerifyNamedResponse(
	response *comm.NamedResponse,
	recordType, name string,
	publicKey *ecdsa.PublicKey,
) ([]*NamedRecord, *SignedMapHead, error) {
	if response.GetSignedMapHead() == nil {
		return nil, nil, fmt.Errorf("response does not contain a SMH")
	}
	smh := NewSMHFromCommSMH(response.GetSignedMapHead())
	if smh.Version != MapHeadVersion {
		return nil, nil, fmt.Errorf("the SMH has map version %d, expected %d", smh.Version, MapHeadVersion)
	}
	if !smh.Verify(publicKey) {
		return nil, nil, fmt.Errorf("signature on the SMH is invalid")
	}

	proof, err := NamedProofFromComm(response.GetProof())
	if err != nil {
		return nil, nil, err
	}

	records := make([]*NamedRecord, len(response.GetRecords()))
	recordHashes := make([]SHA256Hash, len(response.GetRecords()))
	for i, raw := range response.GetRecords() {
		record, err := UnmarshalNamedRecord(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("record %d: %v", i, err)
		}
		if record.Type != recordType || record.Name != name {
			return nil, nil, fmt.Errorf("record %d is for (%q, %q), not (%q, %q)", i, record.Type, record.Name, recordType, name)
		}
		records[i] = record
		recordHashes[i] = record.Hash()
	}

	root, err := proof.RootFor(NamedKey(recordType, name), recordHashes)
	if err != nil {
		return nil, nil, err
	}
	if root != smh.NamedRootHash {
		if len(records) == 0 {
			return nil, nil, fmt.Errorf("the proof of absence doesn't match the signed named root")
		}
		return nil, nil, fmt.Errorf("the records and proof don't match the signed named root")
	}

	return records, smh, nil
}

// EnsureNamedConsistency checks that the map head of a named answer is in the
// consistency log, like EnsureConsistency for queries by location.
func EnsureNamedConsistency(response *comm.NamedResponse, publicKey *ecdsa.PublicKey) error {
	return EnsureConsistency(&comm.Response{
		SignedConsistencyHead: response.GetSignedConsistencyHead(),
		SignedMapHead:         response.GetSignedMapHead(),
		InclusionProof:        response.GetInclusionProof(),
	}, publicKey)
}
