package crypto

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"

	"geopki/pkg/comm"

	"google.golang.org/protobuf/proto"
)

// type to indentify a ct log server version, i.e. a specific STH
type CTLogServer struct {
	// the id of the log
	LogId []byte

	// the latest version of the log that is covered
	SignedTreeHead []byte
}

// the format of the map: 3 = a map head that also signs the root of the named
// tree (see named_tree.go). Version 2 introduced typed entries in the nodes (see
// entry.go) and map heads signed over the SHA-256 of their bytes. Version 1 (no
// field) signed the raw bytes, of which ECDSA on P-256 only uses the first 32:
// the root hash, so the timestamp wasn't covered by the signature
const MapHeadVersion uint32 = 3

// the map head
type MapHead struct {
	// the format of the map, MapHeadVersion
	Version uint32

	// the root hash of the geographic tree
	RootHash SHA256Hash

	// the root hash of the named tree (from version 3)
	NamedRootHash SHA256Hash

	// the unix timestamp in seconds when this version was created
	Timestamp uint64

	// the set of covered ct log servers
	CoveredCTLogServers []CTLogServer
}

type SignedMapHead struct {
	// the map head the signature is computed over
	MapHead

	// the signature over the MH
	Signature []byte
}

// returns the bytes to be signed
func (smh *MapHead) TBSBytes() []byte {
	tbsBytes := binary.BigEndian.AppendUint32(nil, smh.Version)
	tbsBytes = append(tbsBytes, smh.RootHash[:]...)
	if smh.Version >= 3 {
		tbsBytes = append(tbsBytes, smh.NamedRootHash[:]...)
	}

	timestampBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(timestampBytes, smh.Timestamp)
	tbsBytes = append(tbsBytes, timestampBytes...)

	for _, coveredCTLogServers := range smh.CoveredCTLogServers {
		tbsBytes = append(tbsBytes, coveredCTLogServers.LogId...)
		tbsBytes = append(tbsBytes, coveredCTLogServers.SignedTreeHead...)
	}

	return tbsBytes
}

// signs the SMH: ECDSA over the SHA-256 of TBSBytes (ecdsa.SignASN1 expects a
// digest and would truncate longer input), so every field is covered
func (smh *SignedMapHead) Sign(privateKey *ecdsa.PrivateKey) error {
	digest := sha256.Sum256(smh.TBSBytes())
	signature, err := ecdsa.SignASN1(rand.Reader, privateKey, digest[:])

	if err != nil {
		return err
	}

	smh.Signature = signature

	return nil
}

// verifies the signature on the SMH using a public key, and that the map is in
// the format this code understands
func (smh *SignedMapHead) Verify(publicKey *ecdsa.PublicKey) bool {
	return smh.Version == MapHeadVersion && smh.VerifySignature(publicKey)
}

// verifies only the signature, over the bytes of the SMH's own version (2 or
// later). For the server, to recognize its own heads of an older version
func (smh *SignedMapHead) VerifySignature(publicKey *ecdsa.PublicKey) bool {
	digest := sha256.Sum256(smh.TBSBytes())
	return smh.Version >= 2 && ecdsa.VerifyASN1(publicKey, digest[:], smh.Signature)
}

// serializes the SMH
func (smh *SignedMapHead) Proto() *comm.SignedMapHead {
	// create list of covered log servers
	coveredCTLogServers := make([]*comm.CTLogServer, len(smh.CoveredCTLogServers))
	for i, coveredCTLogServer := range smh.CoveredCTLogServers {
		coveredCTLogServers[i] = &comm.CTLogServer{
			LogId:          coveredCTLogServer.LogId,
			SignedTreeHead: coveredCTLogServer.SignedTreeHead,
		}
	}

	return &comm.SignedMapHead{
		Version:             smh.Version,
		RootHash:            smh.RootHash[:],
		NamedRootHash:       smh.namedRootHashBytes(),
		Timestamp:           smh.Timestamp,
		Signature:           smh.Signature,
		CoveredCTLogServers: coveredCTLogServers,
	}
}

// the named root for serialization: absent before version 3
func (smh *SignedMapHead) namedRootHashBytes() []byte {
	if smh.Version < 3 {
		return nil
	}
	return smh.NamedRootHash[:]
}

// serializes the smh (including the signature)
func (smh *SignedMapHead) Marshal() ([]byte, error) {
	return proto.Marshal(smh.Proto())
}

// returns a string representation for debugging
func (smh *MapHead) String() string {
	s := ""
	s += fmt.Sprintf("%s at %d (version %d)\n", base64.StdEncoding.EncodeToString(smh.RootHash[:]), smh.Timestamp, smh.Version)
	if smh.Version >= 3 {
		s += fmt.Sprintf("    named: %s\n", base64.StdEncoding.EncodeToString(smh.NamedRootHash[:]))
	}

	for _, coveredCTLogServers := range smh.CoveredCTLogServers {
		s += fmt.Sprintf("    %s, %s\n", base64.StdEncoding.EncodeToString(coveredCTLogServers.LogId), base64.StdEncoding.EncodeToString(coveredCTLogServers.SignedTreeHead))
	}

	return s
}

// creates a new SMH instance from received comm.SignedMapHead instances
func NewSMHFromCommSMH(smh *comm.SignedMapHead) *SignedMapHead {

	// create list of covered log servers
	coveredCTLogServers := make([]CTLogServer, len(smh.GetCoveredCTLogServers()))
	for i, coveredCTLogServer := range smh.GetCoveredCTLogServers() {
		coveredCTLogServers[i] = CTLogServer{
			LogId:          coveredCTLogServer.GetLogId(),
			SignedTreeHead: coveredCTLogServer.GetSignedTreeHead(),
		}
	}

	return &SignedMapHead{
		MapHead: MapHead{
			Version:             smh.GetVersion(),
			RootHash:            BytesToHash(smh.RootHash),
			NamedRootHash:       BytesToHash(smh.GetNamedRootHash()),
			Timestamp:           smh.Timestamp,
			CoveredCTLogServers: coveredCTLogServers,
		},
		Signature: smh.Signature,
	}
}

// creates a new SMH instanced based from received bytes
func UnmarshalSignedMapHead(data []byte) (*SignedMapHead, error) {
	smh := new(comm.SignedMapHead)

	err := proto.Unmarshal(data, smh)
	if err != nil {
		return nil, err
	}

	return NewSMHFromCommSMH(smh), nil
}
