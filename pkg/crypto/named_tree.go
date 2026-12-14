package crypto

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"sort"
)

// The named tree: a sparse Merkle tree over records looked up by name rather
// than by location, next to the geographic tree. GeoCertificates
// answer "what is registered here?"; named records answer "what does this name
// say?", e.g. the RADIUS servers of an eduroam realm (type "realm", name
// "ethz.ch"). The map head signs the roots of both trees.
const NamedTreeDepth = 256

const (
	namedLeafPrefix  = 0x10
	namedInnerPrefix = 0x11
	namedEmptyPrefix = 0x12
)

// NAMED_EMPTY_HASHES[d] is the hash of an empty subtree whose root is at depth
// d; NAMED_EMPTY_HASHES[0] is the root of a tree without records
var NAMED_EMPTY_HASHES = func() [NamedTreeDepth + 1]SHA256Hash {
	var hashes [NamedTreeDepth + 1]SHA256Hash
	hashes[NamedTreeDepth] = sha256.Sum256([]byte{namedEmptyPrefix})
	for d := NamedTreeDepth - 1; d >= 0; d-- {
		hashes[d] = namedInnerHash(hashes[d+1], hashes[d+1])
	}
	return hashes
}()

// NamedKey is the position of the records of (type, name) in the named tree.
// The type is length-prefixed, so ("ab", "c") and ("a", "bc") differ.
func NamedKey(recordType, name string) SHA256Hash {
	h := sha256.New()
	h.Write([]byte{byte(len(recordType))})
	h.Write([]byte(recordType))
	h.Write([]byte(name))
	return BytesToHash(h.Sum(nil))
}

// NamedLeafHash is the hash of the leaf at key holding the records with the
// given hashes (at least one). The order of recordHashes doesn't matter.
func NamedLeafHash(key SHA256Hash, recordHashes []SHA256Hash) SHA256Hash {
	sorted := sortedHashes(recordHashes)
	h := sha256.New()
	h.Write([]byte{namedLeafPrefix})
	h.Write(key[:])
	for _, recordHash := range sorted {
		h.Write(recordHash[:])
	}
	return BytesToHash(h.Sum(nil))
}

func namedInnerHash(left, right SHA256Hash) SHA256Hash {
	var b [1 + 2*len(SHA256Hash{})]byte
	b[0] = namedInnerPrefix
	copy(b[1:], left[:])
	copy(b[1+len(left):], right[:])
	return sha256.Sum256(b[:])
}

func sortedHashes(hashes []SHA256Hash) []SHA256Hash {
	sorted := append([]SHA256Hash(nil), hashes...)
	sort.Slice(sorted, func(i, j int) bool { return bytes.Compare(sorted[i][:], sorted[j][:]) < 0 })
	return sorted
}

// bit d of key, 0 or 1
func keyBit(key SHA256Hash, d int) int {
	return int(key[d/8]>>(7-uint(d%8))) & 1
}

// hashes a subtree holding a single leaf: starts with the leaf's hash at depth 256
// goes up to depth "to", with an empty sibling at every level
func singleLeafHash(key, leafHash SHA256Hash, to int) SHA256Hash {
	h := leafHash
	for d := NamedTreeDepth - 1; d >= to; d-- {
		if keyBit(key, d) == 0 {
			h = namedInnerHash(h, NAMED_EMPTY_HASHES[d+1])
		} else {
			h = namedInnerHash(NAMED_EMPTY_HASHES[d+1], h)
		}
	}
	return h
}

// NamedLeaf is one key of the tree with the hashes of its records.
type NamedLeaf struct {
	Key          SHA256Hash
	RecordHashes []SHA256Hash
}

// a node of the in-memory tree. Only subtrees with records are stored: a
// subtree with a single leaf is kept as that leaf (its path below is all
// empty siblings), and a nil child is an empty subtree
type namedNode struct {
	depth int
	hash  SHA256Hash

	// set for a subtree with a single leaf
	leaf     *NamedLeaf
	leafHash SHA256Hash

	// set otherwise; at least one is not nil
	left, right *namedNode
}

// NamedTree is the in-memory named tree of one map version.
type NamedTree struct {
	root *namedNode
	size int
}

// NewNamedTree builds the tree over the given leaves, each with at least one
// record and a key of its own.
func NewNamedTree(leaves []NamedLeaf) (*NamedTree, error) {
	sorted := append([]NamedLeaf(nil), leaves...)
	sort.Slice(sorted, func(i, j int) bool { return bytes.Compare(sorted[i].Key[:], sorted[j].Key[:]) < 0 })

	for i := range sorted {
		if len(sorted[i].RecordHashes) == 0 {
			return nil, fmt.Errorf("leaf %x has no records", sorted[i].Key)
		}
		if i > 0 && sorted[i].Key == sorted[i-1].Key {
			return nil, fmt.Errorf("key %x appears twice", sorted[i].Key)
		}
		hashes := sortedHashes(sorted[i].RecordHashes)
		for j := 1; j < len(hashes); j++ {
			if hashes[j] == hashes[j-1] {
				return nil, fmt.Errorf("leaf %x lists a record twice", sorted[i].Key)
			}
		}
		sorted[i].RecordHashes = hashes
	}

	return &NamedTree{root: buildNamed(sorted, 0), size: len(sorted)}, nil
}

// builds the subtree at depth over leaves, which are sorted by key and all
// share the key's first `depth` bits
func buildNamed(leaves []NamedLeaf, depth int) *namedNode {
	switch len(leaves) {
	case 0:
		return nil
	case 1:
		leaf := &leaves[0]
		leafHash := NamedLeafHash(leaf.Key, leaf.RecordHashes)
		return &namedNode{
			depth:    depth,
			hash:     singleLeafHash(leaf.Key, leafHash, depth),
			leaf:     leaf,
			leafHash: leafHash,
		}
	}

	// the leaves are sorted, so those with bit `depth` = 0 come first
	split := sort.Search(len(leaves), func(i int) bool { return keyBit(leaves[i].Key, depth) == 1 })
	node := &namedNode{
		depth: depth,
		left:  buildNamed(leaves[:split], depth+1),
		right: buildNamed(leaves[split:], depth+1),
	}
	node.hash = namedInnerHash(node.left.hashOr(depth+1), node.right.hashOr(depth+1))
	return node
}

func (node *namedNode) hashOr(depth int) SHA256Hash {
	if node == nil {
		return NAMED_EMPTY_HASHES[depth]
	}
	return node.hash
}

// Root is the root hash of the tree, the one the map head signs.
func (tree *NamedTree) Root() SHA256Hash {
	return tree.root.hashOr(0)
}

// Size is the number of keys (names) in the tree.
func (tree *NamedTree) Size() int {
	return tree.size
}

// NamedProof is the path from the root to a key: the siblings of the nodes
// on it. Most siblings are empty subtrees, so only the others are listed:
// bit d of Bitmap (most significant first) is set if the sibling at depth d+1
// is not empty, and Siblings holds those, ordered from the root down.
type NamedProof struct {
	Bitmap   [NamedTreeDepth / 8]byte
	Siblings []SHA256Hash
}

func (proof *NamedProof) addSibling(depth int, hash SHA256Hash) {
	d := depth - 1
	proof.Bitmap[d/8] |= 1 << (7 - uint(d%8))
	proof.Siblings = append(proof.Siblings, hash)
}

// Prove returns the proof for key, whether or not the tree has records there.
func (tree *NamedTree) Prove(key SHA256Hash) *NamedProof {
	proof := new(NamedProof)
	node := tree.root

	for node != nil {
		if node.leaf != nil {
			if node.leaf.Key == key {
				// the key's own leaf: everything below is empty
				return proof
			}
			// another key's leaf: the paths part at the first differing bit,
			// where that leaf's subtree is the sibling; the rest is empty
			other := node.leaf.Key
			d := node.depth
			for keyBit(key, d) == keyBit(other, d) {
				d++
			}
			proof.addSibling(d+1, singleLeafHash(other, node.leafHash, d+1))
			return proof
		}

		d := node.depth
		var next, sibling *namedNode
		if keyBit(key, d) == 0 {
			next, sibling = node.left, node.right
		} else {
			next, sibling = node.right, node.left
		}
		if sibling != nil {
			proof.addSibling(d+1, sibling.hash)
		}
		node = next
	}
	return proof
}

// RootFor computes the root that the proof leads to for key holding records
// with the given hashes; no hashes means the key is empty (proof of absence).
// The proof is valid if the result equals the root in the signed map head.
func (proof *NamedProof) RootFor(key SHA256Hash, recordHashes []SHA256Hash) (SHA256Hash, error) {
	setBits := 0
	for _, b := range proof.Bitmap {
		for ; b != 0; b &= b - 1 {
			setBits++
		}
	}
	if setBits != len(proof.Siblings) {
		return SHA256Hash{}, fmt.Errorf("the proof's bitmap marks %d siblings, but it lists %d", setBits, len(proof.Siblings))
	}

	sorted := sortedHashes(recordHashes)
	for i := 1; i < len(sorted); i++ {
		if sorted[i] == sorted[i-1] {
			return SHA256Hash{}, fmt.Errorf("a record appears twice")
		}
	}

	h := NAMED_EMPTY_HASHES[NamedTreeDepth]
	if len(sorted) > 0 {
		h = NamedLeafHash(key, sorted)
	}

	next := len(proof.Siblings) - 1
	for d := NamedTreeDepth - 1; d >= 0; d-- {
		sibling := NAMED_EMPTY_HASHES[d+1]
		if proof.Bitmap[d/8]&(1<<(7-uint(d%8))) != 0 {
			sibling = proof.Siblings[next]
			next--
		}
		if keyBit(key, d) == 0 {
			h = namedInnerHash(h, sibling)
		} else {
			h = namedInnerHash(sibling, h)
		}
	}
	return h, nil
}
