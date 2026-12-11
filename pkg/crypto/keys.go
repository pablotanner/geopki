package crypto

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
)

// A certificate is hashed as submitted, so every reader has to see the same
// certificate in the same bytes. encoding/json matches keys case-insensitively
// and keeps the last of duplicate keys (merging duplicate objects), other
// parsers don't. The functions here reject both.

// CheckKeys rejects duplicate keys and keys that aren't lowercase snake_case
// anywhere in raw.
func CheckKeys(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	return walkKeys(decoder, "", false)
}

// checkCoreKeys applies the same rules to a certificate, except inside its
// extensions: there the names may be anything (only duplicates are refused),
// and their content is up to the extension.
func checkCoreKeys(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	return walkKeys(decoder, "", true)
}

// consumes one JSON value from decoder; path is where it is, for errors
func walkKeys(decoder *json.Decoder, path string, certificate bool) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}

	switch delim {
	case '{':
		seen := map[string]bool{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key := keyToken.(string)
			if seen[key] {
				return fmt.Errorf("duplicate key %q at %s", key, pathOrRoot(path))
			}
			seen[key] = true
			if !isSnakeCase(key) {
				return fmt.Errorf("key %q at %s is not lowercase snake_case", key, pathOrRoot(path))
			}
			if certificate && path == "" && key == "extensions" {
				err = checkExtensionsObject(decoder)
			} else {
				err = walkKeys(decoder, path+"."+key, certificate)
			}
			if err != nil {
				return err
			}
		}
	case '[':
		for i := 0; decoder.More(); i++ {
			if err := walkKeys(decoder, fmt.Sprintf("%s[%d]", path, i), certificate); err != nil {
				return err
			}
		}
	}
	// the closing delimiter
	_, err = decoder.Token()
	return err
}

// consumes the certificate's extensions object, refusing duplicate names
func checkExtensionsObject(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return fmt.Errorf("extensions is not an object")
	}
	seen := map[string]bool{}
	for decoder.More() {
		nameToken, err := decoder.Token()
		if err != nil {
			return err
		}
		name := nameToken.(string)
		if seen[name] {
			return fmt.Errorf("extension %q appears twice", name)
		}
		seen[name] = true
		var content json.RawMessage
		if err := decoder.Decode(&content); err != nil {
			return err
		}
	}
	_, err = decoder.Token()
	return err
}

func isSnakeCase(key string) bool {
	if key == "" {
		return false
	}
	for _, r := range key {
		if !(unicode.IsLower(r) || unicode.IsDigit(r) || r == '_') || r > unicode.MaxASCII {
			return false
		}
	}
	return true
}

func pathOrRoot(path string) string {
	if path == "" {
		return "the top level"
	}
	return strings.TrimPrefix(path, ".")
}
