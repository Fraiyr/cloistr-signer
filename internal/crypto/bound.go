package crypto

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// BoundPrefix marks a value made by SealBound.
const BoundPrefix = "enc2:"

// IsBound reports whether a stored value was made by SealBound.
func IsBound(value string) bool { return strings.HasPrefix(value, BoundPrefix) }

func boundTo(column, rowID string) []byte { return []byte(column + "\x00" + rowID) }

// SealBound encrypts a value so that it opens only for the same column and row:
// whoever can write the database cannot move one person's secret to another.
func (e *Encryptor) SealBound(column, rowID, plaintext string) (string, error) {
	nonce, err := e.nonce()
	if err != nil {
		return "", err
	}
	return BoundPrefix + base64.StdEncoding.EncodeToString(e.gcm.Seal(nonce, nonce, []byte(plaintext), boundTo(column, rowID))), nil
}

// OpenBound opens a value made by SealBound for the same column and row.
func (e *Encryptor) OpenBound(column, rowID, value string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, BoundPrefix))
	if err != nil || !IsBound(value) || len(data) < e.gcm.NonceSize() {
		return "", fmt.Errorf("%w: not a bound value", ErrInvalidCiphertext)
	}
	n := e.gcm.NonceSize()
	pt, err := e.gcm.Open(nil, data[:n], data[n:], boundTo(column, rowID))
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrDecryptionFailed, err)
	}
	return string(pt), nil
}
