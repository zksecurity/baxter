package database

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
)

// Only tokenized secrets need confidentiality. Other records are readable,
// but an edit or a move between rows must never manufacture an approval.
type keys struct {
	value [32]byte
	index [32]byte
	auth  [32]byte
}

func derive(master []byte, instance, namespace string) (keys, error) {
	var k keys
	if len(master) != 32 || instance == "" || namespace == "" {
		return k, errors.New("database: missing database.encryption-key, instance or namespace")
	}
	context, err := json.Marshal([]string{"baxter/database/v1", instance, namespace})
	if err != nil {
		return k, err
	}
	// Preserve the two existing keys when deriving the authentication key.
	b, err := hkdf.Key(sha256.New, master, nil, string(context), 96)
	if err != nil {
		return k, err
	}
	defer clear(b)
	copy(k.value[:], b[:32])
	copy(k.index[:], b[32:64])
	copy(k.auth[:], b[64:])
	return k, nil
}

func (tx *Tx) Index(table, id string) []byte {
	h := hmac.New(sha256.New, tx.keys.index[:])
	h.Write([]byte(table))
	h.Write([]byte{0})
	h.Write([]byte(id))
	return h.Sum(nil)
}

func (tx *Tx) Seal(label string, data []byte) []byte {
	aead, _ := chacha20poly1305.NewX(tx.keys.value[:])
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(data)+aead.Overhead())
	rand.Read(nonce)
	return aead.Seal(nonce, nonce, data, []byte(label))
}

var errAuth = errors.New("database: authentication failed, check database.encryption-key, instance and namespace")

func (tx *Tx) Open(label string, blob []byte) ([]byte, error) {
	aead, _ := chacha20poly1305.NewX(tx.keys.value[:])
	n := aead.NonceSize()
	if len(blob) < n+aead.Overhead() {
		return nil, errAuth
	}
	plain, err := aead.Open(nil, blob[:n], blob[n:], []byte(label))
	if err != nil {
		return nil, errAuth
	}
	return plain, nil
}

func (tx *Tx) EncodeSecret(label string, v any) ([]byte, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, errors.New("database: cannot encode record")
	}
	defer clear(data)
	return tx.Seal(label, data), nil
}

func (tx *Tx) DecodeSecret(label string, b []byte, v any) error {
	data, err := tx.Open(label, b)
	if err != nil {
		return err
	}
	defer clear(data)
	if json.Unmarshal(data, v) != nil {
		return errors.New("database: invalid record")
	}
	return nil
}

type record struct {
	Data json.RawMessage `json:"data"`
	MAC  []byte          `json:"mac"`
}

func (tx *Tx) mac(label string, data []byte) []byte {
	h := hmac.New(sha256.New, tx.keys.auth[:])
	h.Write([]byte(label))
	h.Write([]byte{0})
	h.Write(data)
	return h.Sum(nil)
}

// Encode stores readable JSON and an integrity check bound to the row.
func (tx *Tx) Encode(label string, v any) ([]byte, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, errors.New("database: cannot encode record")
	}
	return json.Marshal(record{Data: data, MAC: tx.mac(label, data)})
}

func (tx *Tx) Decode(label string, b []byte, v any) error {
	var r record
	if json.Unmarshal(b, &r) != nil || len(r.Data) == 0 || !hmac.Equal(r.MAC, tx.mac(label, r.Data)) {
		return errAuth
	}
	if json.Unmarshal(r.Data, v) != nil {
		return errors.New("database: invalid record")
	}
	return nil
}
