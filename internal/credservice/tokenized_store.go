package credservice

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/crypto/nacl/secretbox"

	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

// The snapshot holds values and their metadata, never grants or enrollment
// certificates. Configuration edits invalidate approvals independently.
type tokenizedStore struct {
	path string
	key  [32]byte
}

type savedSecret struct {
	ID, CreatorID, CreatorName, Client, Description string
	CreatedAt                                       time.Time
	Value                                           []byte
}

// savedStore is the content of the snapshot. Before v0.9.0 it was only the
// list of secrets.
type savedStore struct {
	Secrets []savedSecret
	// Numbers has the last number given out for each agent that stored a
	// secret. It stays when the secrets are deleted: a number that came back
	// would make old references mean another secret.
	Numbers map[string]uint32
}

// Allow for base64 expansion and metadata in addition to the value budget.
const maxTokenizedSnapshot = 2 * maxStoredTotalBytes

var (
	errTokenizedRead  = errors.New("cannot read encrypted tokenized.v1")
	errTokenizedWrite = errors.New("could not save encrypted tokenized secrets")
)

// restoreTokenized runs under the namespace lock before publishing this core.
// A missing key disables this feature without touching any existing file.
func (c *memoryCore) restoreTokenized() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	configured := c.cfg.Tokenize.StorageKey()
	if configured.IsEmpty() {
		return nil
	}
	raw := []byte(configured.Reveal())
	defer clear(raw)
	a := c.cfg.AgentIdentity
	key, err := hkdf.Key(sha256.New, raw, nil, "baxter/tokenized/v1\x00"+c.cfg.Instance+"\x00"+a.NamespaceID, 32)
	if err != nil {
		return err
	}
	defer clear(key)
	store := &tokenizedStore{path: filepath.Join(a.NameStateDir, "tokenized.v1"), key: [32]byte(key)}
	c.tokenized = store
	f, err := os.OpenFile(store.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errTokenizedRead
	}
	defer f.Close()
	var nonce [24]byte
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 ||
		info.Size() < int64(len(nonce)+secretbox.Overhead) || info.Size() > maxTokenizedSnapshot {
		return errTokenizedRead
	}
	data := make([]byte, info.Size())
	if _, err := io.ReadFull(f, data); err != nil {
		return errTokenizedRead
	}
	copy(nonce[:], data)
	plain, ok := secretbox.Open(nil, data[len(nonce):], &nonce, &store.key)
	if !ok {
		return errors.New("cannot authenticate tokenized.v1, check tokenize.encryption-key and the instance namespace")
	}
	defer clear(plain)
	var saved savedStore
	if bytes.HasPrefix(plain, []byte("[")) {
		err = json.Unmarshal(plain, &saved.Secrets)
	} else {
		err = json.Unmarshal(plain, &saved)
	}
	if err != nil {
		return errTokenizedRead
	}
	for agent, number := range saved.Numbers {
		if secretpolicy.ValidateStoredID(secretpolicy.StoredID(agent, number)) != nil {
			return errTokenizedRead
		}
		c.storedNumbers[agent] = number
	}
	for _, row := range saved.Secrets {
		usage := c.storedByCreator[row.CreatorID]
		agent, number, err := secretpolicy.ParseStoredID(row.ID)
		if err != nil || c.stored[row.ID] != nil ||
			number > c.storedNumbers[agent] || number > 0 && agent != row.CreatorName ||
			row.CreatorID == "" || row.CreatorName == "" || row.Client == "" || row.CreatedAt.IsZero() ||
			secretpolicy.ValidateDescription(row.Description) != nil ||
			len(row.Value) == 0 || len(row.Value) > secretpolicy.MaxStoredValueBytes ||
			usage.count >= maxStoredPerIdentity || usage.bytes+len(row.Value) > maxStoredBytesPerIdentity ||
			c.storedBytes+len(row.Value) > c.maxStoredBytes {
			return errTokenizedRead
		}
		c.addStoredLocked(&storedSecret{
			id: row.ID, creatorID: row.CreatorID, creatorName: row.CreatorName, client: row.Client,
			description: row.Description, createdAt: row.CreatedAt, value: row.Value,
		})
	}
	return nil
}

func (c *memoryCore) addStoredLocked(sec *storedSecret) {
	c.stored[sec.id] = sec
	c.storedBytes += len(sec.value)
	c.storedBytesByClient[sec.client] += len(sec.value)
	usage := c.storedByCreator[sec.creatorID]
	c.storedByCreator[sec.creatorID] = storedUsage{count: usage.count + 1, bytes: usage.bytes + len(sec.value)}
}

// updateStoredLocked commits an entire create or delete operation before
// publishing it to callers. Reads and grant changes never rewrite this file.
func (c *memoryCore) updateStoredLocked(add *storedSecret, remove []*storedSecret, now time.Time) error {
	if c.tokenized == nil {
		return errTokenizedWrite
	}
	omit := make(map[string]bool, len(remove))
	for _, sec := range remove {
		omit[sec.id] = true
	}
	rows := make([]savedSecret, 0, len(c.stored)-len(omit)+1)
	include := func(sec *storedSecret) {
		rows = append(rows, savedSecret{sec.id, sec.creatorID, sec.creatorName, sec.client, sec.description, sec.createdAt, sec.value})
	}
	for id, sec := range c.stored {
		if !omit[id] {
			include(sec)
		}
	}
	if add != nil {
		include(add)
	}
	numbers := maps.Clone(c.storedNumbers)
	if add != nil {
		if agent, number, err := secretpolicy.ParseStoredID(add.id); err == nil && number > 0 {
			numbers[agent] = number
		}
	}
	changed, err := c.tokenized.write(savedStore{rows, numbers})
	if changed {
		c.storedNumbers = numbers
		if add != nil {
			c.addStoredLocked(add)
			c.forgetStoredDecisionsLocked(add.id)
		}
		for _, sec := range remove {
			c.removeStoredLocked(sec, now)
		}
	}
	if err != nil {
		c.queueWarnLocked("tokenized_snapshot_write_failed", "changed", changed)
		return errTokenizedWrite
	}
	return nil
}

func (s *tokenizedStore) write(saved savedStore) (bool, error) {
	if len(saved.Secrets) == 0 && len(saved.Numbers) == 0 {
		return replaceSnapshot(s.path, nil)
	}
	plain, err := json.Marshal(saved)
	if err != nil {
		return false, err
	}
	defer clear(plain)
	if len(plain)+24+secretbox.Overhead > maxTokenizedSnapshot {
		return false, errTokenizedWrite
	}
	return replaceSnapshot(s.path, s.seal(plain))
}

func (s *tokenizedStore) seal(plain []byte) []byte {
	var nonce [24]byte
	rand.Read(nonce[:])
	return secretbox.Seal(nonce[:], plain, &nonce, &s.key)
}
