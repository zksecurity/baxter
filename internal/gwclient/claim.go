package gwclient

import (
	"crypto/sha256"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"syscall"

	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/strictjson"
	"golang.org/x/sys/unix"
)

// A permanent claim is the only enrollment that needs a durable key before
// registration. Store it inside the private workspace. There is no certificate
// or current generation for a first enrollment until the claim is verified.
const claimFilename = "pending-claim.json"

// The launcher resolves delegation before exposing just the root's workspace.
// The ID is only a first-enrollment claim. Never use it to locate a key or
// change the binding of an enrolled workspace. Keep T3CODE_THREAD_ID intact
// for tools that need to address the current subagent.
func enrollmentThread(getenv GetenvFunc) (string, error) {
	getenv = defaultGetenv(getenv)
	if id := getenv(EnvConversationID); id != "" {
		if getenv(EnvDir) == "" {
			return "", errors.New("BX_CONVERSATION_ID requires the launcher's BX_DIR")
		}
		return id, nil
	}
	thread := getenv("T3CODE_THREAD_ID")
	if root := getenv(EnvT3RootThreadID); root != "" && thread != "" {
		if getenv(EnvDir) == "" {
			return "", errors.New("BX_T3_ROOT_THREAD_ID requires the launcher's shared BX_DIR")
		}
		return root, nil
	}
	return thread, nil
}

type pendingClaim struct {
	Scope string `json:"scope"`
	Key   []byte `json:"key"`
	file  trackedEntry
}

// Do not move a pending key to a different gateway, thread or workspace,
// or reuse it for a different replacement. Keep the ID out of the file.
func claimScope(path, origin, thread string, existing *LoadedGeneration) string {
	var previous string
	if existing != nil {
		previous = existing.ID
	}
	digest := sha256.Sum256([]byte(path + "\x00" + origin + "\x00" + thread + "\x00" + previous))
	return hex.EncodeToString(digest[:])
}

func requiresClaim(err error) bool {
	var remote *RemoteAPIError
	return errors.As(err, &remote) && remote.Status == http.StatusBadRequest && remote.Code == errcode.ExternalIDRequired
}

func (p *pendingClaim) save(dirFD int) error {
	data, err := strictjson.Marshal(p)
	if err != nil {
		return errors.New("encode pending enrollment")
	}
	st, published, err := writeFileNoReplaceAtomicSplitSyncAt(dirFD, claimFilename, data)
	if published {
		p.file = newTrackedEntry(claimFilename, st)
	}
	return err
}

func (w *Workspace) hasPendingClaim() bool {
	var st unix.Stat_t
	return unix.Fstatat(w.dirFD, claimFilename, &st, unix.AT_SYMLINK_NOFOLLOW) == nil
}

// The workspace lock protects the read, claim, final publication and cleanup.
// Never expose decoder or key parser errors that could include file contents.
func (w *Workspace) loadClaim() (*pendingClaim, error) {
	var st unix.Stat_t
	err := unix.Fstatat(w.dirFD, claimFilename, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, syscall.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat pending enrollment: %w", err)
	}
	data, err := readPrivateFileAt(w.dirFD, claimFilename, maxKeyFileBytes)
	if err != nil {
		return nil, fmt.Errorf("read pending enrollment: %w", err)
	}
	var p pendingClaim
	if strictjson.Unmarshal(data, &p, jsonv2.RejectUnknownMembers(true)) != nil || len(p.Key) == 0 {
		return nil, errors.New("invalid pending enrollment")
	}
	p.file = trackedEntry{claimFilename, uint64(st.Dev), uint64(st.Ino)}
	if err := verifyTrackedFileAt(w.dirFD, p.file); err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *pendingClaim) remove(w *Workspace) error {
	if err := unlinkTrackedFileAt(w.dirFD, p.file); err != nil {
		return err
	}
	return fsyncDirFunc(w.dirFD)
}

// A process may have exited after publishing current and before removing
// the duplicate pending key. Never delete an unrelated pending replacement.
func (w *Workspace) cleanPublishedClaim(existing *LoadedGeneration) error {
	if existing == nil || !existing.Record.Bound || !w.hasPendingClaim() {
		return nil
	}
	p, err := w.loadClaim()
	if err != nil || p == nil {
		return err
	}
	key, err := parseMLDSA65PrivateKeyPEM(p.Key)
	if err != nil || !existing.PrivateKey.Equal(key) {
		return nil
	}
	if err := fsyncDirFunc(w.dirFD); err != nil {
		return err
	}
	return p.remove(w)
}
