// Package state persists private accepted state and a bounded acknowledged traffic journal.
package state

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

const MaxStoreBytes = 64 << 20

type Traffic = protocol.Traffic
type Batch = protocol.TrafficReport
type Data struct {
	AgentID        string                            `json:"agent_id"`
	Revision       uint64                            `json:"revision"`
	ConfigRevision uint64                            `json:"config_revision"`
	Config         *protocol.Config                  `json:"config,omitempty"`
	DesiredConfig  *protocol.Config                  `json:"desired_config,omitempty"`
	Users          []protocol.User                   `json:"users"`
	Bans           map[int]time.Time                 `json:"bans,omitempty"`
	IPBlocks       map[string]protocol.IPBlock       `json:"ip_blocks,omitempty"`
	Sequence       uint64                            `json:"sequence"`
	Pending        *Batch                            `json:"pending,omitempty"`
	Accumulated    Traffic                           `json:"accumulated,omitempty"`
	Accounting     map[string]protocol.TrafficSample `json:"accounting,omitempty"`
	Backlog        []*Batch                          `json:"backlog,omitempty"`
}
type Store struct {
	mu                    sync.Mutex
	path                  string
	data                  Data
	lastPersistedHash     [32]byte
	hasPersistedHash      bool
	authorizationSequence uint64        // Process-local ordering, never persisted.
	traffic               memoryTraffic // New usage never enters Data or its persistence path.
	wal                   *TrafficWAL
}

func ID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return nil, err
	}
	s := &Store{path: filepath.Join(dir, "state.json")}
	b, err := ReadRecoveryFile(s.path, MaxStoreBytes)
	if err == nil {
		if len(b) > MaxStoreBytes || decodeState(b, &s.data) != nil || s.data.AgentID == "" {
			return nil, errors.New("invalid persisted state")
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if err := normalizeCachedDNS(b, &s.data); err != nil {
		return nil, err
	}
	if clean, changed := withoutConnectionControls(s.data); changed {
		s.data = clean
		if err := s.persist(clean); err != nil {
			return nil, err
		}
	}
	if s.data.AgentID == "" {
		s.data = Data{AgentID: ID(), Users: []protocol.User{}}
		if err := s.persist(s.data); err != nil {
			return nil, err
		}
	}
	if s.data.Bans == nil {
		s.data.Bans = map[int]time.Time{}
	}
	if s.data.Accumulated == nil {
		s.data.Accumulated = Traffic{}
	}
	if err := s.openTraffic(); err != nil {
		return nil, err
	}
	if wal, err := OpenTrafficWAL(filepath.Join(dir, "traffic_wal")); err == nil {
		s.wal = wal
	}
	s.authorizationSequence = 1
	return s, nil
}

func (s *Store) Snapshot() Data { s.mu.Lock(); defer s.mu.Unlock(); return protocol.Clone(s.data) }
func (s *Store) change(fn func(*Data) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := protocol.Clone(s.data)
	if err := fn(&next); err != nil {
		return err
	}
	if err := s.persist(next); err != nil {
		return err
	}
	s.data = next
	return nil
}
func (s *Store) persist(d Data) error {
	d, _ = withoutConnectionControls(d)
	b, err := encodeState(d)
	if err != nil {
		return err
	}
	if len(b) > MaxStoreBytes {
		return errors.New("durable state capacity exhausted")
	}
	sum := sha256.Sum256(b)
	if s.hasPersistedHash && sum == s.lastPersistedHash {
		return nil
	}
	if err := AtomicWrite(s.path, b, 0600); err != nil {
		return err
	}
	s.lastPersistedHash = sum
	s.hasPersistedHash = true
	return nil
}
func (s *Store) Ban(id int, until time.Time) error {
	return s.change(func(d *Data) error {
		if d.Bans == nil {
			d.Bans = map[int]time.Time{}
		}
		if until.IsZero() {
			delete(d.Bans, id)
		} else {
			d.Bans[id] = until
		}
		return nil
	})
}
func AtomicWrite(path string, b []byte, mode os.FileMode) error {
	_, err := AtomicWritePublished(path, b, mode)
	return err
}

// AtomicWritePublished reports whether Rename published the new file, even when
// its following directory sync fails. A true result with an error is not a
// durability guarantee: dependent receipts must sync the directory before ACK.
func AtomicWritePublished(path string, b []byte, mode os.FileMode) (bool, error) {
	return atomicWriteWithDirectorySync(path, b, mode, SyncDirectory)
}

func atomicWriteWithDirectorySync(path string, b []byte, mode os.FileMode, syncDirectory func(string) error) (bool, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return false, err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".xnode-*")
	if err != nil {
		return false, err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return false, err
	}
	if err = os.Rename(tmp, path); err != nil {
		return false, err
	}
	return true, syncDirectory(filepath.Dir(path))
}

// SyncDirectory makes new/replaced filenames durable before their state is
// published to callers. File.Sync alone does not persist directory entries.
func SyncDirectory(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	err = d.Sync()
	closeErr := d.Close()
	if err != nil {
		return err
	}
	return closeErr
}
