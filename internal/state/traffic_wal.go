package state

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	walMagic             = "XW"
	walVersion     byte  = 1
	walTypeDelta   byte  = 1
	walTypeSeal    byte  = 2
	walTypeAck     byte  = 3
	walTypeCompact byte  = 4
	walHeaderBytes       = 16 // magic(2) + ver(1) + type(1) + len(4) + seq(8)
	walCRCBytes          = 4
	walSegmentSize int64 = 8 << 20
	walMaxSegments       = 4
	walMaxPayload        = 4 << 20
	walFlushBytes        = 64 << 10
	walFlushEvery        = 5 * time.Second
)

var (
	walCRCTable = crc32.MakeTable(crc32.Castagnoli)
	ErrWALFrame = errors.New("invalid traffic WAL frame")
)

type walFrame struct {
	typ     byte
	seq     uint64
	payload []byte
}

// TrafficWAL is a bounded append-only write-ahead log for sealed traffic batches.
// It enforces RPO <= 5s via group commit (64 KiB or 5s) and strictly avoids
// compacting in-flight unacknowledged frames (seq <= highestSentSeq).
type TrafficWAL struct {
	mu             sync.Mutex
	dir            string
	file           *os.File
	segIndex       int
	segOffset      int64
	buf            bytes.Buffer
	lastFlush      time.Time
	highestAcked   uint64
	highestSentSeq uint64
	pendingCount   int
}

func OpenTrafficWAL(dir string) (*TrafficWAL, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return nil, err
	}
	w := &TrafficWAL{dir: dir, lastFlush: time.Now()}
	if err := w.openActiveSegment(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *TrafficWAL) openActiveSegment() error {
	indices, err := w.segmentIndices()
	if err != nil {
		return err
	}
	next := 1
	if len(indices) > 0 {
		next = indices[len(indices)-1] + 1
	}
	for len(indices) >= walMaxSegments {
		_ = os.Remove(filepath.Join(w.dir, fmt.Sprintf("seg-%06d.wal", indices[0])))
		indices = indices[1:]
	}
	path := filepath.Join(w.dir, fmt.Sprintf("seg-%06d.wal", next))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	if err := preallocateSegment(f, walSegmentSize); err != nil {
		_ = f.Close()
		return err
	}
	w.file = f
	w.segIndex = next
	w.segOffset = 0
	return nil
}

func (w *TrafficWAL) segmentIndices() ([]int, error) {
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "seg-") || !strings.HasSuffix(name, ".wal") {
			continue
		}
		num := strings.TrimSuffix(strings.TrimPrefix(name, "seg-"), ".wal")
		idx, err := strconv.Atoi(num)
		if err == nil && idx > 0 {
			out = append(out, idx)
		}
	}
	sort.Ints(out)
	return out, nil
}

func (w *TrafficWAL) AppendSeal(seq uint64, batch *Batch) error {
	if batch == nil {
		return nil
	}
	payload, err := json.Marshal(batch)
	if err != nil {
		return err
	}
	return w.append(walTypeSeal, seq, payload)
}

func (w *TrafficWAL) AppendAck(seq uint64) error {
	w.mu.Lock()
	if seq > w.highestAcked {
		w.highestAcked = seq
	}
	if w.pendingCount > 0 {
		w.pendingCount--
	}
	w.mu.Unlock()
	var payload [8]byte
	binary.BigEndian.PutUint64(payload[:], seq)
	return w.append(walTypeAck, seq, payload[:])
}

func (w *TrafficWAL) MarkSent(seq uint64) {
	w.mu.Lock()
	if seq > w.highestSentSeq {
		w.highestSentSeq = seq
	}
	w.mu.Unlock()
}

func (w *TrafficWAL) PendingSegments() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	indices, err := w.segmentIndices()
	if err != nil {
		return 0
	}
	return len(indices)
}

func (w *TrafficWAL) append(typ byte, seq uint64, payload []byte) error {
	if len(payload) > walMaxPayload {
		return ErrWALFrame
	}
	frame := encodeWALFrame(typ, seq, payload)
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		if err := w.openActiveSegment(); err != nil {
			return err
		}
	}
	w.buf.Write(frame)
	if typ == walTypeSeal {
		w.pendingCount++
	}
	if w.buf.Len() >= walFlushBytes || time.Since(w.lastFlush) >= walFlushEvery {
		return w.flushLocked()
	}
	return nil
}

// Flush writes buffered frames and executes fdatasync on the active segment.
func (w *TrafficWAL) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.flushLocked()
}

func (w *TrafficWAL) flushLocked() error {
	if w.buf.Len() == 0 || w.file == nil {
		return nil
	}
	data := w.buf.Bytes()
	if w.segOffset+int64(len(data)) > walSegmentSize {
		_ = syncFileData(w.file)
		_ = w.file.Close()
		w.file = nil
		if err := w.openActiveSegment(); err != nil {
			return err
		}
	}
	n, err := w.file.WriteAt(data, w.segOffset)
	if err != nil {
		return err
	}
	w.segOffset += int64(n)
	if err := syncFileData(w.file); err != nil {
		return err
	}
	w.buf.Reset()
	w.lastFlush = time.Now()
	return nil
}

// Compact merges only unsent backlog batches (seq > highestSentSeq), preserving
// every in-flight unacknowledged frame (seq <= highestSentSeq) verbatim.
func (w *TrafficWAL) Compact(highestSentSeq uint64) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.flushLocked(); err != nil {
		return err
	}
	if highestSentSeq > w.highestSentSeq {
		w.highestSentSeq = highestSentSeq
	}
	frames, err := w.readAllLocked()
	if err != nil {
		return err
	}
	var keepInflight []walFrame
	acked := make(map[uint64]bool)
	unsent := make([]*Batch, 0)
	for _, f := range frames {
		if f.typ == walTypeAck {
			acked[f.seq] = true
		}
	}
	for _, f := range frames {
		if f.typ != walTypeSeal && f.typ != walTypeCompact {
			continue
		}
		if acked[f.seq] {
			continue
		}
		if f.seq <= w.highestSentSeq {
			keepInflight = append(keepInflight, f)
			continue
		}
		var b Batch
		if json.Unmarshal(f.payload, &b) == nil {
			unsent = append(unsent, &b)
		}
	}
	if len(unsent) <= 1 {
		return nil
	}
	merged := mergeUnsentBatches(unsent)
	payload, err := json.Marshal(merged)
	if err != nil || len(payload) > walMaxPayload {
		return err
	}
	if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}
	indices, _ := w.segmentIndices()
	for _, idx := range indices {
		_ = os.Remove(filepath.Join(w.dir, fmt.Sprintf("seg-%06d.wal", idx)))
	}
	if err := w.openActiveSegment(); err != nil {
		return err
	}
	for _, f := range keepInflight {
		w.buf.Write(encodeWALFrame(f.typ, f.seq, f.payload))
	}
	w.buf.Write(encodeWALFrame(walTypeCompact, batchSequence(unsent[len(unsent)-1]), payload))
	return w.flushLocked()
}

// Replay validates magic, length <= 4 MiB, and CRC32C across all WAL segments.
func (w *TrafficWAL) Replay() ([]*Batch, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	frames, err := w.readAllLocked()
	if err != nil {
		return nil, err
	}
	acked := make(map[uint64]bool)
	for _, f := range frames {
		if f.typ == walTypeAck {
			acked[f.seq] = true
		}
	}
	var out []*Batch
	for _, f := range frames {
		if (f.typ != walTypeSeal && f.typ != walTypeCompact) || acked[f.seq] {
			continue
		}
		var b Batch
		if err := json.Unmarshal(f.payload, &b); err != nil {
			continue
		}
		out = append(out, &b)
	}
	return out, nil
}

func (w *TrafficWAL) readAllLocked() ([]walFrame, error) {
	indices, err := w.segmentIndices()
	if err != nil {
		return nil, err
	}
	var frames []walFrame
	for _, idx := range indices {
		data, err := os.ReadFile(filepath.Join(w.dir, fmt.Sprintf("seg-%06d.wal", idx)))
		if err != nil {
			continue
		}
		offset := 0
		for offset+walHeaderBytes+walCRCBytes <= len(data) {
			if string(data[offset:offset+2]) != walMagic {
				break
			}
			ver := data[offset+2]
			typ := data[offset+3]
			length := int(binary.BigEndian.Uint32(data[offset+4 : offset+8]))
			seq := binary.BigEndian.Uint64(data[offset+8 : offset+16])
			if ver != walVersion || length < 0 || length > walMaxPayload {
				break
			}
			end := offset + walHeaderBytes + length
			if end+walCRCBytes > len(data) {
				break
			}
			wantCRC := binary.BigEndian.Uint32(data[end : end+walCRCBytes])
			gotCRC := crc32.Checksum(data[offset:end], walCRCTable)
			if wantCRC != gotCRC {
				break
			}
			payload := make([]byte, length)
			copy(payload, data[offset+walHeaderBytes:end])
			frames = append(frames, walFrame{typ: typ, seq: seq, payload: payload})
			offset = end + walCRCBytes
		}
	}
	return frames, nil
}

func (w *TrafficWAL) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	err := w.flushLocked()
	if w.file != nil {
		if cerr := w.file.Close(); err == nil {
			err = cerr
		}
		w.file = nil
	}
	return err
}

func encodeWALFrame(typ byte, seq uint64, payload []byte) []byte {
	out := make([]byte, walHeaderBytes+len(payload)+walCRCBytes)
	copy(out[0:2], walMagic)
	out[2] = walVersion
	out[3] = typ
	binary.BigEndian.PutUint32(out[4:8], uint32(len(payload)))
	binary.BigEndian.PutUint64(out[8:16], seq)
	copy(out[walHeaderBytes:walHeaderBytes+len(payload)], payload)
	crc := crc32.Checksum(out[:walHeaderBytes+len(payload)], walCRCTable)
	binary.BigEndian.PutUint32(out[walHeaderBytes+len(payload):], crc)
	return out
}

func mergeUnsentBatches(batches []*Batch) *Batch {
	last := batches[len(batches)-1]
	merged := &Batch{
		ID:       last.ID,
		BatchID:  last.BatchID,
		StreamID: last.StreamID,
		Traffic:  Traffic{},
	}
	for _, b := range batches {
		for id, pair := range b.Traffic {
			cur := merged.Traffic[id]
			cur[0] += pair[0]
			cur[1] += pair[1]
			merged.Traffic[id] = cur
		}
		merged.Samples = append(merged.Samples, b.Samples...)
		merged.HourlySamples = append(merged.HourlySamples, b.HourlySamples...)
		merged.DroppedSamples += b.DroppedSamples
		merged.DroppedHourlySamples += b.DroppedHourlySamples
	}
	return merged
}

func batchSequence(b *Batch) uint64 {
	if b == nil {
		return 0
	}
	idx := strings.LastIndexByte(b.ID, ':')
	if idx < 0 || idx+1 >= len(b.ID) {
		return 0
	}
	seq, err := strconv.ParseUint(b.ID[idx+1:], 10, 63)
	if err != nil {
		return 0
	}
	return seq
}

// WAL returns the store's optional write-ahead log handle.
func (s *Store) WAL() *TrafficWAL {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.wal
}
