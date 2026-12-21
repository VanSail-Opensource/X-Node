package state

import "github.com/VanSail-Opensource/X-Node/internal/protocol"

func (s *Store) AddTraffic(delta Traffic) error { return s.AddAccounting(delta, nil) }

// Batch drains historical journals before the current boot's immutable queue.
func (s *Store) Batch() (*Batch, error) {
	batch, _, err := s.TrafficReportHead("", true)
	return batch, err
}

// TrafficReportHead returns a detached snapshot only when the sealed head
// differs from knownID. An unchanged head can be replayed from a caller's wire
// cache. Only periodic reporting may seal new usage through this path.
func (s *Store) TrafficReportHead(knownID string, seal bool) (batch *Batch, unchanged bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	head := s.pendingLocked()
	if seal && head == nil {
		if err := s.traffic.seal(s.data.AgentID); err != nil {
			return nil, false, err
		}
		head = s.pendingLocked()
		if s.wal != nil && head != nil && head.StreamID != "" {
			_ = s.wal.AppendSeal(batchSequence(head), head)
		}
	}
	if head != nil && knownID != "" && head.ID == knownID {
		return nil, true, nil
	}
	return cloneTrafficBatch(head), false, nil
}

func (s *Store) Ack(id string) error { _, err := s.Acknowledge(id); return err }

// Only pre-upgrade journal retirement is durable. New traffic ACKs and retries
// never touch the filesystem, including while persistent configuration is saved.
func (s *Store) Acknowledge(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data.Pending != nil {
		if s.data.Pending.ID != id {
			return false, nil
		}
		next := protocol.Clone(s.data)
		next.Pending = nil
		if len(next.Backlog) > 0 {
			next.Pending, next.Backlog = next.Backlog[0], next.Backlog[1:]
		}
		if err := s.persist(next); err != nil {
			return false, err
		}
		s.data = next
		return true, nil
	}
	m := &s.traffic
	if len(m.queue) == 0 || m.queue[0].ID != id {
		return false, nil
	}
	acked := m.queue[0]
	m.queuedBytes -= trafficFootprint(acked)
	copy(m.queue, m.queue[1:])
	m.queue[len(m.queue)-1] = nil
	m.queue = m.queue[:len(m.queue)-1]
	if s.wal != nil {
		_ = s.wal.AppendAck(batchSequence(acked))
	}
	return true, nil
}

func (s *Store) pendingLocked() *Batch {
	if s.data.Pending != nil {
		return s.data.Pending
	}
	if len(s.traffic.queue) > 0 {
		return s.traffic.queue[0]
	}
	return nil
}

// Pending returns only a sealed head. Ordinary sampling/reporting seals new data
// on the configured report interval, independently of acknowledgement replay.
func (s *Store) Pending() *Batch {
	batch, _, _ := s.TrafficReportHead("", false)
	return batch
}
