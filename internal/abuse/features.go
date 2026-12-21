// Package abuse implements lazy dual-window behavioral feature collection,
// half-life EWMA risk scoring, drift circuit breaking, and Tier 0..4 enforcement.
package abuse

import (
	"crypto/rand"
	"encoding/binary"
	"hash/fnv"
	"math"
	"net/netip"
	"sync"
	"time"
)

const (
	fastBucketCount = 6
	fastBucketDur   = 10 * time.Second
	slowBucketCount = 5
	slowBucketDur   = 60 * time.Second
	idleEvictAfter  = 5 * time.Minute
	exactIPCap      = 64
	exactPortCap    = 32
	hllIPBits       = 8 // 256 registers
	hllPortBits     = 6 // 64 registers
)

var riskPorts = map[int]bool{
	22: true, 23: true, 25: true, 445: true,
	1433: true, 3306: true, 3389: true, 5900: true,
}

type hllSketch struct {
	bits uint8
	regs []uint8
}

func newHLL(bits uint8) hllSketch {
	return hllSketch{bits: bits, regs: make([]uint8, 1<<bits)}
}

func (h *hllSketch) add(hash uint64) {
	if len(h.regs) == 0 {
		return
	}
	idx := hash >> (64 - h.bits)
	rem := hash << h.bits
	zeros := uint8(1)
	for i := 0; i < 64-int(h.bits); i++ {
		if (rem>>(63-i))&1 == 1 {
			break
		}
		zeros++
	}
	if zeros > h.regs[idx] {
		h.regs[idx] = zeros
	}
}

func (h *hllSketch) merge(other hllSketch) {
	for i := range h.regs {
		if i < len(other.regs) && other.regs[i] > h.regs[i] {
			h.regs[i] = other.regs[i]
		}
	}
}

func (h *hllSketch) estimate() float64 {
	m := float64(len(h.regs))
	if m == 0 {
		return 0
	}
	var sum float64
	var zeros float64
	for _, v := range h.regs {
		sum += math.Pow(2, -float64(v))
		if v == 0 {
			zeros++
		}
	}
	alpha := 0.7213 / (1 + 1.079/m)
	est := alpha * m * m / sum
	if est <= 2.5*m && zeros > 0 {
		est = m * math.Log(m/zeros)
	}
	return est
}

type ipSet struct {
	exact map[uint32]struct{}
	hll   *hllSketch
}

func (s *ipSet) add(digest uint32) {
	if s.hll != nil {
		s.hll.add(uint64(digest)*0x9e3779b97f4a7c15 ^ uint64(digest))
		return
	}
	if s.exact == nil {
		s.exact = make(map[uint32]struct{}, 8)
	}
	s.exact[digest] = struct{}{}
	if len(s.exact) > exactIPCap {
		h := newHLL(hllIPBits)
		for k := range s.exact {
			h.add(uint64(k)*0x9e3779b97f4a7c15 ^ uint64(k))
		}
		s.exact = nil
		s.hll = &h
	}
}

type portSet struct {
	exact map[uint16]struct{}
	hll   *hllSketch
}

func (s *portSet) add(port uint16, hash uint64) {
	if s.hll != nil {
		s.hll.add(hash)
		return
	}
	if s.exact == nil {
		s.exact = make(map[uint16]struct{}, 8)
	}
	s.exact[port] = struct{}{}
	if len(s.exact) > exactPortCap {
		h := newHLL(hllPortBits)
		for p := range s.exact {
			h.add(uint64(p)*0xbf58476d1ce4e5b9 ^ hash)
		}
		s.exact = nil
		s.hll = &h
	}
}

type bucket struct {
	start        int64
	ips          ipSet
	ports        portSet
	riskPortHits int
	attempts     int
	shortClosed  int
	totalClosed  int
	dialFails    int
	noSNI        int
	protoMask    uint8
	upBytes      uint64
	downBytes    uint64
}

func (b *bucket) reset(start int64) {
	*b = bucket{start: start}
}

type userWindow struct {
	fast     [fastBucketCount]bucket
	slow     [slowBucketCount]bucket
	lastSeen time.Time
	mu       sync.Mutex
}

type hashKey struct {
	k0, k1 uint64
}

func newHashKey() hashKey {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	return hashKey{
		k0: binary.LittleEndian.Uint64(raw[:8]),
		k1: binary.LittleEndian.Uint64(raw[8:]),
	}
}

func (k hashKey) digestIP32(rawIP string) uint32 {
	addr, err := netip.ParseAddr(rawIP)
	if err != nil {
		h := fnv.New64a()
		_, _ = h.Write([]byte(rawIP))
		v := h.Sum64() ^ k.k0
		return uint32(v ^ (v >> 32))
	}
	addr = addr.Unmap()
	b := addr.AsSlice()
	var acc uint64 = k.k0 ^ 0x736f6d6570736575
	for _, c := range b {
		acc = (acc^uint64(c))*0x100000001b3 ^ k.k1
	}
	acc ^= acc >> 33
	acc *= 0xff51afd7ed558ccd
	acc ^= acc >> 33
	return uint32(acc)
}

func (k hashKey) hashPort(port uint16) uint64 {
	x := uint64(port) ^ k.k1
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

// Observation describes one closed or completed proxy attempt. Target IP is
// immediately hashed with a process-random key and never retained in plaintext.
type Observation struct {
	UserID        int
	DestIP        string
	DestPort      int
	Network       string
	Protocol      string
	HasSNI        bool
	QUICUnsniffed bool
	UpBytes       uint64
	DownBytes     uint64
	Duration      time.Duration
	DialFailed    bool
	At            time.Time
}

func (w *userWindow) record(obs Observation, key hashKey, p2pAllow bool) {
	now := obs.At
	if now.IsZero() {
		now = time.Now().UTC()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.lastSeen = now
	isBT := obs.Protocol == "bittorrent"
	exempt := p2pAllow && isBT
	ipDig := uint32(0)
	if obs.DestIP != "" && !exempt {
		ipDig = key.digestIP32(obs.DestIP)
	}
	portHash := key.hashPort(uint16(obs.DestPort))
	isShort := obs.Duration < 3*time.Second && (obs.UpBytes+obs.DownBytes) < 16<<10
	isRisk := riskPorts[obs.DestPort]
	noSNI := !obs.HasSNI && !obs.QUICUnsniffed && !exempt

	fastStart := now.Truncate(fastBucketDur).Unix()
	fi := int(fastStart/int64(fastBucketDur/time.Second)) % fastBucketCount
	if fi < 0 {
		fi += fastBucketCount
	}
	fb := &w.fast[fi]
	if fb.start != fastStart {
		fb.reset(fastStart)
	}
	addToBucket(fb, obs, ipDig, portHash, isShort, isRisk, noSNI, isBT, exempt)

	slowStart := now.Truncate(slowBucketDur).Unix()
	si := int(slowStart/int64(slowBucketDur/time.Second)) % slowBucketCount
	if si < 0 {
		si += slowBucketCount
	}
	sb := &w.slow[si]
	if sb.start != slowStart {
		sb.reset(slowStart)
	}
	addToBucket(sb, obs, ipDig, portHash, isShort, isRisk, noSNI, isBT, exempt)
}

func addToBucket(b *bucket, obs Observation, ipDig uint32, portHash uint64, isShort, isRisk, noSNI, isBT, exempt bool) {
	b.attempts++
	b.totalClosed++
	if isShort {
		b.shortClosed++
	}
	if obs.DialFailed && !exempt {
		b.dialFails++
	}
	if noSNI {
		b.noSNI++
	}
	if isRisk {
		b.riskPortHits++
	}
	if obs.DestIP != "" && !exempt {
		b.ips.add(ipDig)
	}
	if obs.DestPort > 0 && obs.DestPort <= 65535 && !exempt {
		b.ports.add(uint16(obs.DestPort), portHash)
	}
	if isBT {
		b.protoMask |= 1
	}
	if obs.Protocol == "quic" {
		b.protoMask |= 2
	}
	b.upBytes += obs.UpBytes
	b.downBytes += obs.DownBytes
}

type aggregatedWindow struct {
	uniqueIPs      int
	uniquePorts    int
	riskPortHits   int
	attempts       int
	shortConnRatio float64
	dialFailRatio  float64
	noSNIRatio     float64
	connRate       float64
	uploadRatio    float64
}

func (w *userWindow) aggregateFast(now time.Time, activeConns, minSample int) aggregatedWindow {
	w.mu.Lock()
	defer w.mu.Unlock()
	cutoff := now.Add(-fastBucketCount * fastBucketDur).Unix()
	var exactIPs map[uint32]struct{}
	var ipHLL *hllSketch
	var exactPorts map[uint16]struct{}
	var portHLL *hllSketch
	var riskHits, attempts, shortClosed, totalClosed, dialFails, noSNI int
	var up, down uint64

	for i := range w.fast {
		b := &w.fast[i]
		if b.start < cutoff || b.attempts == 0 {
			continue
		}
		riskHits += b.riskPortHits
		attempts += b.attempts
		shortClosed += b.shortClosed
		totalClosed += b.totalClosed
		dialFails += b.dialFails
		noSNI += b.noSNI
		up += b.upBytes
		down += b.downBytes
		if b.ips.hll != nil {
			if ipHLL == nil {
				h := newHLL(hllIPBits)
				ipHLL = &h
				for k := range exactIPs {
					ipHLL.add(uint64(k)*0x9e3779b97f4a7c15 ^ uint64(k))
				}
				exactIPs = nil
			}
			ipHLL.merge(*b.ips.hll)
		} else if len(b.ips.exact) > 0 {
			if ipHLL != nil {
				for k := range b.ips.exact {
					ipHLL.add(uint64(k)*0x9e3779b97f4a7c15 ^ uint64(k))
				}
			} else {
				if exactIPs == nil {
					exactIPs = make(map[uint32]struct{}, len(b.ips.exact))
				}
				for k := range b.ips.exact {
					exactIPs[k] = struct{}{}
				}
			}
		}
		if b.ports.hll != nil {
			if portHLL == nil {
				h := newHLL(hllPortBits)
				portHLL = &h
				for p := range exactPorts {
					portHLL.add(uint64(p) * 0xbf58476d1ce4e5b9)
				}
				exactPorts = nil
			}
			portHLL.merge(*b.ports.hll)
		} else if len(b.ports.exact) > 0 {
			if portHLL != nil {
				for p := range b.ports.exact {
					portHLL.add(uint64(p) * 0xbf58476d1ce4e5b9)
				}
			} else {
				if exactPorts == nil {
					exactPorts = make(map[uint16]struct{}, len(b.ports.exact))
				}
				for p := range b.ports.exact {
					exactPorts[p] = struct{}{}
				}
			}
		}
	}

	uIPs := len(exactIPs)
	if ipHLL != nil {
		uIPs = int(math.Round(ipHLL.estimate()))
	}
	uPorts := len(exactPorts)
	if portHLL != nil {
		uPorts = int(math.Round(portHLL.estimate()))
	}
	denom := max(minSample, totalClosed+activeConns)
	shortRatio := float64(shortClosed) / float64(max(1, denom))
	failRatio := float64(dialFails) / float64(max(1, attempts))
	noSNIRatio := float64(noSNI) / float64(max(1, attempts))
	uploadRatio := 0.0
	if up+down > 4<<20 {
		uploadRatio = float64(up) / float64(up+down+1)
	}
	return aggregatedWindow{
		uniqueIPs:      uIPs,
		uniquePorts:    uPorts,
		riskPortHits:   riskHits,
		attempts:       attempts,
		shortConnRatio: clamp01(shortRatio),
		dialFailRatio:  clamp01(failRatio),
		noSNIRatio:     clamp01(noSNIRatio),
		connRate:       float64(attempts) / 60.0,
		uploadRatio:    clamp01(uploadRatio),
	}
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}
