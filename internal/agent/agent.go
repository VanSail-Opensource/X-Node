// Package agent serializes authoritative state while utility work runs independently.
package agent

import (
	"context"
	"net/http"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/VanSail-Opensource/X-Node/internal/abuse"
	"github.com/VanSail-Opensource/X-Node/internal/cert"
	"github.com/VanSail-Opensource/X-Node/internal/firewall"
	"github.com/VanSail-Opensource/X-Node/internal/host"
	"github.com/VanSail-Opensource/X-Node/internal/kernel/xray"
	"github.com/VanSail-Opensource/X-Node/internal/monitor"
	"github.com/VanSail-Opensource/X-Node/internal/nlog"
	"github.com/VanSail-Opensource/X-Node/internal/protocol"
	"github.com/VanSail-Opensource/X-Node/internal/sessions"
	"github.com/VanSail-Opensource/X-Node/internal/state"
	"github.com/VanSail-Opensource/X-Node/internal/transport"
	updatepkg "github.com/VanSail-Opensource/X-Node/internal/update"
	"github.com/VanSail-Opensource/X-Node/pkg/releases"
	"github.com/xtls/xray-core/core"
)

type applyJob struct {
	Certificate     *cert.Candidate
	Done            chan error
	RefreshAssets   bool
	RecheckMaterial bool
	RetryReceiver   bool
	ID              string
	Revision        uint64
	Config          protocol.Config
	Cached          bool
	Context         context.Context
	Generation      uint64
}
type applied struct {
	Job   applyJob
	Error error
}
type banEvent struct {
	ID    int
	Until time.Time
}
type Agent struct {
	reportWake          chan struct{}
	reportFlags         atomic.Uint32
	compute             *computeWorker
	hourly              *hourlyRuntime
	Guard               *firewall.Guard
	Abuse               *abuse.Engine
	pressure            *pressureController
	telemetryV2         *telemetryV2State
	reverseFP           *reverseFPSync
	lastAbuseSummary    atomic.Pointer[protocol.AbuseSummary]
	lastAbuseEval       time.Time
	Dir                 string
	Version             string
	BootID              string
	Store               *state.Store
	Registry            *sessions.Registry
	Runtime             *xray.Runtime
	Client              *transport.Client
	Logs                *nlog.Stream
	Sampler             *monitor.Sampler
	Certificates        *cert.Pool
	Firewall            *firewall.Manager
	Updater             *updatepkg.Manager
	Runner              host.Runner
	Jobs                *Jobs
	ddnsJournal         *state.DDNSJournal
	desired             protocol.Config
	desiredCached       bool
	hasDesired          bool
	apply               chan applyJob
	applied             chan applied
	cancelApply         context.CancelFunc
	applying            atomic.Bool
	materialPending     bool // actor-owned until the latest activation succeeds
	bans                chan banEvent
	previous            state.Traffic
	previousRates       state.Traffic
	lastSample          time.Time
	previousAccounting  map[accountingCounterKey][2]uint64
	previousHourly      map[uint64][2]uint64
	lastCapture         time.Time
	accountingRequests  chan accountingRequest
	lastDDNS            map[string]time.Time
	lastUpdate          time.Time
	geoNext             atomic.Int64
	geoFailures         int
	geoPolicy           string
	geoRunning          atomic.Bool
	notify              chan reloadRequest
	reloadDone          chan error
	generation          uint64
	nativeMu            utilityLock
	nativePrepared      *xray.Prepared
	validationKey       [32]byte
	validationValid     bool
	firewallInitialized bool
	geoCandidate        string
	geoCandidateKey     string
	assetClientOverride *http.Client // test-only transport override; nil keeps httpguard PublicDialer active in production
	geoMu               sync.Mutex
	dnsMu               utilityLock
	utilityCancel       context.CancelFunc
	utilityContext      context.Context
	retryAt             time.Time
	retryDelay          time.Duration
	activationWarnings  activationFailureLog // actor-owned
}

func New(dir, version string, client *transport.Client, logs *nlog.Stream) (*Agent, error) {
	metadata, err := releases.ExecutableMetadata()
	if err != nil {
		return nil, err
	}
	store, e := state.Open(dir)
	if e != nil {
		return nil, e
	}
	runner := host.Commands{}
	registry := sessions.New()
	a := &Agent{Dir: dir, Version: version, BootID: store.StreamID(), Store: store, Registry: registry, Runtime: xray.New(registry), Client: client, Logs: logs, Sampler: monitor.New(), Certificates: cert.NewPool(filepath.Join(dir, "certs")), Runner: runner, Abuse: abuse.New(protocol.DefaultAbusePolicy()), pressure: newPressureController(), telemetryV2: newTelemetryV2State(), reverseFP: newReverseFPSync(), apply: make(chan applyJob, 1), applied: make(chan applied, 1), bans: make(chan banEvent, 128), previous: state.Traffic{}, lastDDNS: map[string]time.Time{}, notify: make(chan reloadRequest, 1)}
	a.Abuse.SetCallbacks(
		func(tr protocol.AbuseTierTransition) {
			client.Send(protocol.New(protocol.AbuseTierEventType, "", 0, tr), true)
		},
		func(drift protocol.AbuseModelDrift) {
			client.Send(protocol.New(protocol.AbuseDriftEventType, "", 0, drift), true)
		},
		func(id int, score uint16, tier uint8) {
			registry.SetAbuseState(id, score, tier)
		},
		func(id int, until time.Time) {
			registry.Ban(id, until)
		},
	)
	a.Runtime.SetAbuseHooks(
		func(userID int, destIP string, destPort int, network string, proto string, hasSNI bool, isQUICUnsniffed bool, upBytes, downBytes uint64, dur time.Duration, dialErr error) {
			a.Abuse.Observe(abuse.Observation{
				UserID: userID, DestIP: destIP, DestPort: destPort, Network: network,
				Protocol: proto, HasSNI: hasSNI, QUICUnsniffed: isQUICUnsniffed,
				UpBytes: upBytes, DownBytes: downBytes, Duration: dur, DialFailed: dialErr != nil,
				At: time.Now().UTC(),
			})
		},
		a.Abuse.CheckOutbound,
	)
	a.initializeHourly()
	a.ddnsJournal, e = state.OpenDDNS(dir)
	a.reportWake = make(chan struct{}, 1)
	if e != nil {
		nlog.Core().Warn("DDNS journal unavailable")
	}
	if cached := store.Snapshot(); cached.Config != nil {
		a.Certificates.RetainStored(*cached.Config)
	}
	a.Firewall = &firewall.Manager{Dir: filepath.Join(dir, "firewall"), ConfigPath: "/etc/nftables.conf", Executable: "/usr/local/bin/xnodectl", Runner: runner}
	a.Guard, e = firewall.OpenGuard(filepath.Join(dir, "firewall"), a.Firewall)
	if e != nil {
		return nil, e
	}
	a.Runtime.SetInboundObserver(func(event xray.InboundObservation) { a.Guard.Observe(event.IP, event.Rule) })
	a.Runtime.SetClientIPObserver(a.observeAdaptiveClientIP)
	logs.SetXrayObserver(func() bool { return a.Runtime.Ready() && a.Guard.XrayDetectionEnabled() }, func(text string) {
		if event, ok := xray.RealityLogObservation(text); ok {
			a.Guard.Observe(event.IP, event.Rule)
		}
	})
	a.accountingRequests = make(chan accountingRequest, 16)
	a.Updater = updatepkg.New(filepath.Join(dir, "updates"), version, runner)
	a.Jobs, e = NewJobs(dir, client.Send)
	if e != nil {
		return nil, e
	}
	a.Jobs.redact = logs.Redact
	registry.OnBan = func(id int, until time.Time) {
		if e := store.Ban(id, until); e != nil {
			registry.Pause(true)
			client.Send(protocol.New("agent.error", "", 0, map[string]string{"error": "durable ban persistence failed"}), true)
		}
		select {
		case a.bans <- banEvent{ID: id, Until: until}:
		default:
			client.Send(protocol.New("torrent.detected", "", 0, map[string]any{"user_id": id, "until": until}), false)
		}
	}
	registry.OnReject = func(event sessions.AdmissionEvent) {
		client.Send(protocol.New("admission.rejected", "", 0, event), false)
	}
	client.Hello = func() protocol.Message {
		d := store.Metadata()
		caps := a.runtimeCapabilities()
		if a.desired.Warp != nil && a.desired.Warp.Enabled {
			caps = append(caps, protocol.WarpOutboundCapability)
		}
		return protocol.New("agent.hello", "", d.Revision, map[string]any{"agent_id": d.AgentID, "boot_id": a.BootID, "version": version, "xray_version": "v" + core.Version(), "config_revision": d.ConfigRevision, "ready": a.Runtime.Ready(), "capabilities": caps, "upgrade_pending": a.Updater.Pending(), "binary_sha256": metadata.SHA256, "platform": metadata.Platform, "telemetry_l1_seconds": a.pressure.TelemetryL1Seconds(), "feature_states": a.featureRuntimeStates()})
	}
	return a, nil
}

var Capabilities = []string{protocol.SpeedLimitUnsupportedCapability, protocol.ActiveIPLimitUnsupportedCapability, protocol.AutonomousCadenceCapability, protocol.AbusePolicyCapability, protocol.AbuseBreakdownCapability, protocol.AbuseTierEventsCapability, protocol.TrafficWALCapability, protocol.BatchIDDedupeCapability, protocol.FingerprintCapability, protocol.AdaptiveFingerprintCapability, protocol.ReverseBridgePolicyCapability, protocol.EIMNATCapability, protocol.PerUserEIMNATCapability, protocol.BuiltinBlockOutboundCapability, protocol.CertificateLifecycleCapability, protocol.FirewallPortRangesCapability, protocol.AutomaticLeaseCapability, protocol.ActivityObservationsCapability, protocol.TrafficStreamCapability, protocol.ReportFramingCapability, protocol.OpenConnectionsCapability, protocol.ComputePoolCapability, protocol.BuiltinDDNSCapability, protocol.DDNSChangesCapability, protocol.CompactTelemetryCapability, "incremental_reload_v1", "member_source_whitelist_v1", "firewall_master_observation_v1", "telegram_identity_rekey_v1", "native_hot_reload_v1", "activation_commands_v1", "update_transaction_v1", "firewall_cidr_exemptions_v1", "source_geoip_stream_v1", "disk_firewall_sources_v1", "node_file_certificates_v1", "xtables_compat_snapshot_v1", "host_firewall_ownership_v1", "sampled_activity_v1", "transit_credentials_v1", "source_geoip_firewall_v1", "shared_domain_blocks_v1", "geodata_interval_v1", "native_firewall_v1", "firewall_control_v1", "native_xray", "multi_inbound", "tcp_udp_limits", "session_revocation", "traffic_ack", "certificates", "ddns", "xray_scoped_dns_v1", "geodata", "nftables", "port_forward", "metrics", "logs", "peer_speedtest", "torrent_ban", "signed_updates", "traffic_periods_v1", "measured_user_rates", "authorization_expiry", "member_outbound_guards", "traffic_period_barriers_v1", "config_validation_v1", "volatile_connection_controls_v1", "native_auxiliary_inbounds_v1"}
