package abuse

import (
	"math"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

type evalResult struct {
	phi          [8]float64
	interactions [3]float64
	logit        float64
	gamma        float64
	rInst        float64
	score        float64
	scoreBps     uint16
	alphaUsed    float64
	hardRule     string
}

func clip(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func sigmoid(x float64) float64 {
	if x >= 40 {
		return 1
	}
	if x <= -40 {
		return 0
	}
	return 1.0 / (1.0 + math.Exp(-x))
}

func evaluateModel(policy protocol.AbusePolicy, w aggregatedWindow, activeConns int, prevScore, dtSeconds float64) evalResult {
	xs := [8]float64{
		math.Log1p(float64(w.uniqueIPs)),
		math.Log1p(float64(w.uniquePorts)),
		w.shortConnRatio,
		w.dialFailRatio,
		w.noSNIRatio,
		math.Log1p(w.connRate),
		math.Log1p(float64(activeConns)),
		w.uploadRatio,
	}
	var res evalResult
	logit := policy.Intercept
	for i := 0; i < 8; i++ {
		f := policy.Features[i]
		phi := clip((xs[i]-f.Threshold)/f.Scale, 0, 4.0)
		res.phi[i] = phi
		logit += f.Weight * phi
	}
	res.interactions[0] = res.phi[0] * res.phi[2] // unique_ip * short_conn
	res.interactions[1] = res.phi[1] * res.phi[3] // unique_port * dial_fail
	res.interactions[2] = res.phi[4] * res.phi[5] // nosni * conn_rate
	logit += policy.Interactions.IPShort*res.interactions[0] +
		policy.Interactions.PortFail*res.interactions[1] +
		policy.Interactions.NoSNIRate*res.interactions[2]
	res.logit = logit
	res.gamma = math.Min(1.0, float64(w.attempts)/float64(max(1, policy.MinSampleAttempts)))
	res.rInst = res.gamma * sigmoid(logit)

	if dtSeconds <= 0 {
		dtSeconds = float64(max(1, policy.EvalIntervalSeconds))
	}
	halfLife := policy.HalfLifeDownSeconds
	if res.rInst >= prevScore {
		halfLife = policy.HalfLifeUpSeconds
	}
	alpha := 1.0 - math.Pow(2.0, -dtSeconds/halfLife)
	res.alphaUsed = alpha
	res.score = clamp01(alpha*res.rInst + (1.0-alpha)*prevScore)
	res.scoreBps = uint16(math.Round(res.score * 10000.0))

	switch {
	case w.uniqueIPs > 300 && w.dialFailRatio > 0.60:
		res.hardRule = "port_or_host_scan"
	case w.riskPortHits > 50:
		res.hardRule = "risk_port_brute"
	}
	return res
}
