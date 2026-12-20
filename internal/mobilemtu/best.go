package mobilemtu

import (
	"context"
	"math"

	"router-vpn/internal/hopmeasure"
)

// Keep the current setting and exact encapsulation ceiling, even when
// the latter is not a multiple of 20. Split the widest remaining gap.
func (p *Plan) testSizes() []int {
	sizes := p.Candidates(0)
	for len(sizes) < MaxCandidates {
		next, gap := 0, 0
		for _, lower := range sizes {
			upper := p.Ceiling
			for _, n := range sizes {
				if n > lower && n < upper {
					upper = n
				}
			}
			if upper-lower > gap {
				next, gap = lower+(upper-lower)/2, upper-lower
			}
		}
		if gap < 2 {
			break
		}
		sizes = append(sizes, next)
	}
	return sizes
}

func positive(v float64) bool { return v > 0 && !math.IsInf(v, 0) }

func (c *Candidate) measureLoad(ctx context.Context, engine *probeEngine, hop hopmeasure.Hop, idle *hopmeasure.Latency) {
	// Prefer the worse of the two measured directions. Never substitute
	// idle latency or zero when a load window was too short.
	for _, t := range []*hopmeasure.Transfer{c.Download, c.Upload} {
		if t != nil && t.Loaded != nil && t.Loaded.Samples > 0 && positive(t.Loaded.Median) {
			c.LoadedRTT = max(c.LoadedRTT, t.Loaded.Median)
		}
	}
	if c.LoadedRTT == 0 {
		loaded, err := hopmeasure.MeasureMTULoad(ctx, engine, hop, idle)
		if err != nil || loaded == nil || loaded.Samples < 1 || !positive(loaded.Median) {
			c.Working = false
			c.Failure = "no complete latency measurement under load"
			return
		}
		c.LoadedRTT = loaded.Median
	}
}

// Rate is the harmonic mean of up and down speeds, or the aggregate
// bidirectional packet rate measured by the desktop burst test.
func (c Candidate) Rate() float64 {
	if c.Download == nil && c.Upload == nil {
		return c.BurstMbps
	}
	if c.Download == nil || c.Upload == nil {
		return 0
	}
	a, b := c.Download.Mbps, c.Upload.Mbps
	if !positive(a) || !positive(b) {
		return 0
	}
	low, high := min(a, b), max(a, b)
	return low / ((1 + low/high) / 2)
}

// Best selects only from comparable, successful measurements inside the
// captured range. A 3% speed band allows for timing noise. Inside that
// band, minimize idle + loaded latency with equal weight per millisecond.
func Best(rows []Candidate, original, floor, ceiling int) (Candidate, bool) {
	valid := func(c Candidate) bool {
		return c.Working && c.MTU >= floor && c.MTU <= ceiling &&
			c.PacketsReceived == c.PacketsSent && positive(c.Rate()) &&
			positive(c.MedianRTT) && positive(c.LoadedRTT) && positive(c.MedianRTT+c.LoadedRTT)
	}
	var fastest float64
	for _, c := range rows {
		if valid(c) {
			fastest = max(fastest, c.Rate())
		}
	}
	var best Candidate
	for _, c := range rows {
		if !valid(c) || c.Rate() < fastest*0.97 {
			continue
		}
		delay, prior := c.MedianRTT+c.LoadedRTT, best.MedianRTT+best.LoadedRTT
		if !best.Working || delay < prior || delay == prior &&
			(c.Rate() > best.Rate() || c.Rate() == best.Rate() && c.MTU == original) {
			best = c
		}
	}
	return best, best.Working
}
