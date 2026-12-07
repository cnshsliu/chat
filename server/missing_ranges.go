package main

import (
	"sort"

	"github.com/tinode/chat/server/store/types"
)

// maxMissingScan bounds the work of missingRanges: a window longer than this
// many sequence numbers is not analysed.
const maxMissingScan = 4096

// missingRanges returns the sequence ranges of 'windows' that are not in
// 'got': messages the server no longer has (deleted after everybody
// acknowledged them, or expired). Windows are clamped to [1, lastSeq].
// Returns nil when the answer would be unreliable (window too long) or
// nothing is missing.
//
// The client uses it to stop asking for messages that are gone: without it a
// page of history can come back shorter than requested and the missing
// numbers look like a gap that never fills.
func missingRanges(windows []types.Range, got []int, lastSeq int) []types.Range {
	if len(windows) == 0 {
		return nil
	}
	have := make(map[int]bool, len(got))
	for _, s := range got {
		have[s] = true
	}
	var missing []types.Range
	for _, w := range windows {
		low, high := w.Low, w.Hi
		if low < 1 {
			low = 1
		}
		if high <= 0 || high > lastSeq+1 {
			high = lastSeq + 1
		}
		if low >= high || high-low > maxMissingScan {
			continue
		}
		for s := low; s < high; s++ {
			if have[s] {
				continue
			}
			start := s
			for s < high && !have[s] {
				s++
			}
			missing = append(missing, types.Range{Low: start, Hi: s})
		}
	}
	return mergeRanges(missing)
}

// mergeRanges sorts ranges by Low and merges the overlapping ones.
func mergeRanges(in []types.Range) []types.Range {
	if len(in) < 2 {
		return in
	}
	sort.Slice(in, func(i, j int) bool { return in[i].Low < in[j].Low })
	out := in[:1]
	for _, r := range in[1:] {
		last := &out[len(out)-1]
		if r.Low <= last.Hi {
			if r.Hi > last.Hi {
				last.Hi = r.Hi
			}
			continue
		}
		out = append(out, r)
	}
	return out
}
