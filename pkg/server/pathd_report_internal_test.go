package server

import (
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nttcom/pola/pkg/logger"
	"github.com/nttcom/pola/pkg/packet/pcep"
	"github.com/nttcom/pola/pkg/table"
)

// FRR pathd answers a PCInitiate with reports stepping through the
// operational states down, going-up and active (RFC 8231 §7.3). The policy
// registered from each must carry that state, so a PCE can tell an LSP
// pathd accepted from one that is forwarding.
func TestPathdReportsCarryOperationalState(t *testing.T) {
	t.Parallel()

	b, err := os.ReadFile("testdata/pathd-pcrpt.json")
	require.NoError(t, err)

	var doc struct{ PCRpt []string }
	require.NoError(t, json.Unmarshal(b, &doc))

	ss := NewSession(testLocalOpen(1), netip.MustParseAddr("172.22.87.11"), nil, logger.NewNop(), nil, 0)

	// srp 11 created x's v4 high policy: its three reports, in order
	var states []table.PolicyState

	for _, h := range doc.PCRpt {
		raw, err := hex.DecodeString(h)
		require.NoError(t, err)

		var m pcep.PCRptMessage
		require.NoError(t, m.DecodeFromBytes(raw[pcep.CommonHeaderLength:]))

		for _, sr := range m.StateReports {
			require.NoError(t, ss.handleStateReport(sr, &m))

			if sr.SrpObject.SrpID != 11 || sr.LSPObject.RFlag {
				continue
			}

			p, found := ss.SearchSRPolicy(sr.LSPObject.PlspID)
			require.True(t, found, "pathd's report of PLSP-ID %d not registered", sr.LSPObject.PlspID)
			require.Equal(t, "aqu-10_20_0_1-10_20_0_7-high", p.Name)
			require.Len(t, p.SegmentList, 4)
			states = append(states, p.State)
		}
	}

	require.Equal(t, []table.PolicyState{table.PolicyDown, table.PolicyGoingUp, table.PolicyActive}, states)
}
