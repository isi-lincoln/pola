// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package pcep_test

import (
	"encoding/binary"
	"math"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nttcom/pola/pkg/packet/pcep"
	"github.com/nttcom/pola/pkg/table"
)

// RFC 5440 §7.7: class 5, type 1, length 8, then one IEEE-754 float32 in
// bytes per second, network byte order.
func TestBandwidthObject_WireFormat(t *testing.T) {
	t.Parallel()

	// 1 Mb/s is 125000 bytes/s = 0x47f42400 as a float32.
	b := pcep.NewBandwidthObject(125000).Serialize()
	assert.Equal(t, []uint8{
		0x05, 0x10, 0x00, 0x08, // class 5, type 1 (high nibble), flags 0, length 8
		0x47, 0xf4, 0x24, 0x00,
	}, b)
	assert.Equal(t, len(b), int(pcep.NewBandwidthObject(125000).Len()))
}

func TestBandwidthObject_RoundTrip(t *testing.T) {
	t.Parallel()

	cases := map[string]float32{
		"Zero":             0,
		"OneBytePerSecond": 1,
		"Fraction":         0.5,
		"1Mbps":            125000,
		"100Mbps":          12.5e6,
		"1Gbps":            125e6,
		"400Gbps":          50e9,
		"4294967295Mbps":   math.MaxUint32 * 125000, // the largest Mbps a route can name
		"MaxFloat32":       math.MaxFloat32,
	}

	for name, bps := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			raw := pcep.NewBandwidthObject(bps).Serialize()

			var h pcep.CommonObjectHeader
			require.NoError(t, h.DecodeFromBytes(raw))
			assert.Equal(t, pcep.ObjectClassBandwidth, h.ObjectClass)
			assert.Equal(t, pcep.ObjectTypeBandwidthRequested, h.ObjectType)
			assert.Equal(t, uint16(len(raw)), h.ObjectLength)

			var o pcep.BandwidthObject
			require.NoError(t, o.DecodeFromBytes(h.ObjectType, raw[4:]))
			assert.InDelta(t, bps, o.BytesPerSecond(), 0, "the float travels unchanged")
			assert.Equal(t, math.Float32bits(bps), o.Bandwidth, "Bandwidth keeps the raw wire bits")
		})
	}
}

// The decoder keeps the raw bits in Bandwidth (existing callers) and exposes
// the float through BytesPerSecond.
func TestBandwidthObject_DecodeExposesFloat(t *testing.T) {
	t.Parallel()

	var o pcep.BandwidthObject
	require.NoError(t, o.DecodeFromBytes(pcep.ObjectTypeBandwidthRequested, []uint8{0x47, 0xf4, 0x24, 0x00}))
	assert.Equal(t, uint32(0x47f42400), o.Bandwidth)
	assert.InDelta(t, 125000, o.BytesPerSecond(), 0)
}

func bandwidthPolicy(bps float32) table.SRPolicy {
	return table.SRPolicy{
		Name: testPolicyName, PlspID: 7,
		SegmentList:   []table.Segment{table.NewSegmentSRMPLS(16001), table.NewSegmentSRMPLS(16002)},
		Color:         new(uint32(100)),
		CandidatePath: table.CandidatePath{Preference: new(uint32(100))},
		Headend:       netip.MustParseAddr("192.0.2.1"), Endpoint: netip.MustParseAddr("192.0.2.2"),
		Bandwidth: bps,
	}
}

// objectClasses walks a serialized message's objects, returning their classes
// in wire order and the body of the first BANDWIDTH object.
func objectClasses(t *testing.T, raw []uint8) ([]pcep.ObjectClass, []uint8) {
	t.Helper()

	var common pcep.CommonHeader
	require.NoError(t, common.DecodeFromBytes(raw[:pcep.CommonHeaderLength]))
	require.Equal(t, len(raw), int(common.MessageLength))

	var (
		classes []pcep.ObjectClass
		bwBody  []uint8
	)

	for body := raw[pcep.CommonHeaderLength:]; len(body) > 0; {
		require.GreaterOrEqual(t, len(body), 4)
		length := int(binary.BigEndian.Uint16(body[2:4]))
		require.GreaterOrEqual(t, length, 4)
		require.LessOrEqual(t, length, len(body))

		class := pcep.ObjectClass(body[0])
		classes = append(classes, class)
		if class == pcep.ObjectClassBandwidth && bwBody == nil {
			bwBody = body[4:length]
		}

		body = body[length:]
	}

	return classes, bwBody
}

// RFC 8697 §6.3.1: <SRP> <LSP> [<END-POINTS>] <ERO> [<association-list>]
// [<attribute-list>]; BANDWIDTH and VENDOR-INFORMATION are attributes, so
// BANDWIDTH follows the ERO and any ASSOCIATION, and precedes the vendor
// object. With no bandwidth nothing is added.
func TestNewPCInitiateMessage_Bandwidth(t *testing.T) {
	t.Parallel()

	pce := netip.MustParseAddr("192.0.2.100")
	encodings := map[string][]pcep.Opt{
		"RFCCompliant":            {pcep.VendorSpecific(pcep.RFCCompliant)},
		"RFCCompliantAssociation": {pcep.VendorSpecific(pcep.RFCCompliant), pcep.SRPolicyAssociation(true), pcep.OriginatorAddr(pce)},
		"CiscoLegacy":             {pcep.VendorSpecific(pcep.CiscoLegacy)},
		"JuniperLegacy":           {pcep.VendorSpecific(pcep.JuniperLegacy)},
	}

	for name, opts := range encodings {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			unset, err := pcep.NewPCInitiateMessage(1, bandwidthPolicy(0), opts...)
			require.NoError(t, err)
			assert.Nil(t, unset.BandwidthObject)
			rawUnset, err := unset.Serialize()
			require.NoError(t, err)
			classesUnset, bw := objectClasses(t, rawUnset)
			assert.NotContains(t, classesUnset, pcep.ObjectClassBandwidth)
			assert.Nil(t, bw)

			set, err := pcep.NewPCInitiateMessage(1, bandwidthPolicy(12.5e6), opts...)
			require.NoError(t, err)
			rawSet, err := set.Serialize()
			require.NoError(t, err)
			classesSet, bw := objectClasses(t, rawSet)
			assert.Len(t, rawSet, len(rawUnset)+8, "the object adds exactly its 8 bytes")

			// Same objects, BANDWIDTH inserted after ERO/ASSOCIATION and
			// before VENDOR-INFORMATION.
			want := []pcep.ObjectClass{}
			for _, c := range classesUnset {
				if c == pcep.ObjectClassVendorInformation {
					want = append(want, pcep.ObjectClassBandwidth)
				}
				want = append(want, c)
			}
			if len(want) == len(classesUnset) {
				want = append(want, pcep.ObjectClassBandwidth)
			}
			assert.Equal(t, want, classesSet)

			var o pcep.BandwidthObject
			require.NoError(t, o.DecodeFromBytes(pcep.ObjectTypeBandwidthRequested, bw))
			assert.InDelta(t, 12.5e6, o.BytesPerSecond(), 0)
		})
	}
}

// RFC 8231 §6.2: <SRP> <LSP> <ERO> [<attribute-list>].
func TestNewPCUpdMessage_Bandwidth(t *testing.T) {
	t.Parallel()

	unset, err := pcep.NewPCUpdMessage(1, bandwidthPolicy(0))
	require.NoError(t, err)
	assert.Nil(t, unset.BandwidthObject)
	raw, err := unset.Serialize()
	require.NoError(t, err)
	classes, _ := objectClasses(t, raw)
	assert.Equal(t, []pcep.ObjectClass{pcep.ObjectClassSRP, pcep.ObjectClassLSP, pcep.ObjectClassERO}, classes)

	set, err := pcep.NewPCUpdMessage(1, bandwidthPolicy(1.25e9))
	require.NoError(t, err)
	raw, err = set.Serialize()
	require.NoError(t, err)
	classes, bw := objectClasses(t, raw)
	assert.Equal(t, []pcep.ObjectClass{pcep.ObjectClassSRP, pcep.ObjectClassLSP, pcep.ObjectClassERO, pcep.ObjectClassBandwidth}, classes)

	var o pcep.BandwidthObject
	require.NoError(t, o.DecodeFromBytes(pcep.ObjectTypeBandwidthRequested, bw))
	assert.InDelta(t, 1.25e9, o.BytesPerSecond(), 0)
}

func TestBandwidth_RejectsInvalidRate(t *testing.T) {
	t.Parallel()

	for name, bps := range map[string]float32{
		"Negative": -1,
		"NaN":      float32(math.NaN()),
		"Inf":      float32(math.Inf(1)),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := pcep.NewPCInitiateMessage(1, bandwidthPolicy(bps), pcep.VendorSpecific(pcep.RFCCompliant))
			require.Error(t, err)
			_, err = pcep.NewPCUpdMessage(1, bandwidthPolicy(bps))
			require.Error(t, err)
		})
	}
}

// A PCRpt echoing the BANDWIDTH object (FRR pathd does, after the ERO)
// decodes into the state report, float intact.
func TestPCRptMessage_DecodesEchoedBandwidth(t *testing.T) {
	t.Parallel()

	upd, err := pcep.NewPCUpdMessage(3, bandwidthPolicy(125e6))
	require.NoError(t, err)
	raw, err := upd.Serialize()
	require.NoError(t, err)

	// A PCRpt state report has the PCUpd's object grammar: SRP LSP ERO attrs.
	var rpt pcep.PCRptMessage
	require.NoError(t, rpt.DecodeFromBytes(raw[pcep.CommonHeaderLength:]))
	require.Len(t, rpt.StateReports, 1)
	require.Len(t, rpt.StateReports[0].BandwidthObjects, 1)
	assert.InDelta(t, 125e6, rpt.StateReports[0].BandwidthObjects[0].BytesPerSecond(), 0)
}
