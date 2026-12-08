// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package pcep_test

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nttcom/pola/pkg/packet/pcep"
	"github.com/nttcom/pola/pkg/table"
)

// RFC 9604 §4, BT=0: type 0x37, length 7, then BT, flags, reserved(2), and
// the 20-bit label in the high bits of the next 3 octets, padded to 4.
func TestTEPathBinding_MPLSWireFormat(t *testing.T) {
	t.Parallel()

	b, err := (&pcep.TEPathBinding{Label: 1000123}).Serialize()
	require.NoError(t, err)
	assert.Equal(t, []byte{
		0x00, 0x37, 0x00, 0x07, // type, length
		0x00, 0x00, 0x00, 0x00, // BT=0, flags, reserved
		0xf4, 0x2b, 0xb0, 0x00, // 1000123<<12, last octet is padding
	}, b)
	assert.Equal(t, len(b), (&pcep.TEPathBinding{Label: 1000123}).Len())

	got, err := pcep.DecodeTLV(b)
	require.NoError(t, err)
	tlv, ok := got.(*pcep.TEPathBinding)
	require.True(t, ok, "decoded as %T", got)
	assert.Equal(t, uint32(1000123), tlv.Label)
}

func TestTEPathBinding_RejectsOversizedLabel(t *testing.T) {
	t.Parallel()

	_, err := (&pcep.TEPathBinding{Label: 1 << 20}).Serialize()
	require.Error(t, err)
}

// A PCC may report a binding of another type (e.g. an SRv6 SID, BT=3); it
// must decode, not fail the whole report.
func TestTEPathBinding_OtherBindingTypeDecodes(t *testing.T) {
	t.Parallel()

	sid := netip.MustParseAddr("2001:db8::1").As16()
	data := append([]byte{0x00, 0x37, 0x00, 0x14, 0x03, 0x00, 0x00, 0x00}, sid[:]...)

	got, err := pcep.DecodeTLV(data)
	require.NoError(t, err)
	tlv, ok := got.(*pcep.TEPathBinding)
	require.True(t, ok, "decoded as %T", got)
	assert.Equal(t, uint8(3), tlv.BindingType)
	assert.Equal(t, sid[:], tlv.Value)
	assert.Zero(t, tlv.Label)
}

func bindingSIDPolicy(bsid uint32) table.SRPolicy {
	return table.SRPolicy{
		Name: testPolicyName, SegmentList: []table.Segment{table.NewSegmentSRMPLS(16001)}, Color: new(uint32(100)),
		CandidatePath: table.CandidatePath{Preference: new(uint32(100))},
		Headend:       netip.MustParseAddr("192.0.2.1"), Endpoint: netip.MustParseAddr("192.0.2.2"),
		BindingSID: bsid,
	}
}

func bindingTLVs(o *pcep.LSPObject) []*pcep.TEPathBinding {
	var out []*pcep.TEPathBinding
	for _, tlv := range o.TLVs {
		if b, ok := tlv.(*pcep.TEPathBinding); ok {
			out = append(out, b)
		}
	}

	return out
}

// The binding SID rides in the PCInitiate's LSP object and survives a
// serialize/decode round trip; with no BSID set, no TLV is sent.
func TestNewPCInitiateMessage_BindingSID(t *testing.T) {
	t.Parallel()

	m, err := pcep.NewPCInitiateMessage(1, bindingSIDPolicy(15100), pcep.VendorSpecific(pcep.RFCCompliant))
	require.NoError(t, err)
	require.Len(t, bindingTLVs(m.LSPObject), 1)

	b, err := m.LSPObject.Serialize()
	require.NoError(t, err)
	var decoded pcep.LSPObject
	require.NoError(t, decoded.DecodeFromBytes(pcep.ObjectTypeLSPLSP, b[4:])) // past the common object header
	got := bindingTLVs(&decoded)
	require.Len(t, got, 1)
	assert.Equal(t, uint32(15100), got[0].Label)

	_, err = m.Serialize()
	require.NoError(t, err)

	m, err = pcep.NewPCInitiateMessage(1, bindingSIDPolicy(0), pcep.VendorSpecific(pcep.RFCCompliant))
	require.NoError(t, err)
	assert.Empty(t, bindingTLVs(m.LSPObject))
}
