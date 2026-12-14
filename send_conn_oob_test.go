//go:build darwin || linux || freebsd

package quic

import (
	"net"
	"net/netip"
	"testing"

	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/utils"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestSendConnChangeRemoteAddrNoAllocAndSpareOOB(t *testing.T) {
	rawConn := NewMockRawConn(gomock.NewController(t))
	rawConn.EXPECT().LocalAddr().Return(&net.UDPAddr{IP: net.IPv4(0, 0, 0, 0), Port: 443}).AnyTimes()

	addr1 := &net.UDPAddr{IP: net.IPv4(192, 168, 100, 200), Port: 1337}
	addr1Copy := &net.UDPAddr{IP: net.IPv4(192, 168, 100, 200), Port: 1337}
	addr2 := &net.UDPAddr{IP: net.IPv4(192, 168, 100, 200), Port: 1338}
	pi1 := packetInfo{addr: netip.AddrFrom4([4]byte{10, 0, 0, 1}), ifIndex: 2}
	pi2 := packetInfo{addr: netip.AddrFrom4([4]byte{10, 0, 0, 2}), ifIndex: 3}

	c := newSendConn(rawConn, addr1, pi1, utils.DefaultLogger)

	// Unchanged address (same pointer or equivalent UDPAddr) and unchanged packetInfo must not allocate.
	allocs := testing.AllocsPerRun(100, func() {
		c.ChangeRemoteAddr(addr1, pi1)
		c.ChangeRemoteAddr(addr1Copy, pi1)
	})
	require.Zero(t, allocs)

	// Port hopping updates the address and preserves spare OOB capacity so ECN appending stays zero-alloc.
	c.ChangeRemoteAddr(addr2, pi1)
	require.Equal(t, addr2, c.RemoteAddr())
	ai := c.remoteAddrInfo.Load()
	require.GreaterOrEqual(t, cap(ai.oob)-len(ai.oob), 64)

	allocs = testing.AllocsPerRun(100, func() {
		_ = appendIPv4ECNMsg(ai.oob, protocol.ECT0)
		_ = appendIPv6ECNMsg(ai.oob, protocol.ECT1)
	})
	require.Zero(t, allocs)

	// Changing local packetInfo must refresh the OOB control message.
	c.ChangeRemoteAddr(addr2, pi2)
	ai2 := c.remoteAddrInfo.Load()
	require.Equal(t, pi2.OOB(), ai2.oob)
	require.GreaterOrEqual(t, cap(ai2.oob)-len(ai2.oob), 64)
}
