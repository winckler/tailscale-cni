// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"github.com/tailscale/wireguard-go/tun"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	ethHeaderLen = 14
	ethTypeIPv4  = 0x0800
	ethTypeARP   = 0x0806
	ethTypeIPv6  = 0x86DD

	arpHeaderLen = 28
	ipv4MinLen   = 20
	ipv6HdrLen   = 40
	icmpv6NSLen  = 24
	icmpv6NALen  = 32 // 24-byte NA + 8-byte Target Link-Layer Address option

	l2GatewayIPv4 = "169.254.1.1"
	l2GatewayIPv6 = "fe80::1"

	// Linux uapi/linux/ethtool.h commands for ethtool_value {cmd, data}.
	ethtoolSTxCsum = 0x17
	ethtoolSTSO    = 0x1f
	ethtoolSGSO    = 0x24
)

// routerMAC is the locally-administered MAC address of the virtual L2 gateway
// presented to the pod/VM on eth0.
var routerMAC = [6]byte{0x02, 0x00, 0x5e, 0x10, 0x00, 0x01}

var l2FramePool = sync.Pool{
	New: func() any {
		b := make([]byte, ethHeaderLen+2048)
		return &b
	},
}

type vethL2TUN struct {
	hostName  string
	mtu       int
	file      *os.File
	rawConn   syscall.RawConn
	events    chan tun.Event
	podMAC    atomic.Uint64
	closeOnce sync.Once
}

var _ tun.Device = (*vethL2TUN)(nil)

// createPodVethL2 creates a veth pair with the pod end moved into netnsPath as
// ifName (with a real L2 MAC for Kata Containers / gVisor / runc) and the host
// end kept IP-less and bound to an AF_PACKET socket bridging L2 <-> L3 for
// tsnet/wireguard-go.
func createPodVethL2(netnsPath, ifName string, mtu int) (tun.Device, string, error) {
	var rnd [4]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, "", err
	}
	suffix := hex.EncodeToString(rnd[:])
	hostName := "tsvh" + suffix
	peerName := "tsvp" + suffix

	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: hostName, MTU: mtu},
		PeerName:  peerName,
	}
	if err := netlink.LinkAdd(veth); err != nil {
		return nil, "", fmt.Errorf("create veth %s/%s: %w", hostName, peerName, err)
	}
	hostLink, err := netlink.LinkByName(hostName)
	if err != nil {
		return nil, "", fmt.Errorf("lookup host veth %s: %w", hostName, err)
	}
	cleanupLink := func() {
		_ = netlink.LinkDel(hostLink)
	}

	// Keep the host end completely invisible to the host IP stack so pod
	// frames can never enter host routing; AF_PACKET operates below L3.
	_ = os.WriteFile("/proc/sys/net/ipv6/conf/"+hostName+"/disable_ipv6", []byte("1\n"), 0)
	// Disable TSO/GSO/TX-csum on both veth ends so the kernel segments and
	// checksums packets to MTU before AF_PACKET hands them to wireguard-go.
	disableVethOffloads(hostName)
	disableVethOffloads(peerName)
	if err := netlink.LinkSetUp(hostLink); err != nil {
		cleanupLink()
		return nil, "", fmt.Errorf("up host veth %s: %w", hostName, err)
	}

	nsFD, err := unix.Open(netnsPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		cleanupLink()
		return nil, "", fmt.Errorf("open netns %s: %w", netnsPath, err)
	}
	defer unix.Close(nsFD)

	peerLink, err := netlink.LinkByName(peerName)
	if err != nil {
		cleanupLink()
		return nil, "", fmt.Errorf("lookup peer veth %s: %w", peerName, err)
	}
	if err := netlink.LinkSetNsFd(peerLink, nsFD); err != nil {
		cleanupLink()
		return nil, "", fmt.Errorf("move veth %s to netns %s: %w", peerName, netnsPath, err)
	}

	var podMAC net.HardwareAddr
	if err := inNetNSFD(nsFD, func() error {
		if lo, err := netlink.LinkByName("lo"); err == nil {
			_ = netlink.LinkSetUp(lo)
		}
		moved, err := netlink.LinkByName(peerName)
		if err != nil {
			return err
		}
		if peerName != ifName {
			if err := netlink.LinkSetName(moved, ifName); err != nil {
				return fmt.Errorf("rename %s -> %s: %w", peerName, ifName, err)
			}
			moved, err = netlink.LinkByName(ifName)
			if err != nil {
				return err
			}
		}
		if err := netlink.LinkSetMTU(moved, mtu); err != nil {
			return fmt.Errorf("set mtu on %s: %w", ifName, err)
		}
		// Disable IPv6 DAD on the point-to-point veth so link-local and
		// Tailscale IPv6 addresses become usable immediately.
		_ = os.WriteFile("/proc/sys/net/ipv6/conf/"+ifName+"/accept_dad", []byte("0\n"), 0)
		if err := netlink.LinkSetUp(moved); err != nil {
			return err
		}
		podMAC = append(net.HardwareAddr(nil), moved.Attrs().HardwareAddr...)
		return nil
	}); err != nil {
		cleanupLink()
		return nil, "", err
	}

	protoAll := htons(unix.ETH_P_ALL)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, int(protoAll))
	if err != nil {
		cleanupLink()
		return nil, "", fmt.Errorf("open AF_PACKET socket: %w", err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1); err != nil {
		_ = unix.Close(fd)
		cleanupLink()
		return nil, "", fmt.Errorf("enable PACKET_AUXDATA: %w", err)
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_IGNORE_OUTGOING, 1)
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{
		Protocol: protoAll,
		Ifindex:  hostLink.Attrs().Index,
	}); err != nil {
		_ = unix.Close(fd)
		cleanupLink()
		return nil, "", fmt.Errorf("bind AF_PACKET to %s: %w", hostName, err)
	}

	file := os.NewFile(uintptr(fd), "af_packet-"+hostName)
	rawConn, err := file.SyscallConn()
	if err != nil {
		_ = file.Close()
		cleanupLink()
		return nil, "", fmt.Errorf("af_packet SyscallConn: %w", err)
	}

	d := &vethL2TUN{
		hostName: hostName,
		mtu:      mtu,
		file:     file,
		rawConn:  rawConn,
		events:   make(chan tun.Event, 1),
	}
	if len(podMAC) == 6 {
		d.storePodMAC(podMAC)
	}
	d.events <- tun.EventUp
	return d, podMAC.String(), nil
}

func (d *vethL2TUN) storePodMAC(mac []byte) {
	if len(mac) != 6 {
		return
	}
	var v uint64
	for i := range 6 {
		v = (v << 8) | uint64(mac[i])
	}
	d.podMAC.Store(v)
}

func (d *vethL2TUN) loadPodMAC() [6]byte {
	v := d.podMAC.Load()
	var mac [6]byte
	for i := 5; i >= 0; i-- {
		mac[i] = byte(v)
		v >>= 8
	}
	return mac
}

func (d *vethL2TUN) File() *os.File          { return nil }
func (d *vethL2TUN) MTU() (int, error)       { return d.mtu, nil }
func (d *vethL2TUN) Name() (string, error)   { return d.hostName, nil }
func (d *vethL2TUN) Events() <-chan tun.Event { return d.events }
func (d *vethL2TUN) BatchSize() int          { return 1 }

func (d *vethL2TUN) Close() error {
	var err error
	d.closeOnce.Do(func() {
		close(d.events)
		err = d.file.Close()
		if link, lerr := netlink.LinkByName(d.hostName); lerr == nil {
			_ = netlink.LinkDel(link)
		}
	})
	return err
}

func (d *vethL2TUN) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	buf := slab[tun.ReadPacketSpacing : len(slab)-tun.ReadPacketSpacing]
	var oob [128]byte

	for {
		var (
			n    int
			oobn int
			from unix.Sockaddr
			rerr error
		)
		cerr := d.rawConn.Read(func(fd uintptr) bool {
			n, oobn, _, from, rerr = unix.Recvmsg(int(fd), buf, oob[:], 0)
			return rerr != unix.EAGAIN && rerr != unix.EWOULDBLOCK
		})
		if cerr != nil {
			return 0, io.EOF
		}
		if rerr != nil {
			if rerr == unix.EINTR {
				continue
			}
			return 0, rerr
		}
		if n < ethHeaderLen {
			continue
		}
		if sll, ok := from.(*unix.SockaddrLinklayer); ok && sll.Pkttype == unix.PACKET_OUTGOING {
			continue
		}

		frame := buf[:n]
		if bytes.Equal(frame[6:12], routerMAC[:]) {
			continue
		}
		d.storePodMAC(frame[6:12])

		switch binary.BigEndian.Uint16(frame[12:14]) {
		case ethTypeARP:
			if reply := buildARPReply(frame); reply != nil {
				_ = d.writeFrame(reply)
			}
		case ethTypeIPv4:
			if frame[0]&1 != 0 || n < ethHeaderLen+ipv4MinLen {
				continue
			}
			ip := frame[ethHeaderLen:]
			if auxCsumNotReady(oob[:oobn]) {
				fixIPv4TransportChecksum(ip)
			}
			packets[0] = tun.ReadPacket{
				Offset: tun.ReadPacketSpacing + ethHeaderLen,
				Size:   n - ethHeaderLen,
			}
			return 1, nil
		case ethTypeIPv6:
			if n < ethHeaderLen+ipv6HdrLen {
				continue
			}
			ip := frame[ethHeaderLen:]
			if ip[6] == 58 && len(ip) >= ipv6HdrLen+icmpv6NSLen && ip[ipv6HdrLen] == 135 {
				if reply := buildNDPAdvertisement(frame); reply != nil {
					_ = d.writeFrame(reply)
				}
				continue
			}
			// Drop link-local / multicast chatter (RS, MLD, ff02::/16, fe80::/10).
			if frame[0]&1 != 0 || ip[24] == 0xff || (ip[24] == 0xfe && ip[25]&0xc0 == 0x80) {
				continue
			}
			if auxCsumNotReady(oob[:oobn]) {
				fixIPv6TransportChecksum(ip)
			}
			packets[0] = tun.ReadPacket{
				Offset: tun.ReadPacketSpacing + ethHeaderLen,
				Size:   n - ethHeaderLen,
			}
			return 1, nil
		}
	}
}

func (d *vethL2TUN) Write(bufs [][]byte, offset int) (int, error) {
	dstMAC := d.loadPodMAC()
	bufPtr := l2FramePool.Get().(*[]byte)
	defer l2FramePool.Put(bufPtr)

	wrote := 0
	for _, b := range bufs {
		if len(b) <= offset {
			continue
		}
		pkt := b[offset:]
		var ethType uint16
		switch pkt[0] >> 4 {
		case 4:
			ethType = ethTypeIPv4
		case 6:
			ethType = ethTypeIPv6
		default:
			continue
		}

		need := ethHeaderLen + len(pkt)
		frame := *bufPtr
		if cap(frame) < need {
			frame = make([]byte, need)
			*bufPtr = frame
		} else {
			frame = frame[:need]
		}
		copy(frame[0:6], dstMAC[:])
		copy(frame[6:12], routerMAC[:])
		binary.BigEndian.PutUint16(frame[12:14], ethType)
		copy(frame[ethHeaderLen:], pkt)

		if err := d.writeFrame(frame); err != nil {
			return wrote, err
		}
		wrote++
	}
	return wrote, nil
}

func (d *vethL2TUN) writeFrame(frame []byte) error {
	var werr error
	cerr := d.rawConn.Write(func(fd uintptr) bool {
		_, werr = unix.Write(int(fd), frame)
		return werr != unix.EAGAIN && werr != unix.EWOULDBLOCK
	})
	if cerr != nil {
		return cerr
	}
	return werr
}

func htons(v uint16) uint16 {
	return (v << 8) | (v >> 8)
}

func disableVethOffloads(ifName string) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer unix.Close(fd)

	type ethtoolValue struct {
		cmd  uint32
		data uint32
	}
	type ifreqData struct {
		name [unix.IFNAMSIZ]byte
		data unsafe.Pointer
	}
	var ifr ifreqData
	copy(ifr.name[:unix.IFNAMSIZ-1], ifName)
	for _, cmd := range []uint32{ethtoolSTSO, ethtoolSGSO, ethtoolSTxCsum} {
		val := ethtoolValue{cmd: cmd, data: 0}
		ifr.data = unsafe.Pointer(&val)
		_, _, _ = unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&ifr)))
	}
}

func auxCsumNotReady(oob []byte) bool {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return false
	}
	for _, m := range msgs {
		if m.Header.Level == unix.SOL_PACKET && m.Header.Type == unix.PACKET_AUXDATA &&
			len(m.Data) >= int(unsafe.Sizeof(unix.TpacketAuxdata{})) {
			aux := (*unix.TpacketAuxdata)(unsafe.Pointer(&m.Data[0]))
			if aux.Status&unix.TP_STATUS_CSUMNOTREADY != 0 {
				return true
			}
		}
	}
	return false
}

// buildARPReply answers an IPv4 ARP request with routerMAC so the pod/VM can
// resolve its link-local gateway (or any on-link peer) over Ethernet.
func buildARPReply(frame []byte) []byte {
	if len(frame) < ethHeaderLen+arpHeaderLen {
		return nil
	}
	arp := frame[ethHeaderLen:]
	if binary.BigEndian.Uint16(arp[0:2]) != 1 || // Ethernet
		binary.BigEndian.Uint16(arp[2:4]) != ethTypeIPv4 ||
		arp[4] != 6 || arp[5] != 4 ||
		binary.BigEndian.Uint16(arp[6:8]) != 1 { // Request
		return nil
	}
	reply := make([]byte, ethHeaderLen+arpHeaderLen)
	copy(reply[0:6], frame[6:12])
	copy(reply[6:12], routerMAC[:])
	binary.BigEndian.PutUint16(reply[12:14], ethTypeARP)

	out := reply[ethHeaderLen:]
	binary.BigEndian.PutUint16(out[0:2], 1)
	binary.BigEndian.PutUint16(out[2:4], ethTypeIPv4)
	out[4] = 6
	out[5] = 4
	binary.BigEndian.PutUint16(out[6:8], 2) // Reply
	copy(out[8:14], routerMAC[:])           // SHA
	copy(out[14:18], arp[24:28])            // SPA = requested TPA
	copy(out[18:24], arp[8:14])             // THA = requester SHA
	copy(out[24:28], arp[14:18])            // TPA = requester SPA
	return reply
}

// buildNDPAdvertisement answers an ICMPv6 Neighbor Solicitation with a
// Neighbor Advertisement pointing at routerMAC. DAD probes (src == ::) are
// ignored so the guest does not see its own IPv6 address as a duplicate.
func buildNDPAdvertisement(frame []byte) []byte {
	if len(frame) < ethHeaderLen+ipv6HdrLen+icmpv6NSLen {
		return nil
	}
	ip := frame[ethHeaderLen:]
	srcIP := ip[8:24]
	if isZero16(srcIP) {
		return nil
	}
	targetIP := ip[ipv6HdrLen+8 : ipv6HdrLen+24]

	reply := make([]byte, ethHeaderLen+ipv6HdrLen+icmpv6NALen)
	copy(reply[0:6], frame[6:12])
	copy(reply[6:12], routerMAC[:])
	binary.BigEndian.PutUint16(reply[12:14], ethTypeIPv6)

	outIP := reply[ethHeaderLen:]
	outIP[0] = 0x60 // IPv6 version
	binary.BigEndian.PutUint16(outIP[4:6], icmpv6NALen)
	outIP[6] = 58  // ICMPv6
	outIP[7] = 255 // Hop limit must be 255 per RFC 4861
	copy(outIP[8:24], targetIP)
	copy(outIP[24:40], srcIP)

	na := outIP[ipv6HdrLen:]
	na[0] = 136  // Neighbor Advertisement
	na[1] = 0    // Code
	na[4] = 0xE0 // Router | Solicited | Override
	copy(na[8:24], targetIP)
	na[24] = 2 // Option: Target Link-Layer Address
	na[25] = 1 // Length = 1 (8 bytes)
	copy(na[26:32], routerMAC[:])

	csum := ipv6PseudoChecksum(outIP[8:24], outIP[24:40], 58, na)
	binary.BigEndian.PutUint16(na[2:4], csum)
	return reply
}

func isZero16(b []byte) bool {
	for _, x := range b[:16] {
		if x != 0 {
			return false
		}
	}
	return true
}

func fixIPv4TransportChecksum(ip []byte) {
	if len(ip) < ipv4MinLen {
		return
	}
	ihl := int(ip[0]&0x0f) * 4
	totalLen := int(binary.BigEndian.Uint16(ip[2:4]))
	if ihl < ipv4MinLen || totalLen > len(ip) || totalLen <= ihl {
		return
	}
	// Skip fragmented packets.
	if binary.BigEndian.Uint16(ip[6:8])&0x3fff != 0 {
		return
	}
	proto := ip[9]
	seg := ip[ihl:totalLen]
	var pseudo [12]byte
	copy(pseudo[0:4], ip[12:16])
	copy(pseudo[4:8], ip[16:20])
	pseudo[9] = proto
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(seg)))

	switch proto {
	case 6: // TCP
		if len(seg) < 20 {
			return
		}
		seg[16], seg[17] = 0, 0
		binary.BigEndian.PutUint16(seg[16:18], inetChecksum(pseudo[:], seg))
	case 17: // UDP
		if len(seg) < 8 {
			return
		}
		seg[6], seg[7] = 0, 0
		c := inetChecksum(pseudo[:], seg)
		if c == 0 {
			c = 0xffff
		}
		binary.BigEndian.PutUint16(seg[6:8], c)
	}
}

func fixIPv6TransportChecksum(ip []byte) {
	if len(ip) < ipv6HdrLen {
		return
	}
	payloadLen := int(binary.BigEndian.Uint16(ip[4:6]))
	if ipv6HdrLen+payloadLen > len(ip) {
		return
	}
	proto := ip[6]
	seg := ip[ipv6HdrLen : ipv6HdrLen+payloadLen]
	switch proto {
	case 6: // TCP
		if len(seg) < 20 {
			return
		}
		seg[16], seg[17] = 0, 0
		binary.BigEndian.PutUint16(seg[16:18], ipv6PseudoChecksum(ip[8:24], ip[24:40], proto, seg))
	case 17: // UDP
		if len(seg) < 8 {
			return
		}
		seg[6], seg[7] = 0, 0
		c := ipv6PseudoChecksum(ip[8:24], ip[24:40], proto, seg)
		if c == 0 {
			c = 0xffff
		}
		binary.BigEndian.PutUint16(seg[6:8], c)
	case 58: // ICMPv6
		if len(seg) < 4 {
			return
		}
		seg[2], seg[3] = 0, 0
		binary.BigEndian.PutUint16(seg[2:4], ipv6PseudoChecksum(ip[8:24], ip[24:40], proto, seg))
	}
}

func ipv6PseudoChecksum(src, dst []byte, proto byte, seg []byte) uint16 {
	var pseudo [40]byte
	copy(pseudo[0:16], src)
	copy(pseudo[16:32], dst)
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(seg)))
	pseudo[39] = proto
	return inetChecksum(pseudo[:], seg)
}

func inetChecksum(parts ...[]byte) uint16 {
	var sum uint32
	for _, b := range parts {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
