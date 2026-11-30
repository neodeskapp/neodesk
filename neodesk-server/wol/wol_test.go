package wol

import (
	"bytes"
	"net"
	"testing"
)

func TestParseMACReadsEverySpelling(t *testing.T) {
	want := net.HardwareAddr{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x0F}
	for _, text := range []string{"aa:bb:cc:dd:ee:0f", "AA-BB-CC-DD-EE-0F", "aabb.ccdd.ee0f", "aabbccddee0f", " AA:BB:CC:DD:EE:0F "} {
		got, err := ParseMAC(text)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%q: %v %v, want %v", text, got, err, want)
		}
	}
	for _, text := range []string{"", "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:0f:11", "aa:bb:cc:dd:ee:0g", "ﬀﬀﬀﬀﬀﬀ"} {
		if got, err := ParseMAC(text); err == nil {
			t.Errorf("%q: read as %v, want an error", text, got)
		}
	}
	if got := Format(want); got != "AA:BB:CC:DD:EE:0F" {
		t.Errorf("Format: %s", got)
	}
}

func TestPacketIsSixFFThenTheAddressSixteenTimes(t *testing.T) {
	mac := net.HardwareAddr{1, 2, 3, 4, 5, 6}
	want := append(bytes.Repeat([]byte{0xFF}, 6), bytes.Repeat(mac, 16)...)
	if got := Packet(mac); !bytes.Equal(got, want) {
		t.Errorf("packet % x", got)
	}
}

func TestBroadcastOf(t *testing.T) {
	for cidr, want := range map[string]string{
		"192.168.1.20/24": "192.168.1.255",
		"10.1.2.3/8":      "10.255.255.255",
		"172.16.5.9/20":   "172.16.15.255",
		"192.168.1.20/32": "",
		"192.168.1.20/31": "",
		"fe80::1/64":      "",
	} {
		ip, n, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		n.IP = ip
		got := ""
		if b := BroadcastOf(n); b != nil {
			got = b.String()
		}
		if got != want {
			t.Errorf("%s: %q, want %q", cidr, got, want)
		}
	}
}
