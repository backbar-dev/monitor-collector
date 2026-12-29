package host

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestReadTrafficCountsOnlyTheOutsideInterface(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "1", "net")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("route", "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\nens3\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\nbr-1\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\n")
	write("dev", "Inter-|   Receive  |  Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes\n"+
		"    lo: 9 1 0 0 0 0 0 0 9 1 0 0 0 0 0 0\n  ens3: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n  br-1: 5 1 0 0 0 0 0 0 5 1 0 0 0 0 0 0\n")
	got, err := ReadTraffic(root)
	if err != nil || got != (Traffic{1000, 2000}) {
		t.Errorf("got %+v, %v", got, err)
	}
	write("route", "Iface\n")
	if _, err := ReadTraffic(root); err == nil {
		t.Error("no default route must be an error, not zero")
	}
}

func TestAddressesAreTheServersOwn(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "1", "net")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"fib_trie": "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 0.0.0.0\n        /0 universe UNICAST\n     |-- 127.0.0.1\n        /32 host LOCAL\n" +
			"     |-- 203.0.113.9\n        /32 host LOCAL\n     |-- 203.0.113.255\n        /32 link BROADCAST\nLocal:\n     |-- 203.0.113.9\n        /32 host LOCAL\n",
		"if_inet6": "00000000000000000000000000000001 01 80 10 80       lo\nfe800000000000000000000000000001 02 40 20 80     ens3\n20010db8000000000000000000000005 02 40 00 80     ens3\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := Addresses(root); !slices.Equal(got, []string{"2001:db8::5", "203.0.113.9"}) {
		t.Errorf("%v", got)
	}
}
