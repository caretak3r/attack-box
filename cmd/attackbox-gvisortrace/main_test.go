package main

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

func field(b []byte, n protowire.Number, v any) []byte {
	switch x := v.(type) {
	case uint64:
		return protowire.AppendVarint(protowire.AppendTag(b, n, protowire.VarintType), x)
	case string:
		return protowire.AppendBytes(protowire.AppendTag(b, n, protowire.BytesType), []byte(x))
	case []byte:
		return protowire.AppendBytes(protowire.AppendTag(b, n, protowire.BytesType), x)
	}
	panic("field type")
}

func point(kind uint16, dropped uint32, body []byte) []byte {
	h := make([]byte, headerSize)
	binary.LittleEndian.PutUint16(h, headerSize)
	binary.LittleEndian.PutUint16(h[2:], kind)
	binary.LittleEndian.PutUint32(h[4:], dropped)
	return append(h, body...)
}

func ctxData(exec bool) []byte {
	c := field(nil, 6, strings.Repeat("ab", 32))
	c = field(c, 8, "/srv")
	c = field(c, 9, "attackbox")
	if exec {
		c = field(c, 11, uint64(1))
	}
	return c
}

func open(exec bool, name string, flags uint64) []byte {
	b := field(nil, 1, ctxData(exec))
	b = field(b, 6, name)
	return field(b, 7, flags)
}

func connect(ip []byte, port uint16) []byte {
	sa := make([]byte, 4, 24)
	binary.LittleEndian.PutUint16(sa, linuxAFInet)
	binary.BigEndian.PutUint16(sa[2:], port)
	return field(field(nil, 1, ctxData(false)), 6, append(sa, ip...))
}

func TestServeReportsSandboxActivity(t *testing.T) {
	server, client := net.Pipe()
	var got []event
	done := make(chan error)
	go func() { done <- serve(server, func(e event) { got = append(got, e) }) }()

	if _, err := client.Write(field(nil, 1, uint64(1))); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 16)
	n, err := client.Read(reply)
	if err != nil || string(reply[:n]) != "\x08\x01" {
		t.Fatalf("handshake reply %q, %v", reply[:n], err)
	}
	execve := field(field(field(nil, 1, ctxData(false)), 2, "/bin/sh"), 3, "sh")
	execve = field(execve, 3, "-c")
	for _, msg := range [][]byte{
		point(msgExecve, 0, execve),
		point(msgOpen, 0, open(false, "/var/lib/attackbox-public-capture/requests/capture-20261212.jsonl", linuxOWronly|linuxOCreat)),
		point(msgOpen, 0, open(false, "/etc/passwd", 0)),
		point(msgOpen, 0, open(true, "/tmp/healthcheck", linuxOWronly)),
		point(msgOpen, 0, open(false, "x.sh", linuxOWronly|linuxOCreat)),
		point(msgConnect, 0, connect([]byte{127, 0, 0, 1}, 8443)),
		point(msgConnect, 2, connect([]byte{192, 0, 2, 7}, 4444)),
	} {
		if _, err := client.Write(msg); err != nil {
			t.Fatal(err)
		}
	}
	client.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	var rules []string
	for _, e := range got {
		rules = append(rules, e.Rule)
	}
	want := []string{"gVisor sandbox process start", "gVisor sandbox file opened for write", "gVisor trace points dropped", "gVisor sandbox outbound connection"}
	if !reflect.DeepEqual(rules, want) {
		t.Fatalf("rules %q, want %q", rules, want)
	}
	if f := got[0].Fields; got[0].Priority != "Critical" || f["proc.exepath"] != "/bin/sh" || f["proc.cmdline"] != "sh -c" || f["container.id"] != "abababababab" {
		t.Fatalf("process start: %s %v", got[0].Priority, f)
	}
	if f := got[1].Fields; f["fd.name"] != "/srv/x.sh" {
		t.Fatalf("relative write resolves against cwd: %v", f)
	}
	if f := got[2].Fields; f["gvisor.dropped"] != uint32(2) {
		t.Fatalf("dropped: %v", f)
	}
	if f := got[3].Fields; f["fd.sip"] != "192.0.2.7" || f["fd.sport"] != uint16(4444) {
		t.Fatalf("connect: %v", f)
	}
}

func TestSandboxesListsRootContainers(t *testing.T) {
	dir := t.TempDir()
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, name := range []string{a + "_sandbox:" + a + ".state", a + "_sandbox:" + a + ".lock", b + "_sandbox:" + a + ".state", "other.state"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ids, err := sandboxes(dir)
	if err != nil || !reflect.DeepEqual(ids, []string{a}) {
		t.Fatalf("sandboxes %v, %v", ids, err)
	}
}
