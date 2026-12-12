// attackbox-gvisortrace attaches a gVisor trace session to each runsc sandbox and appends the in-sandbox
// events that host Falco cannot see (Falco 0.44 removed its gVisor engine) to the Falco event file, in
// Falco's JSON shape, so the Falco host reader carries them to the shipper.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
)

// gVisor seccheck wire format: pkg/sentry/seccheck/sinks/remote/wire and points/*.proto.
const (
	wireVersion    = 1
	headerSize     = 8
	msgExecve      = 3  // MESSAGE_SENTRY_EXEC
	msgOpen        = 7  // MESSAGE_SYSCALL_OPEN: open, openat and creat
	msgConnect     = 10 // MESSAGE_SYSCALL_CONNECT
	maxMessage     = 1 << 20
	maxText        = 1024
	linuxOWronly   = 0o1
	linuxORdwr     = 0o2
	linuxOCreat    = 0o100
	linuxOTrunc    = 0o1000
	linuxAFInet    = 2
	linuxAFInet6   = 10
	runscSession   = "Default" // runsc supports only this session name
	falcoTimestamp = "2006-01-02T15:04:05.000000000Z"
)

// Writes below these prefixes are the sandboxes' own expected output.
var quietWrites = []string{"/dev/", "/var/lib/attackbox-public-capture/"}

var stateFile = regexp.MustCompile(`^([0-9a-f]{64})_sandbox:([0-9a-f]{64})\.state$`)

type event struct {
	Hostname string         `json:"hostname"`
	Output   string         `json:"output"`
	Priority string         `json:"priority"`
	Rule     string         `json:"rule"`
	Source   string         `json:"source"`
	Tags     []string       `json:"tags"`
	Time     string         `json:"time"`
	Fields   map[string]any `json:"output_fields"`
}

type sink struct {
	mu   sync.Mutex
	path string
	host string
}

// emit appends one line and closes the file again, as Falco does with keep_alive off, so log rotation works.
func (s *sink) emit(e event) {
	e.Hostname, e.Source, e.Tags = s.host, "gvisor", []string{"attackbox", "gvisor"}
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(falcoTimestamp)
	}
	line, err := json.Marshal(e)
	if err != nil {
		log.Print(err)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		log.Print(err)
		return
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		log.Print(err)
	}
	if err := f.Close(); err != nil {
		log.Print(err)
	}
}

func main() {
	runsc := flag.String("runsc", "/usr/bin/runsc", "runsc binary")
	root := flag.String("root", "/var/run/docker/runtime-runc/moby", "runsc state root of the Docker runtime")
	socket := flag.String("socket", "/run/attackbox-gvisortrace/trace.sock", "trace sink socket")
	out := flag.String("out", "/var/log/falco-events.jsonl", "Falco JSONL file")
	interval := flag.Duration("interval", 15*time.Second, "sandbox check interval")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	host, _ := os.Hostname()
	s := &sink{path: *out, host: host}
	if err := os.Remove(*socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Fatal(err)
	}
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: *socket, Net: "unixpacket"})
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(*socket, 0o600); err != nil {
		log.Fatal(err)
	}
	cfg := filepath.Join(filepath.Dir(*socket), "session.json")
	if err := os.WriteFile(cfg, sessionConfig(*socket), 0o600); err != nil {
		log.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				if ctx.Err() == nil {
					log.Print(err)
				}
				return
			}
			go func() {
				if err := serve(c, s.emit); err != nil {
					log.Print(err)
				}
			}()
		}
	}()

	a := attacher{runsc: *runsc, root: *root, config: cfg, emit: s.emit, failed: map[string]bool{}}
	a.run(ctx, true) // sessions from an earlier run point at a listener that no longer exists
	t := time.NewTicker(*interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.run(ctx, false)
		}
	}
}

func sessionConfig(socket string) []byte {
	ctx := []string{"time", "group_id", "parent_thread_group_id", "container_id", "cwd", "process_name", "is_exec_session"}
	point := func(name string, optional ...string) map[string]any {
		p := map[string]any{"name": name, "context_fields": ctx}
		if len(optional) > 0 {
			p["optional_fields"] = optional
		}
		return p
	}
	b, _ := json.Marshal(map[string]any{"trace_session": map[string]any{
		"name": runscSession,
		"points": []any{
			point("sentry/execve"),
			point("syscall/open/exit"),
			point("syscall/openat/exit", "fd_path"),
			point("syscall/creat/exit"),
			point("syscall/connect/exit"),
		},
		"sinks": []any{map[string]any{"name": "remote", "config": map[string]any{"endpoint": socket}}},
	}})
	return b
}

type attacher struct {
	runsc, root, config string
	emit                func(event)
	failed              map[string]bool
}

// run attaches a session to each sandbox that has none. A remote sink never reconnects, so after a restart
// of this adapter force replaces every session.
// shortcut: a sandbox that starts between two checks runs untraced for up to one interval; add
// --pod-init-config to the runsc runtime if that gap matters.
func (a *attacher) run(ctx context.Context, force bool) {
	ids, err := sandboxes(a.root)
	if err != nil {
		log.Print(err)
		return
	}
	for _, id := range ids {
		if !force {
			out, err := exec.CommandContext(ctx, a.runsc, "--root", a.root, "trace", "list", id).CombinedOutput()
			if err != nil || !bytes.Contains(out, []byte("SESSIONS (0)")) {
				continue
			}
		}
		args := []string{"--root", a.root, "trace", "create", "--config", a.config}
		if force {
			args = append(args, "--force")
		}
		out, err := exec.CommandContext(ctx, a.runsc, append(args, id)...).CombinedOutput()
		fields := map[string]any{"container.id": short(id)}
		if err != nil {
			if !a.failed[id] {
				fields["error"] = clip(strings.TrimSpace(string(out)) + ": " + err.Error())
				a.emit(event{Rule: "gVisor trace session not attached", Priority: "Error", Output: "gVisor trace session not attached to container " + short(id), Fields: fields})
			}
			a.failed[id] = true
			continue
		}
		delete(a.failed, id)
		a.emit(event{Rule: "gVisor trace session attached", Priority: "Informational", Output: "gVisor trace session attached to container " + short(id), Fields: fields})
	}
}

// sandboxes lists the root container of each runsc sandbox.
func sandboxes(root string) ([]string, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, e := range entries {
		if m := stateFile.FindStringSubmatch(e.Name()); m != nil && m[1] == m[2] {
			ids = append(ids, m[1])
		}
	}
	sort.Strings(ids)
	return ids, nil
}

// serve answers one sandbox's handshake and turns its points into events until the sandbox closes the socket.
func serve(c net.Conn, emit func(event)) error {
	defer c.Close()
	buf := make([]byte, maxMessage)
	if _, err := c.Read(buf); err != nil {
		return fmt.Errorf("trace handshake: %w", err)
	}
	if _, err := c.Write(protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), wireVersion)); err != nil {
		return fmt.Errorf("trace handshake: %w", err)
	}
	var dropped uint32
	for {
		n, err := c.Read(buf)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if n < headerSize {
			continue
		}
		hsize := int(binary.LittleEndian.Uint16(buf))
		kind := binary.LittleEndian.Uint16(buf[2:])
		if d := binary.LittleEndian.Uint32(buf[4:]); d != dropped {
			emit(event{Rule: "gVisor trace points dropped", Priority: "Warning", Output: fmt.Sprintf("gVisor dropped %d trace points", d-dropped), Fields: map[string]any{"gvisor.dropped": d - dropped}})
			dropped = d
		}
		if hsize < headerSize || hsize > n {
			continue
		}
		m, err := parse(buf[hsize:n])
		if err != nil {
			emit(event{Rule: "gVisor trace point not decoded", Priority: "Warning", Output: "gVisor trace point not decoded", Fields: map[string]any{"gvisor.message_type": kind, "error": err.Error()}})
			continue
		}
		if e, ok := classify(kind, m); ok {
			emit(e)
		}
	}
}

type pb map[protowire.Number][]any // values are uint64 or []byte

func parse(b []byte) (pb, error) {
	m := pb{}
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		var v any
		switch typ {
		case protowire.VarintType:
			v, n = protowire.ConsumeVarint(b)
		case protowire.BytesType:
			v, n = protowire.ConsumeBytes(b)
		default:
			n = protowire.ConsumeFieldValue(num, typ, b)
		}
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		if v != nil {
			m[num] = append(m[num], v)
		}
	}
	return m, nil
}

func (m pb) u(n protowire.Number) uint64 {
	if v, ok := m[n]; ok {
		if x, ok := v[len(v)-1].(uint64); ok {
			return x
		}
	}
	return 0
}

func (m pb) b(n protowire.Number) []byte {
	if v, ok := m[n]; ok {
		if x, ok := v[len(v)-1].([]byte); ok {
			return x
		}
	}
	return nil
}

func (m pb) str(n protowire.Number) string { return string(m.b(n)) }

func (m pb) msg(n protowire.Number) pb {
	sub, err := parse(m.b(n))
	if err != nil {
		return pb{}
	}
	return sub
}

// classify maps one point to an event. Writes and connections from exec sessions (Docker healthchecks and
// operator docker exec) come from the host side, so only their process starts are kept.
func classify(kind uint16, m pb) (event, bool) {
	ctx := m.msg(1)
	cid := short(ctx.str(6))
	exe := ctx.u(11) != 0
	fields := map[string]any{
		"container.id":         cid,
		"proc.name":            ctx.str(9),
		"proc.pid":             int32(ctx.u(4)),
		"proc.ppid":            int32(ctx.u(10)),
		"proc.cwd":             ctx.str(8),
		"proc.is_exec_session": exe,
	}
	e := event{Fields: fields}
	if ns := int64(ctx.u(1)); ns > 0 {
		e.Time = time.Unix(0, ns).UTC().Format(falcoTimestamp)
	}
	switch kind {
	case msgExecve:
		var argv []string
		for _, a := range m[3] {
			if s, ok := a.([]byte); ok {
				argv = append(argv, string(s))
			}
		}
		fields["proc.exepath"] = m.str(2)
		fields["proc.cmdline"] = clip(strings.Join(argv, " "))
		e.Rule, e.Priority = "gVisor sandbox process start", "Critical"
		if exe {
			e.Priority = "Notice"
		}
		e.Output = fmt.Sprintf("Process started in gVisor sandbox (container=%s exe=%s parent=%s exec_session=%t)", cid, m.str(2), ctx.str(9), exe)
		return e, true
	case msgOpen:
		flags := m.u(7)
		if flags&(linuxOWronly|linuxORdwr|linuxOCreat|linuxOTrunc) == 0 || exe {
			return e, false
		}
		name := m.str(6)
		if !path.IsAbs(name) {
			dir := m.str(5)
			if dir == "" {
				dir = ctx.str(8)
			}
			name = path.Join(dir, name)
		}
		for _, p := range quietWrites {
			if strings.HasPrefix(name, p) {
				return e, false
			}
		}
		res := result(m)
		fields["fd.name"], fields["evt.arg.flags"], fields["evt.res"] = clip(name), flags, res
		e.Rule, e.Priority = "gVisor sandbox file opened for write", "Warning"
		// The public log export publishes output; the file name and peer address stay in output_fields.
		e.Output = fmt.Sprintf("File opened for write in gVisor sandbox (container=%s flags=%#o res=%s proc=%s)", cid, flags, res, ctx.str(9))
		return e, true
	case msgConnect:
		addr, ok := sockaddr(m.b(6))
		if !ok || exe || addr.Addr().IsLoopback() {
			return e, false
		}
		res := result(m)
		fields["fd.sip"], fields["fd.sport"], fields["evt.res"] = addr.Addr().String(), addr.Port(), res
		e.Rule, e.Priority = "gVisor sandbox outbound connection", "Warning"
		e.Output = fmt.Sprintf("Outbound connection from gVisor sandbox (container=%s port=%d res=%s proc=%s)", cid, addr.Port(), res, ctx.str(9))
		return e, true
	}
	return e, false
}

// result renders the syscall exit as Falco does: the return value, or the errno name on failure.
func result(m pb) string {
	exit := m.msg(2)
	if errno := exit.u(2); errno != 0 {
		return syscall.Errno(errno).Error()
	}
	return fmt.Sprint(int64(exit.u(1)))
}

func sockaddr(b []byte) (netip.AddrPort, bool) {
	if len(b) < 4 {
		return netip.AddrPort{}, false
	}
	port := binary.BigEndian.Uint16(b[2:])
	switch binary.LittleEndian.Uint16(b) {
	case linuxAFInet:
		if len(b) >= 8 {
			return netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), port), true
		}
	case linuxAFInet6:
		if len(b) >= 24 {
			return netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[8:24])).Unmap(), port), true
		}
	}
	return netip.AddrPort{}, false
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func clip(s string) string {
	if len(s) > maxText {
		return s[:maxText]
	}
	return s
}
