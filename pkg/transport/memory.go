package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sync"
)

// ErrNoInterface reports that no local interface owns the source address used for a network key.
var ErrNoInterface = errors.New("transport: no local interface for the route to the relay")

// memoryVersion is the cache file format version.
const memoryVersion = 1

// FilePathMemory is a PathMemory kept in a small JSON file, so that a restarted daemon skips the
// race on the networks it has seen. Keys are the network fingerprints from LocalNetworkKey.
// Writes are best effort: Remember never blocks a connection, and a failed write is kept in Err.
type FilePathMemory struct {
	path string

	mu       sync.Mutex
	networks map[string]Kind
	err      error
}

type memoryFile struct {
	Version  int             `json:"version"`
	Networks map[string]Kind `json:"networks"`
}

// OpenPathMemory loads the cache at path. A missing file is an empty cache. An unreadable or
// corrupt file is ignored: the returned memory is usable, and the error reports what was dropped.
func OpenPathMemory(path string) (*FilePathMemory, error) {
	m := &FilePathMemory{path: path, networks: make(map[string]Kind)}
	raw, err := os.ReadFile(filepath.Clean(path))
	if errors.Is(err, fs.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return m, fmt.Errorf("read path memory: %w", err)
	}
	var f memoryFile
	if err := json.Unmarshal(raw, &f); err != nil || f.Version != memoryVersion {
		return m, errors.New("path memory: unreadable cache ignored")
	}
	for network, kind := range f.Networks {
		if validKind(kind) {
			m.networks[network] = kind
		}
	}
	return m, nil
}

// Preferred returns the transport that last connected on network.
func (m *FilePathMemory) Preferred(network string) (Kind, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	kind, ok := m.networks[network]
	return kind, ok
}

// Remember records kind for network and writes the cache file when it changed.
func (m *FilePathMemory) Remember(network string, kind Kind) {
	if network == "" || !validKind(kind) {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.networks[network] == kind {
		return
	}
	m.networks[network] = kind
	m.err = m.saveLocked()
}

// Err returns the error of the last failed write, or nil.
func (m *FilePathMemory) Err() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.err
}

// saveLocked writes the cache atomically: a temporary file in the same directory, then rename.
func (m *FilePathMemory) saveLocked() error {
	raw, err := json.Marshal(memoryFile{Version: memoryVersion, Networks: m.networks})
	if err != nil {
		return err
	}
	dir := filepath.Dir(m.path)
	tmp, err := os.CreateTemp(dir, ".path-memory-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	_, werr := tmp.Write(raw)
	cerr := tmp.Close()
	if err := errors.Join(werr, cerr); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, m.path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func validKind(k Kind) bool {
	return k == KindQUIC || k == KindTCP || k == KindWS
}

// LocalNetworkKey names the network this host uses to reach addr: the interface that owns the
// source address of the route, plus that interface's subnet. It is SSID-agnostic, so a laptop
// that changes Wi-Fi networks on the same subnet keeps its memory. No packet is sent.
func LocalNetworkKey(ctx context.Context, addr string) (string, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	local, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return "", ErrNoInterface
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, ifc := range ifaces {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || !ipnet.Contains(local.IP) {
				continue
			}
			subnet := &net.IPNet{IP: ipnet.IP.Mask(ipnet.Mask), Mask: ipnet.Mask}
			return ifc.Name + " " + subnet.String(), nil
		}
	}
	return "", ErrNoInterface
}
