//go:build privileged

package internal

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/client/iface"
	"github.com/netbirdio/netbird/client/iface/wgaddr"
	"github.com/netbirdio/netbird/client/internal/dns"
	"github.com/netbirdio/netbird/client/internal/mapcache"
	"github.com/netbirdio/netbird/client/internal/peer"
	mgmt "github.com/netbirdio/netbird/shared/management/client"
	"github.com/netbirdio/netbird/shared/management/goatroot"
	"github.com/netbirdio/netbird/shared/management/mapsign"
	relayClient "github.com/netbirdio/netbird/shared/relay/client"
	signal "github.com/netbirdio/netbird/shared/signal/client"
)

// tcpGate forwards a local TCP address to a target and can be taken down and
// brought back on the same address, to make a service unreachable to clients
// without stopping it.
type tcpGate struct {
	addr   string
	target string

	mu    sync.Mutex
	ln    net.Listener
	conns map[net.Conn]struct{}
}

func newTCPGate(t *testing.T, target string) *tcpGate {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	g := &tcpGate{addr: ln.Addr().String(), target: target, conns: map[net.Conn]struct{}{}}
	g.serve(ln)
	t.Cleanup(g.down)
	return g
}

func (g *tcpGate) up(t *testing.T) {
	t.Helper()
	var ln net.Listener
	var err error
	for i := 0; i < 50; i++ {
		if ln, err = net.Listen("tcp", g.addr); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	require.NoError(t, err)
	g.serve(ln)
}

func (g *tcpGate) serve(ln net.Listener) {
	g.mu.Lock()
	g.ln = ln
	g.mu.Unlock()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go g.forward(c)
		}
	}()
}

func (g *tcpGate) forward(c net.Conn) {
	u, err := net.Dial("tcp", g.target)
	if err != nil {
		_ = c.Close()
		return
	}
	g.mu.Lock()
	g.conns[c] = struct{}{}
	g.conns[u] = struct{}{}
	g.mu.Unlock()
	go func() { _, _ = io.Copy(u, c); _ = u.Close() }()
	_, _ = io.Copy(c, u)
	_ = c.Close()
}

func (g *tcpGate) down() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ln != nil {
		_ = g.ln.Close()
		g.ln = nil
	}
	for c := range g.conns {
		_ = c.Close()
	}
	g.conns = map[net.Conn]struct{}{}
}

type cacheTestPeer struct {
	key       wgtypes.Key
	index     int
	address   string
	cachePath string
	binding   mapcache.Binding
	engine    *Engine
	cancel    context.CancelFunc

	// trust, maxAge and ageCheck configure map verification for the next start.
	trust    *mapsign.TrustSet
	maxAge   time.Duration
	ageCheck time.Duration
	root     *goatroot.Signed
	rootPath string
}

func (p *cacheTestPeer) ifaceName() string {
	return fmt.Sprintf("wtmc%d", p.index)
}

// start creates and starts the peer's engine. With entry set, the engine starts
// from it and its management and signal clients connect in the background.
func (p *cacheTestPeer) start(t *testing.T, parent context.Context, mgmtAddr, signalAddr string, entry *mapcache.Entry) {
	t.Helper()
	// Each engine has its own client context: an engine that loses management
	// cancels its client context, which must not stop the other peer.
	ctx, cancel := context.WithCancel(parent)
	p.cancel = cancel
	var (
		mgmClient    *mgmt.GrpcClient
		signalClient *signal.GrpcClient
		err          error
	)
	if entry != nil {
		mgmClient, err = mgmt.NewClientLazy(ctx, mgmtAddr, p.key, false)
		require.NoError(t, err)
		signalClient, err = signal.NewClientLazy(ctx, signalAddr, p.key, false)
		require.NoError(t, err)
	} else {
		mgmClient, err = mgmt.NewClient(ctx, mgmtAddr, p.key, false)
		require.NoError(t, err)
		signalClient, err = signal.NewClient(ctx, signalAddr, p.key, false)
		require.NoError(t, err)
	}

	store := mapcache.NewStore(p.cachePath, p.binding, nil)
	if entry != nil {
		store.Seed(entry)
	}

	conf := &EngineConfig{
		WgIfaceName:  p.ifaceName(),
		WgAddr:       wgaddr.MustParseWGAddress(p.address),
		WgPrivateKey: p.key,
		WgPort:       33300 + p.index,
		MTU:          iface.DefaultMTU,
	}
	relayMgr := relayClient.NewManager(ctx, nil, p.key.PublicKey().String(), iface.DefaultMTU)
	e := NewEngine(ctx, cancel, conf, EngineServices{
		SignalClient:     signalClient,
		MgmClient:        mgmClient,
		RelayManager:     relayMgr,
		StatusRecorder:   peer.NewRecorder("https://mgm"),
		MapCache:         store,
		MapTrust:         p.trust,
		MapMaxAge:        p.maxAge,
		RootDocument:     p.root,
		RootDocumentPath: p.rootPath,
	}, MobileDependency{})
	if p.ageCheck > 0 {
		e.mapAgeCheckInterval = p.ageCheck
	}
	e.ctx = ctx
	e.dnsServer = &dns.MockServer{}
	if entry != nil {
		e.SetCachedStart(entry)
	}
	require.NoError(t, e.Start(nil, nil))
	p.engine = e
}

func (p *cacheTestPeer) stop(t *testing.T) {
	t.Helper()
	if p.engine == nil {
		return
	}
	_ = p.engine.Stop()
	_ = p.engine.mgmClient.Close()
	p.cancel()
	p.engine = nil
}

// wgPeer returns the WireGuard view of remote on p's interface.
func (p *cacheTestPeer) wgPeer(remote wgtypes.Key) (endpoint string, lastHandshake time.Time, ok bool) {
	if p.engine == nil || p.engine.wgInterface == nil {
		return "", time.Time{}, false
	}
	stats, err := p.engine.wgInterface.FullStats()
	if err != nil {
		return "", time.Time{}, false
	}
	for _, wp := range stats.Peers {
		if wp.PublicKey == remote.PublicKey().String() {
			return wp.Endpoint.String(), wp.LastHandshake, true
		}
	}
	return "", time.Time{}, false
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", timeout, what)
}

func managementReachable(e *Engine) bool {
	return e.statusRecorder.GetManagementState().Connected
}

// writeSigningKey writes a new Ed25519 map signing key and returns its path and public key.
func writeSigningKey(t *testing.T, dir string) (string, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	path := filepath.Join(dir, "map-signing.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	return path, pub
}

func heldRootVersion(e *Engine) uint64 {
	e.syncMsgMux.Lock()
	defer e.syncMsgMux.Unlock()
	return e.rootDoc.Doc().Version
}

func lastVerifiedMap(e *Engine) time.Time {
	e.syncMsgMux.Lock()
	defer e.syncMsgMux.Unlock()
	return e.lastVerifiedMap
}
