package internal

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/client/iface"
	"github.com/netbirdio/netbird/client/iface/wgaddr"
	"github.com/netbirdio/netbird/client/internal/dns"
	"github.com/netbirdio/netbird/client/internal/mapcache"
	"github.com/netbirdio/netbird/client/internal/peer"
	mgmt "github.com/netbirdio/netbird/shared/management/client"
	"github.com/netbirdio/netbird/shared/management/goatroot"
	sharedgrpc "github.com/netbirdio/netbird/shared/management/grpc"
	"github.com/netbirdio/netbird/shared/management/mapsign"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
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

// TestUsableCachedMap covers the refusals at start: a map older than the
// bound, a map for another management URL or peer key, and an invalid bound.
func TestUsableCachedMap(t *testing.T) {
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	binding := mapcache.Binding{ManagementURL: "https://management.example:443", PeerKey: key.PublicKey().String()}

	writeAged := func(t *testing.T, path string, age time.Duration) {
		t.Helper()
		past := &staticClock{wall: time.Now().Add(-age)}
		s := mapcache.NewStore(path, binding, past)
		require.NoError(t, s.SaveMap(&mgmProto.NetworkMap{Serial: 1}, nil))
	}

	t.Run("inside the bound", func(t *testing.T) {
		t.Setenv(mapcache.EnvMaxAge, "2h")
		path := filepath.Join(t.TempDir(), "state.goat-map.json")
		writeAged(t, path, time.Hour)
		assert.NotNil(t, usableCachedMap(path, binding, envTrustConfig(t)))
	})

	t.Run("older than the bound is refused and deleted", func(t *testing.T) {
		t.Setenv(mapcache.EnvMaxAge, "1h")
		path := filepath.Join(t.TempDir(), "state.goat-map.json")
		writeAged(t, path, 2*time.Hour)
		assert.Nil(t, usableCachedMap(path, binding, envTrustConfig(t)))
		_, err := os.Stat(path)
		assert.True(t, errors.Is(err, os.ErrNotExist))
	})

	t.Run("another management URL is refused", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "state.goat-map.json")
		writeAged(t, path, time.Minute)
		other := binding
		other.ManagementURL = "https://other.example:443"
		assert.Nil(t, usableCachedMap(path, other, envTrustConfig(t)))
	})

	t.Run("another peer key is refused", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "state.goat-map.json")
		writeAged(t, path, time.Minute)
		other := binding
		other.PeerKey = "other"
		assert.Nil(t, usableCachedMap(path, other, envTrustConfig(t)))
	})

	t.Run("an invalid bound refuses every cache", func(t *testing.T) {
		t.Setenv(mapcache.EnvMaxAge, "10m")
		path := filepath.Join(t.TempDir(), "state.goat-map.json")
		writeAged(t, path, time.Second)
		assert.Nil(t, usableCachedMap(path, binding, envTrustConfig(t)))
	})

	t.Run("disabled", func(t *testing.T) {
		t.Setenv(mapcache.EnvDisable, "true")
		path := filepath.Join(t.TempDir(), "state.goat-map.json")
		writeAged(t, path, time.Second)
		assert.Nil(t, usableCachedMap(path, binding, envTrustConfig(t)))
	})
}

type staticClock struct{ wall time.Time }

func (c *staticClock) Wall() time.Time { return c.wall }

func (c *staticClock) Boot() (time.Duration, string, bool) { return 0, "", false }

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

// TestEngine_NetworkMapFromSync covers the refusals of a client that holds a trust set.
func TestEngine_NetworkMapFromSync(t *testing.T) {
	wgKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	peerKey := wgKey.PublicKey().String()

	_, signerKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := mapsign.NewSigner("goatnet-test", signerKey, time.Hour)
	require.NoError(t, err)
	trust, err := mapsign.NewTrustSet("goatnet-test", signerKey.Public().(ed25519.PublicKey))
	require.NoError(t, err)

	nm := &mgmProto.NetworkMap{Serial: 3}
	signedResp := func(s *mapsign.Signer, to string) *mgmProto.SyncResponse {
		resp, err := s.SignSyncResponse(to, &mgmProto.SyncResponse{NetworkMap: nm})
		require.NoError(t, err)
		return resp
	}

	verifying := &Engine{config: &EngineConfig{WgPrivateKey: wgKey}, mapTrust: trust, mapMaxAge: time.Hour}
	open := &Engine{config: &EngineConfig{WgPrivateKey: wgKey}}

	got, signed, err := verifying.networkMapFromSync(signedResp(signer, peerKey))
	require.NoError(t, err)
	assert.Equal(t, uint64(3), got.GetSerial())
	assert.NotNil(t, signed)

	_, _, err = verifying.networkMapFromSync(&mgmProto.SyncResponse{NetworkMap: nm})
	assert.ErrorIs(t, err, mapsign.ErrUnsigned, "an unsigned map is refused")

	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	other, err := mapsign.NewSigner("goatnet-test", otherKey, time.Hour)
	require.NoError(t, err)
	_, _, err = verifying.networkMapFromSync(signedResp(other, peerKey))
	assert.ErrorIs(t, err, mapsign.ErrUnknownKey, "a map by an untrusted signer is refused")

	_, _, err = verifying.networkMapFromSync(signedResp(signer, "another-peer"))
	assert.ErrorIs(t, err, mapsign.ErrWrongPeer, "a map issued to another peer is refused")

	stale := &Engine{config: &EngineConfig{WgPrivateKey: wgKey}, mapTrust: trust, mapMaxAge: time.Millisecond}
	staleResp := signedResp(signer, peerKey)
	// Wait past the maximum age by more than the coarsest system clock tick (Windows).
	time.Sleep(50 * time.Millisecond)
	_, _, err = stale.networkMapFromSync(staleResp)
	assert.Error(t, err, "a map signed longer ago than the maximum age is refused")

	got, _, err = verifying.networkMapFromSync(&mgmProto.SyncResponse{NetbirdConfig: &mgmProto.NetbirdConfig{}})
	require.NoError(t, err, "an update without a map is not refused")
	assert.Nil(t, got)

	got, signed, err = open.networkMapFromSync(signedResp(other, peerKey))
	require.NoError(t, err, "without a trust set a signed map is opened")
	assert.Equal(t, uint64(3), got.GetSerial())
	assert.NotNil(t, signed)
	got, _, err = open.networkMapFromSync(&mgmProto.SyncResponse{NetworkMap: nm})
	require.NoError(t, err, "without a trust set an unsigned map is accepted")
	assert.Equal(t, uint64(3), got.GetSerial())

	envelope := &mgmProto.SyncResponse{
		Version:            int32(sharedgrpc.ComponentNetworkMap),
		NetworkMapEnvelope: &mgmProto.NetworkMapEnvelope{},
	}
	_, _, err = verifying.networkMapFromSync(envelope)
	assert.ErrorIs(t, err, mapsign.ErrUnsigned, "with a trust set a components envelope, which carries no signature, is refused")
	got, _, err = open.networkMapFromSync(envelope)
	require.NoError(t, err, "without a trust set a components envelope is left to the envelope decoder")
	assert.Nil(t, got)
}

func envTrustConfig(t *testing.T) *mapcache.TrustConfig {
	t.Helper()
	cfg, err := mapcache.TrustConfigFromEnv()
	require.NoError(t, err)
	return cfg
}

func rootDoc(t *testing.T, version uint64, root ed25519.PrivateKey, maxAge time.Duration, signers ...ed25519.PublicKey) *goatroot.Document {
	t.Helper()
	d := &goatroot.Document{
		Format:           goatroot.FormatVersion,
		GoatnetID:        "goatnet-test",
		Version:          version,
		RootKeys:         []goatroot.Key{goatroot.NewKey(root.Public().(ed25519.PublicKey))},
		MapMaxAgeSeconds: int64(maxAge / time.Second),
	}
	for _, k := range signers {
		d.MapSigners = append(d.MapSigners, goatroot.NewKey(k))
	}
	return d
}

func signRoot(t *testing.T, d *goatroot.Document, keys ...ed25519.PrivateKey) *goatroot.Signed {
	t.Helper()
	s, err := goatroot.Sign(d, keys...)
	require.NoError(t, err)
	return s
}

// TestEngine_ApplyRootDocument covers a client holding a root document: a newer
// version from management replaces it on disk and in the engine, adding and
// removing map signers; an older, foreign or wrongly signed version is ignored.
func TestEngine_ApplyRootDocument(t *testing.T) {
	wgKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	peerKey := wgKey.PublicKey().String()
	_, root, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, siteA, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, siteB, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pubA, pubB := siteA.Public().(ed25519.PublicKey), siteB.Public().(ed25519.PublicKey)

	v1 := signRoot(t, rootDoc(t, 1, root, 72*time.Hour, pubA), root)
	path := filepath.Join(t.TempDir(), "goatnet-root.json")
	require.NoError(t, goatroot.Store(path, v1))
	t.Setenv(mapcache.EnvRootFile, path)
	t.Setenv(mapcache.EnvMaxAge, "")
	cfg, err := mapcache.TrustConfigFromEnv()
	require.NoError(t, err)
	assert.Equal(t, 72*time.Hour, cfg.MaxAge)

	e := &Engine{
		config:         &EngineConfig{WgPrivateKey: wgKey},
		statusRecorder: peer.NewRecorder("https://mgm"),
		mapTrust:       cfg.Trust,
		mapMaxAge:      cfg.MaxAge,
		rootDoc:        cfg.Root,
		rootDocPath:    cfg.RootPath,
	}
	signerA, err := mapsign.NewSigner("goatnet-test", siteA, time.Hour)
	require.NoError(t, err)
	signerB, err := mapsign.NewSigner("goatnet-test", siteB, time.Hour)
	require.NoError(t, err)
	update := func(signer *mapsign.Signer, doc *goatroot.Signed) *mgmProto.SyncResponse {
		resp, err := signer.SignSyncResponse(peerKey, &mgmProto.SyncResponse{NetworkMap: &mgmProto.NetworkMap{Serial: 1}})
		require.NoError(t, err)
		if doc != nil {
			require.NoError(t, goatroot.Attach(resp, doc))
		}
		return resp
	}
	accepts := func(resp *mgmProto.SyncResponse) error {
		e.applyRootDocument(resp)
		_, _, err := e.networkMapFromSync(resp)
		return err
	}

	assert.ErrorIs(t, accepts(update(signerB, nil)), mapsign.ErrUnknownKey, "site B is not a signer in version 1")

	v2 := signRoot(t, rootDoc(t, 2, root, 24*time.Hour, pubA, pubB), root)
	require.NoError(t, accepts(update(signerB, v2)), "version 2 adds site B in the same update")
	assert.Equal(t, uint64(2), e.rootDoc.Doc().Version)
	assert.Equal(t, 24*time.Hour, e.mapMaxAge, "the maximum age follows the root document")
	onDisk, err := goatroot.Load(path)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), onDisk.Doc().Version, "version 2 is written to the held file")

	stale := signRoot(t, rootDoc(t, 1, root, 72*time.Hour, pubA), root)
	e.applyRootDocument(update(signerA, stale))
	assert.Equal(t, uint64(2), e.rootDoc.Doc().Version, "an older version is ignored")

	_, intruder, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	forged := signRoot(t, rootDoc(t, 9, intruder, 720*time.Hour, intruder.Public().(ed25519.PublicKey)), intruder)
	e.applyRootDocument(update(signerA, forged))
	assert.Equal(t, uint64(2), e.rootDoc.Doc().Version, "a version not signed by a held root key is ignored")

	// Version 3 severs site A: its maps are refused from then on.
	v3 := signRoot(t, rootDoc(t, 3, root, 24*time.Hour, pubB), root)
	assert.ErrorIs(t, accepts(update(signerA, v3)), mapsign.ErrUnknownKey, "site A's map is refused once version 3 removes it")
	require.NoError(t, accepts(update(signerB, nil)))

	// A client-declared maximum age only shortens the document's.
	e.mapMaxAgeOverride = 2 * time.Hour
	assert.Equal(t, 2*time.Hour, EffectiveMapMaxAge(v3.Doc(), e.mapMaxAgeOverride))
	assert.Equal(t, 24*time.Hour, EffectiveMapMaxAge(v3.Doc(), 48*time.Hour))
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
