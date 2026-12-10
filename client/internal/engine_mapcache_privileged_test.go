//go:build privileged

package internal

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/client/internal/mapcache"
	"github.com/netbirdio/netbird/client/system"
	"github.com/netbirdio/netbird/management/internals/server/config"
	mgmt "github.com/netbirdio/netbird/shared/management/client"
	"github.com/netbirdio/netbird/shared/management/goatroot"
	"github.com/netbirdio/netbird/shared/management/mapsign"
	"github.com/netbirdio/netbird/util"
)

// TestEngine_StartFromCachedMap restarts one of two connected peers while
// management and signal are unreachable. The restarted peer starts from its
// cached network map, WireGuard completes a handshake on the last direct
// endpoint in both directions, and the first map from management replaces the
// cached one when management is reachable again.
func TestEngine_StartFromCachedMap(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs Linux WireGuard interfaces")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root to create WireGuard interfaces")
	}

	ctx, cancel := context.WithCancel(CtxInitState(context.Background()))
	defer cancel()

	sigServer, signalAddr, err := startSignal(t)
	require.NoError(t, err)
	defer sigServer.Stop()
	mgmtServer, mgmtAddr, err := startManagement(t, t.TempDir(), "../testdata/store.sql")
	require.NoError(t, err)
	defer mgmtServer.GracefulStop()

	mgmtGate := newTCPGate(t, mgmtAddr)
	signalGate := newTCPGate(t, signalAddr)

	setupKey := "A2C8E62B-38F5-4553-B31E-DD66C696CEBB"
	dir := t.TempDir()
	peers := make([]*cacheTestPeer, 2)
	for i := range peers {
		key, err := wgtypes.GeneratePrivateKey()
		require.NoError(t, err)
		reg, err := mgmt.NewClient(ctx, mgmtGate.addr, key, false)
		require.NoError(t, err)
		resp, err := reg.Register(setupKey, "", system.GetInfo(ctx), nil, nil)
		require.NoError(t, err)
		_ = reg.Close()

		peers[i] = &cacheTestPeer{
			key:       key,
			index:     i,
			address:   resp.GetPeerConfig().GetAddress(),
			cachePath: filepath.Join(dir, fmt.Sprintf("peer%d.goat-map.json", i)),
			binding:   mapcache.Binding{ManagementURL: "http://" + mgmtGate.addr, PeerKey: key.PublicKey().String()},
		}
		peers[i].start(t, ctx, mgmtGate.addr, signalGate.addr, nil)
	}
	a, b := peers[0], peers[1]
	defer a.stop(t)
	defer b.stop(t)

	// 1. Both peers connect over ICE and record each other's direct endpoint.
	waitFor(t, 60*time.Second, "both peers connected", func() bool {
		return getConnectedPeers(a.engine) == 1 && getConnectedPeers(b.engine) == 1
	})
	var cachedEndpoint string
	waitFor(t, 30*time.Second, "peer A's cache to hold peer B's direct endpoint", func() bool {
		e, err := mapcache.Load(a.cachePath)
		if err != nil {
			return false
		}
		cachedEndpoint = e.Endpoints[b.key.PublicKey().String()]
		return cachedEndpoint != ""
	})
	t.Logf("peer A cached peer B's direct endpoint %s", cachedEndpoint)

	// 2. Management and signal become unreachable. Peer A stops; peer B notices.
	mgmtGate.down()
	signalGate.down()
	a.stop(t)
	waitFor(t, 60*time.Second, "peer B to see peer A disconnected", func() bool {
		return getConnectedPeers(b.engine) == 0
	})

	// 3. Peer A restarts from its cached map, with management and signal still unreachable.
	entry, err := mapcache.LoadUsable(a.cachePath, a.binding, mapcache.DefaultMaxAge, mapcache.SystemClock, nil)
	require.NoError(t, err, "the cached map is usable")
	restartedAt := time.Now()
	a.start(t, ctx, mgmtGate.addr, signalGate.addr, entry)
	assert.True(t, a.engine.RunningFromCache(), "peer A runs from the cached map")
	assert.Equal(t, 1, getPeers(a.engine), "peer A has peer B from the cached map")

	// 4. WireGuard completes a handshake on the cached direct endpoint, in both directions.
	waitFor(t, 60*time.Second, "a WireGuard handshake between A and B after the restart", func() bool {
		endpointAB, handshakeAB, foundAB := a.wgPeer(b.key)
		_, handshakeBA, foundBA := b.wgPeer(a.key)
		return foundAB && foundBA && endpointAB == cachedEndpoint && handshakeAB.After(restartedAt) && handshakeBA.After(restartedAt)
	})
	endpointAB, handshakeAB, _ := a.wgPeer(b.key)
	_, handshakeBA, _ := b.wgPeer(a.key)
	t.Logf("after restart: A->B endpoint %s handshake +%s; B->A handshake +%s; 1 of 1 peers reached directly",
		endpointAB, handshakeAB.Sub(restartedAt).Round(time.Millisecond), handshakeBA.Sub(restartedAt).Round(time.Millisecond))
	assert.False(t, managementReachable(a.engine), "management was unreachable throughout")

	before, err := mapcache.Load(a.cachePath)
	require.NoError(t, err)

	// 5. Management and signal come back: the first map from management replaces the cached one.
	mgmtGate.up(t)
	signalGate.up(t)
	waitFor(t, 90*time.Second, "peer A to apply a map from management", func() bool {
		return !a.engine.RunningFromCache()
	})
	waitFor(t, 30*time.Second, "peer A's cache to be rewritten from the fresh map", func() bool {
		after, err := mapcache.Load(a.cachePath)
		return err == nil && after.ReceivedWall.After(before.ReceivedWall)
	})
	waitFor(t, 90*time.Second, "both peers connected again over ICE", func() bool {
		return getConnectedPeers(a.engine) == 1 && getConnectedPeers(b.engine) == 1
	})
}

// TestEngine_SignedMaps runs two peers against a management that signs every
// map. The peers verify every map and cache it signed; management re-signs on
// the refresh interval; a restart from the signed cache with management and
// signal unreachable reaches the other peer directly; when the last verified
// map passes the maximum age the running engine removes its peers, and a fresh
// verified map restores them.
func TestEngine_SignedMaps(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs Linux WireGuard interfaces")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root to create WireGuard interfaces")
	}

	ctx, cancel := context.WithCancel(CtxInitState(context.Background()))
	defer cancel()

	dir := t.TempDir()
	keyPath, signerPub := writeSigningKey(t, dir)
	trust, err := mapsign.NewTrustSet("goatnet-test", signerPub)
	require.NoError(t, err)
	const refresh = 2 * time.Second

	sigServer, signalAddr, err := startSignal(t)
	require.NoError(t, err)
	defer sigServer.Stop()
	mgmtServer, mgmtAddr, err := startManagementWithConfig(t, t.TempDir(), "../testdata/store.sql", func(c *config.Config) {
		c.GoatMapSigning = &config.GoatMapSigning{GoatnetID: "goatnet-test", KeyFile: keyPath, RefreshInterval: util.Duration{Duration: refresh}}
	})
	require.NoError(t, err)
	defer mgmtServer.GracefulStop()

	mgmtGate := newTCPGate(t, mgmtAddr)
	signalGate := newTCPGate(t, signalAddr)

	setupKey := "A2C8E62B-38F5-4553-B31E-DD66C696CEBB"
	peers := make([]*cacheTestPeer, 2)
	for i := range peers {
		key, err := wgtypes.GeneratePrivateKey()
		require.NoError(t, err)
		reg, err := mgmt.NewClient(ctx, mgmtGate.addr, key, false)
		require.NoError(t, err)
		resp, err := reg.Register(setupKey, "", system.GetInfo(ctx), nil, nil)
		require.NoError(t, err)
		_ = reg.Close()

		peers[i] = &cacheTestPeer{
			key:       key,
			index:     10 + i,
			address:   resp.GetPeerConfig().GetAddress(),
			cachePath: filepath.Join(dir, fmt.Sprintf("peer%d.goat-map.json", i)),
			binding:   mapcache.Binding{ManagementURL: "http://" + mgmtGate.addr, PeerKey: key.PublicKey().String()},
			trust:     trust,
		}
		peers[i].start(t, ctx, mgmtGate.addr, signalGate.addr, nil)
	}
	a, b := peers[0], peers[1]
	defer a.stop(t)
	defer b.stop(t)

	// 1. Signed maps apply: both peers connect.
	waitFor(t, 60*time.Second, "both peers connected on signed maps", func() bool {
		return getConnectedPeers(a.engine) == 1 && getConnectedPeers(b.engine) == 1
	})

	// 2. The cache holds the map only inside the signed envelope, and it verifies.
	var cachedEndpoint string
	waitFor(t, 30*time.Second, "peer A's signed cache to hold peer B's direct endpoint", func() bool {
		e, err := mapcache.Load(a.cachePath)
		if err != nil {
			return false
		}
		cachedEndpoint = e.Endpoints[b.key.PublicKey().String()]
		return cachedEndpoint != "" && len(e.SignedMap) > 0 && len(e.NetworkMap) == 0
	})
	first, err := mapcache.LoadUsable(a.cachePath, a.binding, mapcache.DefaultMaxAge, mapcache.SystemClock, trust)
	require.NoError(t, err, "the signed cache verifies against the trust set")

	// 3. Management re-signs the map on the refresh interval while nothing changes.
	issuedAt := func(e *mapcache.Entry) time.Time {
		signed, err := e.Signed()
		require.NoError(t, err)
		env, err := mapsign.Open(signed)
		require.NoError(t, err)
		return env.IssuedAt()
	}
	firstIssued := issuedAt(first)
	refreshes := 0
	waitFor(t, 30*time.Second, "two refreshed signatures", func() bool {
		e, err := mapcache.Load(a.cachePath)
		if err != nil || len(e.SignedMap) == 0 {
			return false
		}
		if at := issuedAt(e); at.After(firstIssued) {
			refreshes++
			firstIssued = at
		}
		return refreshes >= 2
	})
	t.Logf("management re-signed peer A's map %d times at a %s refresh interval", refreshes, refresh)

	// 4. Management and signal become unreachable; peer A restarts from the signed cache.
	mgmtGate.down()
	signalGate.down()
	a.stop(t)
	waitFor(t, 60*time.Second, "peer B to see peer A disconnected", func() bool {
		return getConnectedPeers(b.engine) == 0
	})
	entry, err := mapcache.LoadUsable(a.cachePath, a.binding, mapcache.DefaultMaxAge, mapcache.SystemClock, trust)
	require.NoError(t, err)
	age, err := entry.Age(mapcache.SystemClock)
	require.NoError(t, err)
	// The restarted engine trusts its map for 10 s more than the map's age, checked every 250 ms.
	a.maxAge = age + 10*time.Second
	a.ageCheck = 250 * time.Millisecond
	restartedAt := time.Now()
	a.start(t, ctx, mgmtGate.addr, signalGate.addr, entry)
	waitFor(t, 30*time.Second, "a WireGuard handshake between A and B from the signed cache", func() bool {
		endpointAB, handshakeAB, foundAB := a.wgPeer(b.key)
		_, handshakeBA, foundBA := b.wgPeer(a.key)
		return foundAB && foundBA && endpointAB == cachedEndpoint && handshakeAB.After(restartedAt) && handshakeBA.After(restartedAt)
	})
	t.Logf("restart from the signed cache: handshake on %s within %s", cachedEndpoint, time.Since(restartedAt).Round(time.Millisecond))

	// 5. The last verified map passes the maximum age: the running engine removes its peers.
	waitFor(t, 30*time.Second, "peer A to remove its peers when its map expires", func() bool {
		_, _, ok := a.wgPeer(b.key)
		return getPeers(a.engine) == 0 && !ok
	})
	t.Logf("peer A removed its peers %s after the restart (maximum age %s)", time.Since(restartedAt).Round(time.Second), a.maxAge.Round(time.Second))

	// 6. Management comes back: a fresh verified map restores the peers.
	mgmtGate.up(t)
	signalGate.up(t)
	waitFor(t, 90*time.Second, "peer A to restore its peers from a fresh verified map", func() bool {
		return getPeers(a.engine) == 1
	})
	waitFor(t, 90*time.Second, "both peers connected again", func() bool {
		return getConnectedPeers(a.engine) == 1 && getConnectedPeers(b.engine) == 1
	})
}

// TestEngine_RootDocument runs two peers that hold version 1 of a goatnet root
// document against a management that signs with site A's key and serves the
// root document from a file. Version 2 (adding site B) reaches both peers and
// is written to their held files. Version 3 removes site A: the peers take it
// and from then on refuse site A's maps, so their last verified map stops
// advancing while management keeps sending maps.
func TestEngine_RootDocument(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs Linux WireGuard interfaces")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root to create WireGuard interfaces")
	}

	ctx, cancel := context.WithCancel(CtxInitState(context.Background()))
	defer cancel()

	dir := t.TempDir()
	keyPath, pubA := writeSigningKey(t, dir)
	_, root, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pubB, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	v1 := signRoot(t, rootDoc(t, 1, root, 72*time.Hour, pubA), root)
	v2 := signRoot(t, rootDoc(t, 2, root, 72*time.Hour, pubA, pubB), root)
	v3 := signRoot(t, rootDoc(t, 3, root, 72*time.Hour, pubB), root)
	served := filepath.Join(dir, "served-root.json")
	require.NoError(t, goatroot.Store(served, v2))

	const refresh = 2 * time.Second
	sigServer, signalAddr, err := startSignal(t)
	require.NoError(t, err)
	defer sigServer.Stop()
	mgmtServer, mgmtAddr, err := startManagementWithConfig(t, t.TempDir(), "../testdata/store.sql", func(c *config.Config) {
		c.GoatMapSigning = &config.GoatMapSigning{GoatnetID: "goatnet-test", KeyFile: keyPath, RefreshInterval: util.Duration{Duration: refresh}, RootDocumentFile: served}
	})
	require.NoError(t, err)
	defer mgmtServer.GracefulStop()

	setupKey := "A2C8E62B-38F5-4553-B31E-DD66C696CEBB"
	peers := make([]*cacheTestPeer, 2)
	for i := range peers {
		key, err := wgtypes.GeneratePrivateKey()
		require.NoError(t, err)
		reg, err := mgmt.NewClient(ctx, mgmtAddr, key, false)
		require.NoError(t, err)
		resp, err := reg.Register(setupKey, "", system.GetInfo(ctx), nil, nil)
		require.NoError(t, err)
		_ = reg.Close()

		rootPath := filepath.Join(dir, fmt.Sprintf("peer%d-root.json", i))
		require.NoError(t, goatroot.Store(rootPath, v1))
		held, err := goatroot.Load(rootPath)
		require.NoError(t, err)
		trust, err := held.Doc().TrustSet()
		require.NoError(t, err)
		peers[i] = &cacheTestPeer{
			key:       key,
			index:     20 + i,
			address:   resp.GetPeerConfig().GetAddress(),
			cachePath: filepath.Join(dir, fmt.Sprintf("peer%d.goat-map.json", i)),
			binding:   mapcache.Binding{ManagementURL: "http://" + mgmtAddr, PeerKey: key.PublicKey().String()},
			trust:     trust,
			root:      held,
			rootPath:  rootPath,
		}
		peers[i].start(t, ctx, mgmtAddr, signalAddr, nil)
	}
	defer peers[0].stop(t)
	defer peers[1].stop(t)

	// 1. Version 2 reaches both peers, is written to their held files, and the peers connect.
	waitFor(t, 60*time.Second, "both peers to hold root document version 2 and connect", func() bool {
		return heldRootVersion(peers[0].engine) == 2 && heldRootVersion(peers[1].engine) == 2 &&
			getConnectedPeers(peers[0].engine) == 1 && getConnectedPeers(peers[1].engine) == 1
	})
	for i, p := range peers {
		onDisk, err := goatroot.Load(p.rootPath)
		require.NoError(t, err)
		assert.Equal(t, uint64(2), onDisk.Doc().Version, "peer %d wrote version 2", i)
	}

	// 2. Management serves version 3, which removes site A, the key it signs with.
	require.NoError(t, goatroot.Store(served, v3))
	waitFor(t, 30*time.Second, "both peers to hold root document version 3", func() bool {
		return heldRootVersion(peers[0].engine) == 3 && heldRootVersion(peers[1].engine) == 3
	})
	severedAt := []time.Time{lastVerifiedMap(peers[0].engine), lastVerifiedMap(peers[1].engine)}

	// 3. Over three refresh intervals management keeps sending site A's maps; neither peer verifies one.
	time.Sleep(3*refresh + refresh/2)
	for i, p := range peers {
		assert.Equal(t, severedAt[i], lastVerifiedMap(p.engine), "peer %d verified no map signed by the removed site", i)
	}
	t.Logf("root document versions 1 -> 2 -> 3 applied on 2 of 2 peers; 0 maps from the removed signer verified over %s", 3*refresh+refresh/2)
}
