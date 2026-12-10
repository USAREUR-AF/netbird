package internal

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/client/internal/mapcache"
	"github.com/netbirdio/netbird/client/internal/peer"
	"github.com/netbirdio/netbird/shared/management/goatroot"
	sharedgrpc "github.com/netbirdio/netbird/shared/management/grpc"
	"github.com/netbirdio/netbird/shared/management/mapsign"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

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
