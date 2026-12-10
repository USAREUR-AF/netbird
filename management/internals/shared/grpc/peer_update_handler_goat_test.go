package grpc

import (
	"context"
	"sync"
	"testing"
	"time"

	"go.uber.org/mock/gomock"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	"github.com/netbirdio/netbird/shared/management/proto"
)

// TestSendPeerUpdates_GoatSigning checks that the handler sends what the signing hook
// returns in place of the update, and calls the refresh hook on every refresh tick.
func TestSendPeerUpdates_GoatSigning(t *testing.T) {
	ctrl := gomock.NewController(t)
	secretsManager := NewMockSecretsManager(ctrl)
	updateDebouncer := NewMockDebouncer(ctrl)
	syncSender := NewMocksyncSender(ctrl)

	pu := &PeerUpdateHandler{
		peerKey:        mustGenerateKey(t),
		updates:        make(chan *network_map.UpdateMessage),
		secretsManager: secretsManager,
		encrypter:      testEncrypter{},
		debouncer:      updateDebouncer,
		srv:            syncSender,
		cleanupFunc:    func() {},
	}

	msg := network_map.UpdateMessage{Update: &proto.SyncResponse{NetworkMap: &proto.NetworkMap{Serial: 7}}}
	signed := &network_map.UpdateMessage{Update: &proto.SyncResponse{NetworkMap: &proto.NetworkMap{Serial: 7}, Checks: []*proto.Checks{{Files: []string{"signed"}}}}}

	refresh := make(chan time.Time)
	refreshed := make(chan struct{}, 1)
	pu.WithGoatSigning(func(resp *proto.SyncResponse) (*proto.SyncResponse, error) {
		if resp != msg.Update {
			t.Errorf("the signing hook got another response than the update")
		}
		return signed.Update, nil
	}, refresh, func() { refreshed <- struct{}{} })

	timeCh := make(chan time.Time)
	srvKey := mustGenerateKey(t)
	updateDebouncer.EXPECT().ProcessUpdate(gomock.Eq(&msg)).Return(true)
	updateDebouncer.EXPECT().TimerChannel().AnyTimes().Return(timeCh)
	syncSender.EXPECT().Context().AnyTimes().Return(context.TODO())
	secretsManager.EXPECT().GetWGKey().Return(srvKey, nil)
	syncSender.EXPECT().Send(pbMatcher{x: &proto.EncryptedMessage{WgPubKey: srvKey.PublicKey().String(), Body: mustMarshal(t, signed)}})
	updateDebouncer.EXPECT().Stop()

	var wg sync.WaitGroup
	wg.Go(func() { pu.HandleUpdates(context.TODO()) }) //nolint:errcheck
	refresh <- time.Now()
	select {
	case <-refreshed:
	case <-time.After(5 * time.Second):
		t.Fatal("a refresh tick did not call the refresh hook")
	}
	pu.updates <- &msg
	close(pu.updates)
	wg.Wait()
}
