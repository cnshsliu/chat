package main

import (
	"net/http"
	"sync"
	"testing"

	"github.com/tinode/chat/server/store/types"
)

func subscribeReply(t *testing.T, original string) *int {
	t.Helper()
	globals.hub = &Hub{routeCli: make(chan *ClientComMessage, 1), routeSrv: make(chan *ServerComMessage, 1),
		join: make(chan *ClientComMessage, 1), topics: &sync.Map{}}
	s := &Session{
		sid: "sid-channels", uid: types.Uid(1), ver: 22, authLvl: 10,
		subs: make(map[string]*Subscription), send: make(chan any, 10), detach: make(chan string, 10),
		inflightReqs: newBoundedWaitGroup(1),
	}
	var wg sync.WaitGroup
	r := responses{}
	wg.Add(1)
	go s.testWriteLoop(&r, &wg)

	s.subscribe(&ClientComMessage{
		AsUser: types.Uid(1).UserId(), Original: original,
		Sub: &MsgClientSub{Id: "1", Topic: original}, Timestamp: types.TimeNow(),
	})
	close(s.send)
	wg.Wait()
	if len(r.messages) == 0 {
		return nil
	}
	code := r.messages[0].(*ServerComMessage).Ctrl.Code
	return &code
}

// Channels are off by default: neither creating one nor reading one works.
func TestChannelsDisabledByDefault(t *testing.T) {
	for name, original := range map[string]string{"create": "nchABC", "read": "chnABC"} {
		code := subscribeReply(t, original)
		if code == nil || *code != http.StatusForbidden {
			t.Errorf("%s a channel with channels disabled: expected 403, got %v", name, code)
		}
	}
}

func TestChannelsEnabled(t *testing.T) {
	globals.enableChannels = true
	defer func() { globals.enableChannels = false }()
	for name, original := range map[string]string{"create": "nchABC", "read": "chnABC"} {
		if code := subscribeReply(t, original); code != nil && *code == http.StatusForbidden {
			t.Errorf("%s a channel with channels enabled: must not be refused as forbidden", name)
		}
	}
}

// Ordinary groups are not affected by the switch.
func TestGroupsUnaffectedByChannelSwitch(t *testing.T) {
	globals.enableChannels = false
	if code := subscribeReply(t, "new"); code != nil && *code == http.StatusForbidden {
		t.Error("creating a group must not be affected by the channel switch")
	}
}
