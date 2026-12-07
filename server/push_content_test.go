package main

import (
	"testing"
	"time"

	"github.com/tinode/chat/server/push"
	"github.com/tinode/chat/server/store/types"
)

func pushDataForTest() (*Topic, *MsgServerData) {
	uid := types.Uid(1).UserId()
	t := &Topic{name: "grpTest", xoriginal: "grpTest", cat: types.TopicCatGrp,
		perUser: map[types.Uid]perUserData{types.Uid(1): {modeWant: types.ModeCFull, modeGiven: types.ModeCFull}}}
	return t, &MsgServerData{Topic: "grpTest", From: uid, Timestamp: time.Now(),
		Head: types.KVMap{"mime": "text/plain"}, Content: "the secret text"}
}

// By default a push notification does not carry the text of the message.
func TestPushOmitsContentByDefault(t *testing.T) {
	globals.pushIncludeContent = false
	defer func() { globals.pushIncludeContent = false }()
	topic, data := pushDataForTest()
	r := topic.pushForData(types.Uid(1), data, false)
	if r.Payload.Content != nil {
		t.Errorf("push payload must not contain the message text, got %v", r.Payload.Content)
	}
	if r.Payload.ContentType != "text/plain" || r.Payload.What != push.ActMsg {
		t.Errorf("push payload lost its metadata: %+v", r.Payload)
	}
}

func TestPushIncludesContentWhenConfigured(t *testing.T) {
	globals.pushIncludeContent = true
	defer func() { globals.pushIncludeContent = false }()
	topic, data := pushDataForTest()
	r := topic.pushForData(types.Uid(1), data, false)
	if r.Payload.Content != "the secret text" {
		t.Errorf("push payload should contain the message text, got %v", r.Payload.Content)
	}
}
