package main

import (
	"fmt"
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	"github.com/tinode/chat/server/store/types"
)

// offlineNoteFixture wires the store mocks for a recv/read note to an unloaded topic.
type offlineNoteFixture struct {
	helper   *TopicTestHelper
	topic    string // routable p2p topic name
	from     types.Uid
	to       types.Uid
	sent     int
	topicRow *types.Topic
}

func newOfflineNoteFixture(t *testing.T) *offlineNoteFixture {
	t.Helper()
	f := &offlineNoteFixture{helper: &TopicTestHelper{}}
	f.helper.setUp(t, 2, types.TopicCatP2P, "unused" /*attach=*/, false)
	f.from, f.to = f.helper.uids[0], f.helper.uids[1]
	f.topic = f.from.P2PName(f.to)
	f.sent = 10
	f.topicRow = &types.Topic{SeqId: f.sent}
	return f
}

func (f *offlineNoteFixture) tearDown() { f.helper.tearDown() }

// expectSweep accepts the sweep that follows a persisted acknowledgement.
func (f *offlineNoteFixture) expectSweep() *gomock.Call {
	return f.helper.mm.EXPECT().DeleteDelivered(f.topic, gomock.Any()).Return(0, nil)
}

func (f *offlineNoteFixture) expectOwnSub(recv, read int, mode types.AccessMode) *gomock.Call {
	return f.helper.ss.EXPECT().Get(f.topic, f.from, false).Return(&types.Subscription{
		User: f.from.UserId(), Topic: f.topic,
		RecvSeqId: recv, ReadSeqId: read, ModeWant: mode, ModeGiven: mode,
	}, nil)
}

func (f *offlineNoteFixture) expectPeers(mode types.AccessMode) *gomock.Call {
	return f.helper.tt.EXPECT().GetSubs(f.topic, nil).Return([]types.Subscription{
		{User: f.from.UserId(), Topic: f.topic, ModeWant: mode, ModeGiven: mode},
		{User: f.to.UserId(), Topic: f.topic, ModeWant: mode, ModeGiven: mode},
	}, nil)
}

func (f *offlineNoteFixture) expectTopicSeq() *gomock.Call {
	return f.helper.tt.EXPECT().Get(f.topic).Return(f.topicRow, nil)
}

// note builds the client message the way Session.note would after expanding the topic name.
func (f *offlineNoteFixture) note(what string, seq int) *ClientComMessage {
	return &ClientComMessage{
		AsUser:    f.from.UserId(),
		Original:  f.to.UserId(),
		RcptTo:    f.topic,
		Timestamp: time.Now(),
		Note:      &MsgClientNote{Topic: f.to.UserId(), What: what, SeqId: seq},
		sess:      &Session{sid: "sid-offline"},
	}
}

func (f *offlineNoteFixture) expectUpdate(want map[string]any) {
	f.helper.ss.EXPECT().Update(f.topic, f.from, gomock.Any()).DoAndReturn(
		func(_ string, _ types.Uid, upd map[string]any) error {
			for k, v := range want {
				if upd[k] != v {
					t := f.helper.ctrl.T
					t.Errorf("Update[%s]: expected %v, got %v (all: %v)", k, v, upd[k], upd)
				}
			}
			if len(upd) != len(want) {
				f.helper.ctrl.T.Errorf("Update: expected only %v, got %v", want, upd)
			}
			return nil
		})
}

func TestOfflineRecvNoteIsPersisted(t *testing.T) {
	f := newOfflineNoteFixture(t)
	defer f.tearDown()
	f.expectOwnSub(2, 1, types.ModeCFull)
	f.expectTopicSeq()
	f.expectUpdate(map[string]any{"RecvSeqId": 6})
	f.expectSweep()
	f.expectPeers(types.ModeCFull)

	handleOfflineReadRecvNote(f.note("recv", 6))
	f.helper.finish()

	// The user's other sessions hear about the new position...
	if msgs := f.helper.hubMessages[f.from.UserId()]; len(msgs) != 1 ||
		msgs[0].Pres == nil || msgs[0].Pres.What != "recv" || msgs[0].Pres.SeqId != 6 ||
		msgs[0].Pres.SkipTopic != f.topic {
		t.Errorf("expected one {pres recv 6} to the user's own sessions, got %+v", f.helper.hubMessages[f.from.UserId()])
	}
	// ...and so does the peer, through their 'me'.
	if msgs := f.helper.hubMessages[f.to.UserId()]; len(msgs) != 1 ||
		msgs[0].Info == nil || msgs[0].Info.What != "recv" || msgs[0].Info.SeqId != 6 ||
		msgs[0].Info.From != f.from.UserId() || msgs[0].Info.Src != f.from.UserId() ||
		msgs[0].Info.SkipTopic != f.topic {
		t.Errorf("expected one {info recv 6} to the peer, got %+v", f.helper.hubMessages[f.to.UserId()])
	}
}

func TestOfflineReadNoteIsPersisted(t *testing.T) {
	f := newOfflineNoteFixture(t)
	defer f.tearDown()
	f.expectOwnSub(8, 2, types.ModeCFull)
	f.expectTopicSeq()
	f.expectUpdate(map[string]any{"ReadSeqId": 5})
	f.expectSweep()
	f.expectPeers(types.ModeCFull)

	handleOfflineReadRecvNote(f.note("read", 5))
	f.helper.finish()

	if msgs := f.helper.hubMessages[f.from.UserId()]; len(msgs) != 1 ||
		msgs[0].Pres == nil || msgs[0].Pres.What != "read" || msgs[0].Pres.SeqId != 5 {
		t.Errorf("expected one {pres read 5} to the user's own sessions, got %+v", f.helper.hubMessages[f.from.UserId()])
	}
	if msgs := f.helper.hubMessages[f.to.UserId()]; len(msgs) != 1 ||
		msgs[0].Info == nil || msgs[0].Info.What != "read" || msgs[0].Info.SeqId != 5 {
		t.Errorf("expected one {info read 5} to the peer, got %+v", f.helper.hubMessages[f.to.UserId()])
	}
}

func TestOfflineNoteStaleIsIgnored(t *testing.T) {
	for _, c := range []struct {
		what       string
		seq        int
		recv, read int
	}{
		{"recv", 2, 2, 1}, // equal to the stored counter
		{"recv", 1, 2, 1}, // going backwards
		{"read", 1, 2, 1}, // equal to the stored counter
		{"recv", 5, 2, 6}, // read counter is ahead: nothing new
	} {
		f := newOfflineNoteFixture(t)
		f.expectOwnSub(c.recv, c.read, types.ModeCFull)
		f.expectTopicSeq()
		handleOfflineReadRecvNote(f.note(c.what, c.seq))
		f.helper.finish()
		if len(f.helper.hubMessages) != 0 {
			t.Errorf("%s %d: expected nothing to be routed, got %+v", c.what, c.seq, f.helper.hubMessages)
		}
		f.tearDown()
	}
}

func TestOfflineNoteBeyondLastMessageIsIgnored(t *testing.T) {
	f := newOfflineNoteFixture(t)
	defer f.tearDown()
	f.expectOwnSub(2, 1, types.ModeCFull)
	f.expectTopicSeq() // last message is 10
	handleOfflineReadRecvNote(f.note("recv", 11))
	f.helper.finish()
	if len(f.helper.hubMessages) != 0 {
		t.Errorf("expected nothing to be routed, got %+v", f.helper.hubMessages)
	}
}

func TestOfflineNoteWithoutReadPermissionIsIgnored(t *testing.T) {
	f := newOfflineNoteFixture(t)
	defer f.tearDown()
	f.expectOwnSub(2, 1, types.ModeCFull&^types.ModeRead) // no read permission
	handleOfflineReadRecvNote(f.note("read", 5))
	f.helper.finish()
	if len(f.helper.hubMessages) != 0 {
		t.Errorf("expected nothing to be routed, got %+v", f.helper.hubMessages)
	}
}

func TestOfflineNoteDeletedSubscriptionIsIgnored(t *testing.T) {
	f := newOfflineNoteFixture(t)
	defer f.tearDown()
	deleted := time.Now()
	f.helper.ss.EXPECT().Get(f.topic, f.from, false).Return(&types.Subscription{
		User: f.from.UserId(), Topic: f.topic, DeletedAt: &deleted,
		ModeWant: types.ModeCFull, ModeGiven: types.ModeCFull,
	}, nil)
	handleOfflineReadRecvNote(f.note("recv", 5))
	f.helper.finish()
	if len(f.helper.hubMessages) != 0 {
		t.Errorf("expected nothing to be routed, got %+v", f.helper.hubMessages)
	}
}

func TestOfflineNoteOtherKindsAreIgnored(t *testing.T) {
	f := newOfflineNoteFixture(t)
	defer f.tearDown()
	handleOfflineReadRecvNote(f.note("kp", 5))
	f.helper.finish()
	if len(f.helper.hubMessages) != 0 {
		t.Errorf("expected nothing to be routed, got %+v", f.helper.hubMessages)
	}
}

func TestOfflineNoteSkipsPeerWithoutPresence(t *testing.T) {
	f := newOfflineNoteFixture(t)
	defer f.tearDown()
	f.expectOwnSub(2, 1, types.ModeCFull)
	f.expectTopicSeq()
	f.expectUpdate(map[string]any{"RecvSeqId": 6})
	// The peer is a reader but may not be notified (no presence permission).
	f.helper.tt.EXPECT().GetSubs(f.topic, nil).Return([]types.Subscription{
		{User: f.from.UserId(), Topic: f.topic},
		{User: f.to.UserId(), Topic: f.topic, ModeWant: types.ModeRead, ModeGiven: types.ModeRead},
	}, nil)
	f.expectSweep()

	handleOfflineReadRecvNote(f.note("recv", 6))
	f.helper.finish()
	if _, ok := f.helper.hubMessages[f.to.UserId()]; ok {
		t.Errorf("peer without presence permission must not be notified, got %+v",
			f.helper.hubMessages[f.to.UserId()])
	}
	if msgs := f.helper.hubMessages[f.from.UserId()]; len(msgs) != 1 {
		t.Errorf("expected one {pres recv} to the user's own sessions, got %+v", msgs)
	}
}

func TestRetentionDefaults(t *testing.T) {
	inactive, period, rules, err := (*messageRetentionConfig)(nil).resolve()
	if err != nil {
		t.Fatal(err)
	}
	if inactive != 30*24*time.Hour || period != time.Minute {
		t.Errorf("defaults: inactive=%s period=%s", inactive, period)
	}
	want := []struct {
		name             string
		ttl              time.Duration
		prefixes         []string
		minSubs, maxSubs int
	}{{
		"large group", 30 * 24 * time.Hour, []string{"grp"}, 51, -1,
	}, {
		"small group", 60 * 24 * time.Hour, []string{"grp"}, 0, 50,
	}, {
		"1:1", 180 * 24 * time.Hour, []string{"p2p", "slf"}, 0, -1,
	}}
	if len(rules) != len(want) {
		t.Fatalf("expected %d rules, got %d: %+v", len(want), len(rules), rules)
	}
	for i, w := range want {
		r := rules[i]
		if r.name != w.name || r.ttl != w.ttl || r.minSubs != w.minSubs || r.maxSubs != w.maxSubs ||
			fmt.Sprint(r.prefixes) != fmt.Sprint(w.prefixes) {
			t.Errorf("rule %d: got %+v, want %+v", i, r, w)
		}
	}
}

func TestRetentionConfigValues(t *testing.T) {
	c := &messageRetentionConfig{
		Enabled: true, InactiveAfter: 240, SweepPeriod: 5,
		P2PTTL: 100, SmallGroupTTL: 50, LargeGroupTTL: 10, LargeGroupMembers: 200,
	}
	inactive, period, rules, err := c.resolve()
	if err != nil {
		t.Fatal(err)
	}
	if inactive != 240*time.Hour || period != 5*time.Second {
		t.Errorf("inactive=%s period=%s", inactive, period)
	}
	if len(rules) != 3 || rules[0].ttl != 10*time.Hour || rules[0].minSubs != 201 || rules[0].maxSubs != -1 ||
		rules[1].ttl != 50*time.Hour || rules[1].maxSubs != 200 || rules[2].ttl != 100*time.Hour {
		t.Errorf("rules: %+v", rules)
	}
}

func TestRetentionRejectsInvalidConfig(t *testing.T) {
	for _, c := range []*messageRetentionConfig{
		{Enabled: true, SweepPeriod: -1},
		{Enabled: true, InactiveAfter: -1},
		{Enabled: true, P2PTTL: -1},
		{Enabled: true, SmallGroupTTL: -1},
		{Enabled: true, LargeGroupTTL: -1},
		{Enabled: true, LargeGroupMembers: -1},
	} {
		if _, _, _, err := c.resolve(); err == nil {
			t.Errorf("expected an error for %+v", c)
		}
	}
}

// One sweep issues one DELETE per rule with the right cutoff and size window.
func TestSweepExpiredMessagesRunsOneDeletePerRule(t *testing.T) {
	helper := TopicTestHelper{}
	helper.setUp(t, 1, types.TopicCatGrp, "grpTest" /*attach=*/, false)
	defer helper.tearDown()
	inactive, _, rules, err := (&messageRetentionConfig{}).resolve()
	if err != nil {
		t.Fatal(err)
	}
	_ = inactive
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	for i, r := range rules {
		helper.mm.EXPECT().DeleteOlderThan(now.Add(-r.ttl), r.prefixes, r.minSubs, r.maxSubs).
			Return(i+1, nil)
	}
	sweepExpiredMessages(now, rules)
	helper.finish()
}

// A failing rule does not stop the others.
func TestSweepExpiredMessagesContinuesAfterError(t *testing.T) {
	helper := TopicTestHelper{}
	helper.setUp(t, 1, types.TopicCatGrp, "grpTest" /*attach=*/, false)
	defer helper.tearDown()
	_, _, rules, err := (&messageRetentionConfig{}).resolve()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i, r := range rules {
		call := helper.mm.EXPECT().DeleteOlderThan(now.Add(-r.ttl), r.prefixes, r.minSubs, r.maxSubs)
		if i == 0 {
			call.Return(0, types.ErrInternal)
		} else {
			call.Return(0, nil)
		}
	}
	sweepExpiredMessages(now, rules)
	helper.finish()
}
