package main

import (
	"flag"
	"fmt"
	"math/rand"
	"strings"
	"time"

	"github.com/tinode/chat/server/logs"
	"github.com/tinode/chat/server/push"
	"github.com/tinode/chat/server/store"
	"github.com/tinode/chat/server/store/types"
)

// handleOfflineReadRecvNote processes a {note what="recv"|"read"} addressed to
// a topic that is not loaded in memory.
//
// Upstream drops such notes: Hub.run only forwards notes to loaded topics, and
// a topic is unloaded a few seconds after its last session detaches. A client
// that fetched missed messages and then acknowledged them therefore lost the
// acknowledgement, so RecvSeqId/ReadSeqId stayed behind.
//
// This runs synchronously on the hub goroutine, so that a topic loading
// concurrently cannot read the old counters from the database after the update.
//
// It does what Topic.handleNoteBroadcast does for "recv"/"read", without a topic:
//   - validates seq against the topic's last message id and the user's permissions;
//   - advances the user's counters monotonically and persists them;
//   - tells the user's other sessions and the topic's other members.
func handleOfflineReadRecvNote(msg *ClientComMessage) {
	if msg.Note == nil || (msg.Note.What != "recv" && msg.Note.What != "read") || msg.Note.SeqId <= 0 {
		return
	}
	topicName := msg.RcptTo
	asUid := types.ParseUserId(msg.AsUser)
	if asUid.IsZero() || types.GetTopicCat(topicName) == types.TopicCatMe {
		return
	}

	sub, err := store.Subs.Get(topicName, asUid, false)
	if err != nil || sub == nil {
		logs.Warn.Printf("offline note: no subscription of %s in %s: %v", msg.AsUser, topicName, err)
		return
	}
	mode := sub.ModeGiven & sub.ModeWant
	if sub.DeletedAt != nil || !mode.IsReader() {
		return
	}

	topic, err := store.Topics.Get(topicName)
	if err != nil || topic == nil {
		logs.Warn.Printf("offline note: cannot load topic %s: %v", topicName, err)
		return
	}
	if msg.Note.SeqId > topic.SeqId {
		// Bogus notification.
		return
	}

	recv, read, unread := sub.RecvSeqId, sub.ReadSeqId, 0
	if msg.Note.What == "read" {
		if msg.Note.SeqId <= read {
			return
		}
		unread = read - msg.Note.SeqId
		read = msg.Note.SeqId
		if read > recv {
			recv = read
		}
	} else {
		if msg.Note.SeqId <= recv || read > msg.Note.SeqId {
			return
		}
		recv = msg.Note.SeqId
	}

	upd := map[string]any{}
	if recv != sub.RecvSeqId && msg.Note.What == "recv" {
		upd["RecvSeqId"] = recv
	}
	if read != sub.ReadSeqId {
		upd["ReadSeqId"] = read
	}
	if len(upd) > 0 {
		if err := store.Subs.Update(topicName, asUid, upd); err != nil {
			logs.Warn.Printf("offline note: failed to update SeqRead/Recv counter in %s: %v", topicName, err)
			return
		}
	}

	// Every member has stored these messages locally: drop them from the server.
	sweepDeliveredMessages(topicName, time.Time{})

	// Let the user's other sessions know their new position.
	seq, what := recv, "recv"
	if read != sub.ReadSeqId {
		what, seq = "read", read
	}
	// Same as presSingleUserOffline(…, offlineOnly=true): sessions attached to
	// the topic are skipped, they get an {info} instead.
	if mode.IsPresencer() {
		globals.hub.routeSrv <- &ServerComMessage{
			Pres: &MsgServerPres{
				Topic:     "me",
				What:      what,
				Src:       originalNameFor(topicName, asUid),
				SeqId:     seq,
				SkipTopic: topicName,
			},
			RcptTo:  asUid.UserId(),
			SkipSid: msg.sess.sid,
		}
	}

	if read > 0 {
		sendPush(pushForReadRcptOffline(topicName, asUid, read, msg.Timestamp))
		usersUpdateUnread(asUid, unread, true)
	}

	// Read receipts: tell the other members through their 'me'.
	for _, uid := range offlinePeers(topicName, asUid) {
		globals.hub.routeSrv <- &ServerComMessage{
			Info: &MsgServerInfo{
				Topic:     "me",
				Src:       originalNameFor(topicName, uid),
				From:      asUid.UserId(),
				What:      msg.Note.What,
				SeqId:     msg.Note.SeqId,
				SkipTopic: topicName,
			},
			RcptTo:  uid.UserId(),
			SkipSid: msg.sess.sid,
		}
	}
}

// msgInactiveAfter is how long a member must have been offline before they no
// longer hold messages on the server. Set from "message_retention.inactive_after".
var msgInactiveAfter = defaultInactiveAfter

// deliveredSweepInterval throttles the sweep in a loaded topic: it runs at most
// this often per topic, so a busy chat does not run a DELETE per message.
const deliveredSweepInterval = time.Second

// sweepDeliveredMessages removes the messages of the topic that every active
// member has acknowledged receiving. Silent by design: recipients keep their
// local copies, so neither a dellog entry nor a {pres del} is issued.
// 'last' is the time of the previous sweep; zero means "run now".
// Returns true if the sweep ran.
func sweepDeliveredMessages(topicName string, last time.Time) {
	if !last.IsZero() && time.Since(last) < deliveredSweepInterval {
		return
	}
	n, err := store.Messages.DeleteDelivered(topicName, time.Now().Add(-msgInactiveAfter))
	if err != nil {
		logs.Warn.Printf("topic[%s]: failed to delete acknowledged messages: %v", topicName, err)
		return
	}
	if n > 0 {
		logs.Info.Printf("topic[%s]: deleted %d acknowledged message(s)", topicName, n)
	}
}

// Topic method variant: remembers when the sweep last ran.
func (t *Topic) sweepDeliveredMessages() {
	prev := t.deliveredSwept
	t.deliveredSwept = time.Now()
	sweepDeliveredMessages(t.name, prev)
}

// originalNameFor returns the name of the topic as the given user addresses it:
// for a p2p chat it is the other participant's id.
func originalNameFor(topicName string, uid types.Uid) string {
	if types.GetTopicCat(topicName) == types.TopicCatP2P {
		if name, err := types.P2PNameForUser(uid, topicName); err == nil {
			return name
		}
	}
	return topicName
}

// offlinePeers returns the other members of the topic who are allowed to see
// read receipts. Deleted subscriptions and members without read or presence
// permission are skipped.
func offlinePeers(topicName string, asUid types.Uid) []types.Uid {
	subs, err := store.Topics.GetSubs(topicName, nil)
	if err != nil {
		logs.Warn.Printf("offline note: cannot load subscribers of %s: %v", topicName, err)
		return nil
	}
	var peers []types.Uid
	for i := range subs {
		s := &subs[i]
		uid := types.ParseUserId(s.User)
		if uid.IsZero() || uid == asUid || s.DeletedAt != nil {
			continue
		}
		if mode := s.ModeGiven & s.ModeWant; !mode.IsReader() || !mode.IsPresencer() {
			continue
		}
		peers = append(peers, uid)
	}
	return peers
}

// pushForReadRcptOffline mirrors Topic.pushForReadRceipt for a topic that is
// not loaded.
func pushForReadRcptOffline(topicName string, uid types.Uid, seq int, now time.Time) *push.Receipt {
	topic := topicName
	if types.GetTopicCat(topicName) == types.TopicCatP2P {
		topic = uid.UserId()
	}
	receipt := &push.Receipt{
		To: map[types.Uid]push.Recipient{uid: {}},
		Payload: push.Payload{
			What:      push.ActRead,
			Silent:    true,
			Topic:     topic,
			From:      uid.UserId(),
			Timestamp: now,
			SeqId:     seq,
		},
	}
	return receipt
}

// Defaults of the "message_retention" config block.
const (
	defaultInactiveAfter    = 30 * 24 * time.Hour
	defaultRetentionPeriod  = time.Minute
	defaultP2PTTL           = 180 * 24 * time.Hour
	defaultSmallGroupTTL    = 60 * 24 * time.Hour
	defaultLargeGroupTTL    = 30 * 24 * time.Hour
	defaultLargeGroupMember = 50
)

// messageRetentionConfig is the "message_retention" config block: how long the
// server keeps a message nobody has acknowledged yet. Durations are in hours
// (seconds for the sweep period); zero means "use the default".
//
// Once every active member has acknowledged a message it is deleted right away
// (see sweepDeliveredMessages); these limits only bound how long the server
// waits for members who never acknowledge.
type messageRetentionConfig struct {
	Enabled bool `json:"enabled"`
	// A member who has not been seen for this long no longer holds messages back.
	InactiveAfter int `json:"inactive_after"`
	// How often the expiry sweep runs (seconds).
	SweepPeriod int `json:"sweep_period"`
	// 1:1 chats and notes to self.
	P2PTTL int `json:"p2p_ttl"`
	// Groups with at most LargeGroupMembers members.
	SmallGroupTTL int `json:"small_group_ttl"`
	// Groups with more than LargeGroupMembers members.
	LargeGroupTTL     int `json:"large_group_ttl"`
	LargeGroupMembers int `json:"large_group_members"`
}

// retentionRule is one DELETE of the expiry sweep: messages older than TTL in
// topics whose name starts with one of the prefixes, and (for groups) whose
// subscriber count is within (minSubs, maxSubs]. maxSubs < 0 means no upper bound.
type retentionRule struct {
	name     string
	ttl      time.Duration
	prefixes []string
	minSubs  int
	maxSubs  int
}

// resolve validates the config and fills in the defaults. A nil config yields
// the defaults with Enabled == false.
func (c *messageRetentionConfig) resolve() (inactiveAfter, period time.Duration, rules []retentionRule, err error) {
	var cf messageRetentionConfig
	if c != nil {
		cf = *c
	}
	for name, v := range map[string]int{
		"inactive_after": cf.InactiveAfter, "sweep_period": cf.SweepPeriod, "p2p_ttl": cf.P2PTTL,
		"small_group_ttl": cf.SmallGroupTTL, "large_group_ttl": cf.LargeGroupTTL,
		"large_group_members": cf.LargeGroupMembers,
	} {
		if v < 0 {
			return 0, 0, nil, fmt.Errorf("message_retention.%s must not be negative", name)
		}
	}
	inactiveAfter = time.Duration(cf.InactiveAfter) * time.Hour
	if inactiveAfter == 0 {
		inactiveAfter = defaultInactiveAfter
	}
	period = time.Duration(cf.SweepPeriod) * time.Second
	if period == 0 {
		period = defaultRetentionPeriod
	}
	large := cf.LargeGroupMembers
	if large == 0 {
		large = defaultLargeGroupMember
	}
	hours := func(h int, def time.Duration) time.Duration {
		if h == 0 {
			return def
		}
		return time.Duration(h) * time.Hour
	}
	rules = []retentionRule{
		{name: "large group", ttl: hours(cf.LargeGroupTTL, defaultLargeGroupTTL),
			prefixes: []string{"grp"}, minSubs: large + 1, maxSubs: -1},
		{name: "small group", ttl: hours(cf.SmallGroupTTL, defaultSmallGroupTTL),
			prefixes: []string{"grp"}, minSubs: 0, maxSubs: large},
		{name: "1:1", ttl: hours(cf.P2PTTL, defaultP2PTTL),
			prefixes: []string{"p2p", "slf"}, minSubs: 0, maxSubs: -1},
	}
	return inactiveAfter, period, rules, nil
}

// debugRetention makes the expiry sweep log every pass, including empty ones.
var debugRetention = flag.Bool("debug_retention", false, "log every pass of the message retention sweep")

// sweepExpiredMessages runs one pass of the expiry sweep: one DELETE per rule.
// Silent like the delivered-messages sweep: no dellog, no {pres del}.
func sweepExpiredMessages(now time.Time, rules []retentionRule) {
	for _, r := range rules {
		n, err := store.Messages.DeleteOlderThan(now.Add(-r.ttl), r.prefixes, r.minSubs, r.maxSubs)
		if err != nil {
			logs.Warn.Printf("retention: %s: failed to delete messages older than %s: %v", r.name, r.ttl, err)
			continue
		}
		if n > 0 || *debugRetention {
			logs.Info.Printf("retention: %s: deleted %d expired message(s)", r.name, n)
		}
	}
}

// runRetentionSweeper deletes expired messages every 'period' until stopped.
// Returns a channel used to stop it; the sender must wait for... nothing: the
// sweep is idempotent, so on a cluster every node runs it (ticks are jittered),
// as the account garbage collector does.
func runRetentionSweeper(period time.Duration, rules []retentionRule) chan<- bool {
	stop := make(chan bool, 1)
	go func() {
		// Desynchronize runs on cluster nodes: 0.75 * period + rand(0, 0.5) * period.
		jitter := period - (period >> 2) + time.Duration(rand.Intn(max(int(period>>1), 1)))
		ticker := time.NewTicker(jitter)
		defer ticker.Stop()
		ttl := make([]string, len(rules))
		for i, r := range rules {
			ttl[i] = r.name + "=" + r.ttl.String()
		}
		logs.Info.Printf("Message retention sweeper started with period %s, TTL %s",
			jitter.Round(time.Second), strings.Join(ttl, ", "))
		for {
			select {
			case now := <-ticker.C:
				sweepExpiredMessages(now, rules)
			case <-stop:
				logs.Info.Println("Message retention sweeper stopped")
				return
			}
		}
	}()
	return stop
}
