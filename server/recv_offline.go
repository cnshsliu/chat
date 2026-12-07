package main

import (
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
// longer hold messages on the server. Configurable: "deleted_delivered" group
// of settings, see configType.
var msgInactiveAfter = 30 * 24 * time.Hour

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
