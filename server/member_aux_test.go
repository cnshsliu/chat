package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/tinode/chat/server/store/types"
)

// auxRequest builds the message a session sends to publish 'aux' about itself
// in the topic the helper is attached to. 'raw' is the JSON of the value as
// the server decodes it (so "null" means: clear).
func auxRequest(raw string) *ClientComMessage {
	return &ClientComMessage{
		Original: "grpTest", RcptTo: "grpTest", Timestamp: types.TimeNow(),
		Set: &MsgClientSet{Id: "a1", Topic: "grpTest", MsgSetQuery: MsgSetQuery{Sub: &MsgSetSub{Aux: json.RawMessage(raw)}}},
	}
}

func newAuxFixture(t *testing.T) *TopicTestHelper {
	helper := &TopicTestHelper{}
	helper.setUp(t, 2, types.TopicCatGrp, "grpTest" /*attach=*/, true)
	t.Cleanup(helper.tearDown)
	return helper
}

func TestSetOwnAux(t *testing.T) {
	helper := newAuxFixture(t)
	from := helper.uids[0]
	// Messages of the session go to its write loop; the helper drains it.
	msg := auxRequest(`{"agent":true}`)
	msg.AsUser = from.UserId()
	msg.sess = helper.sessions[0]

	helper.ss.EXPECT().Update("grpTest", from, map[string]any{"Aux": map[string]any{"agent": true}}).Return(nil)
	if err := helper.topic.replySetSub(helper.sessions[0], msg, false); err != nil {
		t.Fatal(err)
	}
	helper.finish()

	// The sender gets a {ctrl} echoing the new value.
	ctrl := findCtrl(helper.results[0])
	params, _ := ctrl.Params.(map[string]any)
	if ctrl == nil || ctrl.Code != http.StatusOK || params["aux"] == nil {
		t.Fatalf("expected a 200 {ctrl} with the new aux, got %+v", ctrl)
	}
	if aux, _ := params["aux"].(map[string]any); aux["agent"] != true {
		t.Errorf("ctrl does not echo the value: %+v", params)
	}
	// The other member is told to refetch the member list.
	if msgs := helper.hubMessages[helper.uids[1].UserId()]; len(msgs) != 1 ||
		msgs[0].Pres == nil || msgs[0].Pres.What != "upd" {
		t.Errorf("expected one {pres upd} to the other member, got %+v", msgs)
	}
}

func TestSetOwnAuxClear(t *testing.T) {
	helper := newAuxFixture(t)
	from := helper.uids[0]
	msg := auxRequest(`null`)
	msg.AsUser = from.UserId()
	msg.sess = helper.sessions[0]

	helper.ss.EXPECT().Update("grpTest", from, map[string]any{"Aux": nil}).Return(nil)
	if err := helper.topic.replySetSub(helper.sessions[0], msg, false); err != nil {
		t.Fatal(err)
	}
	helper.finish()
	if ctrl := findCtrl(helper.results[0]); ctrl == nil || ctrl.Code != http.StatusOK {
		t.Fatalf("expected a 200 {ctrl}, got %+v", ctrl)
	}
}

func TestSetOwnAuxRejectsOversizedValue(t *testing.T) {
	helper := newAuxFixture(t)
	msg := auxRequest(`{"big":"` + strings.Repeat("x", maxMemberAuxSize+10) + `"}`)
	msg.AsUser = helper.uids[0].UserId()
	msg.sess = helper.sessions[0]

	if err := helper.topic.replySetSub(helper.sessions[0], msg, false); err == nil {
		t.Fatal("expected an error")
	}
	helper.finish()
	if ctrl := findCtrl(helper.results[0]); ctrl == nil || ctrl.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %+v", ctrl)
	}
}

func TestSetOwnAuxRejectedForNonMember(t *testing.T) {
	helper := newAuxFixture(t)
	from := helper.uids[0]
	pud := helper.topic.perUser[from]
	pud.deleted = true
	helper.topic.perUser[from] = pud

	msg := auxRequest(`{"agent":true}`)
	msg.AsUser = from.UserId()
	msg.sess = helper.sessions[0]

	if err := helper.topic.replySetSub(helper.sessions[0], msg, false); err != nil {
		t.Fatal(err)
	}
	helper.finish()
	if ctrl := findCtrl(helper.results[0]); ctrl == nil || ctrl.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %+v", ctrl)
	}
}

// findCtrl returns the first {ctrl} sent to the session.
func findCtrl(r *responses) *MsgServerCtrl {
	for _, m := range r.messages {
		if sm, ok := m.(*ServerComMessage); ok && sm.Ctrl != nil {
			return sm.Ctrl
		}
	}
	return nil
}

// An absent "aux" is not a request to change it; an explicit null is.
func TestMemberAuxOf(t *testing.T) {
	if _, provided := memberAuxOf(nil); provided {
		t.Error("no set.sub: must not count as provided")
	}
	if _, provided := memberAuxOf(&MsgSetSub{Mode: "JRWPA"}); provided {
		t.Error("absent aux: must not count as provided")
	}
	if aux, provided := memberAuxOf(&MsgSetSub{Aux: json.RawMessage(`null`)}); !provided || aux != nil {
		t.Errorf("explicit null: expected (nil, true), got (%v, %v)", aux, provided)
	}
	aux, provided := memberAuxOf(&MsgSetSub{Aux: json.RawMessage(`{"agent":true,"n":1}`)})
	if m, ok := aux.(map[string]any); !provided || !ok || m["agent"] != true || m["n"] != float64(1) {
		t.Errorf("object: unexpected result (%#v, %v)", aux, provided)
	}
}
