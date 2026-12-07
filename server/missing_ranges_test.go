package main

import (
	"fmt"

	"github.com/golang/mock/gomock"
	"testing"

	"github.com/tinode/chat/server/store/types"
)

func ranges(rs ...[2]int) []types.Range {
	out := make([]types.Range, 0, len(rs))
	for _, r := range rs {
		out = append(out, types.Range{Low: r[0], Hi: r[1]})
	}
	return out
}

func TestMissingRanges(t *testing.T) {
	for _, c := range []struct {
		name    string
		windows []types.Range
		got     []int
		lastSeq int
		want    []types.Range
	}{
		{"nothing missing", ranges([2]int{1, 11}), []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, 20, nil},
		{"hole in the middle", ranges([2]int{1, 11}), []int{1, 2, 6, 7, 10}, 20, ranges([2]int{3, 6}, [2]int{8, 10})},
		{"everything gone", ranges([2]int{1, 11}), nil, 20, ranges([2]int{1, 11})},
		{"clamped to the last message", ranges([2]int{1, 1000}), nil, 4, ranges([2]int{1, 5})},
		{"unbounded since", ranges([2]int{5, 0}), []int{6}, 8, ranges([2]int{5, 6}, [2]int{7, 9})},
		{"explicit ranges only", ranges([2]int{3, 5}, [2]int{8, 9}), []int{4}, 20, ranges([2]int{3, 4}, [2]int{8, 9})},
		{"overlapping windows merged", ranges([2]int{1, 6}, [2]int{4, 9}), nil, 20, ranges([2]int{1, 9})},
		{"too long to analyse", ranges([2]int{1, maxMissingScan + 2}), nil, 1 << 20, nil},
		{"beyond the end", ranges([2]int{30, 40}), nil, 20, nil},
	} {
		got := missingRanges(c.windows, c.got, c.lastSeq)
		if fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// A page of history that comes back short tells the client which sequence
// numbers the server no longer has.
func TestReplyGetDataReportsMissing(t *testing.T) {
	helper := TopicTestHelper{}
	helper.setUp(t, 2, types.TopicCatGrp, "grpTest" /*attach=*/, true)
	defer helper.tearDown()
	helper.topic.lastID = 10
	// The server has 7, 8 and 10; 9 was deleted after acknowledgement.
	helper.mm.EXPECT().GetAll("grpTest", helper.uids[0], gomock.Any()).Return([]types.Message{
		{SeqId: 10, Content: "c"}, {SeqId: 8, Content: "b"}, {SeqId: 7, Content: "a"},
	}, nil)
	msg := &ClientComMessage{
		AsUser: helper.uids[0].UserId(), Original: "grpTest", RcptTo: "grpTest", Timestamp: types.TimeNow(),
		Id:  "g1",
		Get: &MsgClientGet{Id: "g1", MsgGetQuery: MsgGetQuery{Data: &MsgGetOpts{SinceId: 7, BeforeId: 11}}},
	}
	helper.topic.replyGetData(helper.sessions[0], helper.uids[0], false, msg.Get.Data, msg)
	helper.finish()

	var ctrl *MsgServerCtrl
	for _, m := range helper.results[0].messages {
		if sm, ok := m.(*ServerComMessage); ok && sm.Ctrl != nil && sm.Ctrl.Id == "g1" {
			ctrl = sm.Ctrl
		}
	}
	if ctrl == nil || ctrl.Code != 208 {
		t.Fatalf("expected a 208 {ctrl}, got %+v", ctrl)
	}
	params, _ := ctrl.Params.(map[string]any)
	if fmt.Sprint(params["count"]) != "3" || fmt.Sprint(params["missing"]) != "[{9 10}]" {
		t.Errorf("wrong params: %+v", params)
	}
}
