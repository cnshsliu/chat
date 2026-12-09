// fakefcm stands in for Google FCM in tests: it issues OAuth tokens to the
// chat server and records the messages the server pushes, so that a test can
// check what would have reached the phones.
//
// Two modes:
//
//	serve: answer the server, keep every push
//	  fakefcm -serve -listen 127.0.0.1:8098
//	  The server's "push" config points at it:
//	    "endpoint": "http://127.0.0.1:8098/" and service-account credentials
//	    whose "token_uri" is "http://127.0.0.1:8098/token".
//
//	expect: wait for a push to one device token, print it, exit non-zero if none comes
//	  fakefcm -expect -url http://127.0.0.1:8098 -token wsload-1
//
// A device token that starts with "unregistered-" is refused the way FCM
// refuses a token that is no longer valid; the server then deletes it.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

type send struct {
	Received     time.Time       `json:"received"`
	Project      string          `json:"project"`
	ValidateOnly bool            `json:"validate_only"`
	Message      json.RawMessage `json:"message"`
}

var (
	mu    sync.Mutex
	sends []send
)

func main() {
	serve := flag.Bool("serve", false, "stand in for FCM and record the pushes")
	expect := flag.Bool("expect", false, "wait for a push to -token, print it, exit non-zero if none comes")
	listen := flag.String("listen", "127.0.0.1:8098", "-serve: address to listen on")
	url := flag.String("url", "http://"+*listen, "-expect: where the serving fakefcm listens")
	token := flag.String("token", "", "-expect: device token the push must be addressed to")
	timeout := flag.Duration("timeout", 30*time.Second, "-expect: how long to wait")
	flag.Parse()

	if *expect {
		if *token == "" {
			log.Fatal("-expect needs -token")
		}
		os := runExpect(*url, *token, *timeout)
		log.SetFlags(0)
		if os != 0 {
			log.Fatalf("FAIL no push to '%s' within %s", *token, *timeout)
		}
		return
	}
	if !*serve {
		log.Fatal("use -serve or -expect")
	}

	http.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"access_token":"fake-token","token_type":"Bearer","expires_in":3600}`)
	})
	http.HandleFunc("/v1/projects/", handleSend)
	http.HandleFunc("/_sends", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(sends)
	})
	log.Printf("fakefcm: listening on http://%s", *listen)
	log.Fatal(http.ListenAndServe(*listen, nil))
}

// handleSend answers POST /v1/projects/<id>/messages:send.
func handleSend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/messages:send") {
		http.Error(w, "fakefcm: unexpected request "+r.Method+" "+r.URL.Path, http.StatusNotFound)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	project := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/projects/"), "/messages:send")

	var req struct {
		Message      json.RawMessage `json:"message"`
		ValidateOnly bool            `json:"validateOnly"`
	}
	if err = json.Unmarshal(body, &req); err != nil || len(req.Message) == 0 {
		http.Error(w, "fakefcm: not a messages:send request", http.StatusBadRequest)
		return
	}
	var m struct {
		Token string `json:"token"`
	}
	json.Unmarshal(req.Message, &m)

	mu.Lock()
	sends = append(sends, send{Received: time.Now().UTC(), Project: project, ValidateOnly: req.ValidateOnly, Message: req.Message})
	mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	if strings.HasPrefix(m.Token, "unregistered-") {
		// What FCM answers for a token that is no longer registered.
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"error":{"code":404,"message":"Requested entity was not found.",`+
			`"status":"NOT_FOUND","details":[{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":"UNREGISTERED"}]}}`)
		return
	}
	fmt.Fprintf(w, `{"name":"projects/%s/messages/0"}`, project)
}

// runExpect polls the recording fake until a push to token arrives. It prints
// the push and returns 0, or prints what was recorded and returns 1.
func runExpect(base, token string, timeout time.Duration) int {
	deadline := time.Now().Add(timeout)
	var all []send
	for {
		resp, err := http.Get(base + "/_sends")
		if err == nil {
			all = nil
			json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&all)
			resp.Body.Close()
			for _, s := range all {
				var m struct {
					Token string `json:"token"`
				}
				if json.Unmarshal(s.Message, &m) == nil && m.Token == token {
					var pretty map[string]any
					json.Unmarshal(s.Message, &pretty)
					b, _ := json.MarshalIndent(pretty, "     ", "  ")
					fmt.Printf("ok   push to '%s' reached FCM: %s\n", token, b)
					return 0
				}
			}
		}
		if time.Now().After(deadline) {
			fmt.Printf("     %d push(es) recorded, none to '%s'\n", len(all), token)
			return 1
		}
		time.Sleep(500 * time.Millisecond)
	}
}
