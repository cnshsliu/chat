// Command wsload is a small WebSocket load generator for the Tinode server.
//
// It doubles as a smoke test: every session connects, sends {hi}, logs in,
// subscribes to "me", then publishes messages and measures the time until the
// server echoes them back as {data}.
//
// Typical run:
//
//	// 1. Create users and one group; remember their ids in users.tsv.
//	wsload -setup -count 1000
//
//	// 2. 1000 sessions, each publishing 20 messages to a 1:1 chat.
//	wsload -n 1000 -msgs 20 -interval 200 -ramp 20 -mode p2p
//
//	// 3. 500 sessions publishing to the shared group topic.
//	wsload -n 500 -msgs 10 -mode group
//
//	// 4. 2000 connections only, held open, to measure memory per connection.
//	wsload -n 2000 -mode me -hold 30
package main

import (
	"bufio"
	"crypto"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"math/rand"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

var (
	flagAPIKey     = flag.String("apikey", "", "API key (X-Tinode-APIKey), required")
	flagWS         = flag.String("url", "ws://localhost:6060", "base WebSocket URL; the client endpoint is <url>/v0/channels")
	flagHTTP       = flag.String("http", "http://localhost:6060", "base HTTP URL, used only to read expvar; empty to skip")
	flagAck        = flag.Bool("ack", false, "send {note recv} after each received message, like a real client")
	flagHistory    = flag.String("history", "", "attach to the 1:1 chat with the next user and report how many messages the server still has; argument: user index")
	flagCheckPush  = flag.Int("check-push", -1, "log in as this user index and publish one message to the next user, who is offline: the server must push it; check with fakefcm -expect")
	flagCheckLogin = flag.String("check-login", "", "log in as \"<login>:<password>\" with the basic scheme and exit; non-zero if refused")
	flagOIDCKey    = flag.String("check-oidc", "", "run a miniature OpenID Connect provider with this RSA key (PEM file) and check external login, then exit")
	flagAuxCheck   = flag.Bool("check-aux", false, "run the member-visible data check and exit")
	flagDelivery   = flag.Bool("check-delivery", false, "run the delete-on-receipt end-to-end check and exit")
	flagSetup      = flag.Bool("setup", false, "create -count users and one group, write ids to -out, then exit")
	flagIn         = flag.String("in", "users.tsv", "ids file written by -setup")
	flagOut        = flag.String("out", "users.tsv", "ids file to write with -setup")
	flagPrefix     = flag.String("prefix", "load", "user i logs in as <prefix><i> with password <prefix><i>123")
	flagCount      = flag.Int("count", 0, "-setup: number of users to create")
	flagConc       = flag.Int("concurrency", 20, "-setup: parallel connections used while creating users")
	flagN          = flag.Int("n", 100, "number of concurrent sessions")
	flagRamp       = flag.Int("ramp", 10, "ramp-up period in seconds")
	flagMsgs       = flag.Int("msgs", 10, "messages published per session")
	flagPause      = flag.Int("interval", 200, "max random pause between publishes, ms")
	flagMode       = flag.String("mode", "p2p", "p2p | group | me")
	flagHold       = flag.Int("hold", 0, "seconds to keep sessions connected after publishing")
	flagTimeout    = flag.Int("timeout", 30, "per-request timeout in seconds")
	flagDebug      = flag.Bool("debug", false, "print raw messages of the first two sessions to stderr")
)

// idsFile is split by tabs: "index<TAB>uid". The group is "group<TAB>topic".
const groupKey = "group"

// deliveredSweepInterval mirrors the server's throttle of the delivered-messages sweep.
const deliveredSweepInterval = time.Second

type counters struct {
	mu                    sync.Mutex
	connectOK, connectBad int
	loginOK, loginBad     int
	subOK                 int
	pubOK, pubBad         int
	rtts                  []float64
	errs                  map[string]int
}

func (c *counters) inc(n *int) {
	c.mu.Lock()
	*n++
	c.mu.Unlock()
}

var digits = regexp.MustCompile(`[0-9]+`)

// errf records an error. Numbers and anything after a colon are collapsed so
// that errors of the same kind aggregate.
func (c *counters) errf(format string, a ...any) {
	s := digits.ReplaceAllString(fmt.Sprintf(format, a...), "#")
	c.mu.Lock()
	if c.errs == nil {
		c.errs = map[string]int{}
	}
	c.errs[s]++
	c.mu.Unlock()
}

type ctrl struct {
	code   int
	text   string
	id     string
	params map[string]any
	topic  string // topic name returned by {sub topic="new"}
}

func (r *ctrl) err() error {
	if r.code >= 200 && r.code < 300 {
		return nil
	}
	return fmt.Errorf("%d %s", r.code, r.text)
}

type client struct {
	id      int
	ws      *websocket.Conn
	in      chan map[string]any
	pending []map[string]any // {data} messages consumed while waiting for a {ctrl}
	uid     string
	lastSeq int // seq of the last {data} seen by countData
	c       *counters
	nextID  int
}

func dial(id int, c *counters) (*client, error) {
	hdr := http.Header{}
	hdr.Set("Origin", "http://localhost")
	d := websocket.Dialer{HandshakeTimeout: 15 * time.Second}
	ws, resp, err := d.Dial(*flagWS+"/v0/channels?apikey="+*flagAPIKey, hdr)
	if err != nil {
		c.errf("dial: %v", err)
		c.inc(&c.connectBad)
		if resp != nil && c.connectBad <= 3 {
			// Show the server's answer for the first few failures.
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			fmt.Fprintf(os.Stderr, "wsload: handshake failed: %s %s\n", resp.Status, strings.TrimSpace(string(body)))
		}
		return nil, err
	}
	ws.SetReadLimit(8 << 20)
	cl := &client{id: id, ws: ws, in: make(chan map[string]any, 256), c: c}
	go cl.readLoop()
	if _, err := cl.call("hi", map[string]any{
		"ver": "0.25", "dev": fmt.Sprintf("wsload-%d", id), "ua": "wsload"}); err != nil {
		c.errf("hi: %v", err)
		c.inc(&c.connectBad)
		ws.Close()
		return nil, err
	}
	c.inc(&c.connectOK)
	return cl, nil
}

func (cl *client) readLoop() {
	defer close(cl.in)
	for {
		_, b, err := cl.ws.ReadMessage()
		if err != nil {
			return
		}
		var m map[string]any
		if json.Unmarshal(b, &m) != nil {
			continue
		}
		if *flagDebug && cl.id < 2 {
			fmt.Fprintf(os.Stderr, "wsload[%d] <- %s\n", cl.id, b)
		}
		select {
		case cl.in <- m:
		default:
			// The consumer is slow: drop the oldest message rather than block.
			select {
			case <-cl.in:
			default:
			}
			select {
			case cl.in <- m:
			default:
			}
		}
	}
}

// redact hides secrets and the request id in debug output.
func redact(b []byte) string {
	out := map[string]any{}
	json.Unmarshal(b, &out)
	for _, v := range out {
		if mm, ok := v.(map[string]any); ok {
			for k := range mm {
				if k == "secret" || k == "id" {
					mm[k] = "<hidden>"
				}
			}
		}
	}
	r, _ := json.Marshal(out)
	return string(r)
}

func (cl *client) close() { _ = cl.ws.Close() }

// call sends one client message and waits for the {ctrl} carrying the same id.
func (cl *client) call(kind string, body map[string]any) (*ctrl, error) {
	cl.nextID++
	id := strconv.Itoa(cl.nextID)
	// The request id is a field of each client message ("acc"/"pub"/...).
	body["id"] = id
	if *flagDebug && cl.id < 2 {
		b, _ := json.Marshal(map[string]any{kind: body})
		fmt.Fprintf(os.Stderr, "wsload[%d] -> %s\n", cl.id, redact(b))
	}
	if err := cl.ws.WriteJSON(map[string]any{kind: body}); err != nil {
		return nil, fmt.Errorf("send: %w", err)
	}
	deadline := time.After(time.Duration(*flagTimeout) * time.Second)
	for {
		select {
		case m, ok := <-cl.in:
			if !ok {
				return nil, fmt.Errorf("connection closed")
			}
			if r := parseCtrl(m); r != nil {
				// Error replies may carry no id; they answer the request in flight.
				if r.id == id {
					return r, r.err()
				}
				continue
			}
			if _, isData := m["data"]; isData {
				cl.pending = append(cl.pending, m)
			}
		case <-deadline:
			return nil, fmt.Errorf("timeout waiting for %s", kind)
		}
	}
}

func parseCtrl(m map[string]any) *ctrl {
	raw, ok := m["ctrl"]
	if !ok {
		return nil
	}
	b, _ := json.Marshal(raw)
	var r struct {
		Code   int            `json:"code"`
		Text   string         `json:"text"`
		ID     string         `json:"id"`
		Topic  string         `json:"topic"`
		Params map[string]any `json:"params"`
	}
	if json.Unmarshal(b, &r) != nil {
		return nil
	}
	return &ctrl{code: r.Code, text: r.Text, id: r.ID, topic: r.Topic, params: r.Params}
}

// b64 encodes a secret the way the server expects ([]byte fields are base64).
func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func login(id int, user, pass string, c *counters) (*client, error) {
	cl, err := dial(id, c)
	if err != nil {
		return nil, err
	}
	r, err := cl.call("login", map[string]any{"scheme": "basic", "secret": b64(user + ":" + pass)})
	if err != nil {
		c.errf("login: %v", err)
		c.inc(&c.loginBad)
		cl.close()
		return nil, err
	}
	c.inc(&c.loginOK)
	cl.uid, _ = r.params["user"].(string)
	return cl, nil
}

// createAccount signs up one user and returns its uid. A duplicate name (409)
// is resolved by logging in, so -setup can be re-run.
func createAccount(id int, user, pass string) (string, error) {
	c := &counters{}
	cl, err := dial(id, c)
	if err != nil {
		return "", err
	}
	r, err := cl.call("acc", map[string]any{
		"user":   "new",
		"login":  false,
		"scheme": "basic",
		"secret": b64(user + ":" + pass),
		"desc":   map[string]any{"public": map[string]any{"fn": "Load " + user}},
	})
	cl.close()
	if err == nil {
		uid, _ := r.params["user"].(string)
		return uid, nil
	}
	if !strings.Contains(err.Error(), "409") {
		return "", err
	}
	cl2, err := login(id, user, pass, c)
	if err != nil {
		return "", err
	}
	defer cl2.close()
	return cl2.uid, nil
}

func runSetup() {
	start := time.Now()
	uids := make([]string, *flagCount)
	sem := make(chan struct{}, *flagConc)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i := 0; i < *flagCount; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			u := fmt.Sprintf("%s%d", *flagPrefix, i)
			uid, err := createAccount(i, u, u+"123")
			if err == nil && uid != "" {
				mu.Lock()
				uids[i] = uid
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	created := 0
	for _, u := range uids {
		if u != "" {
			created++
		}
	}
	fmt.Fprintf(os.Stderr, "setup: %d/%d users in %.1fs\n", created, *flagCount, time.Since(start).Seconds())

	// Create one group and add everybody to it.
	cl, err := login(0, *flagPrefix+"0", *flagPrefix+"0"+"123", &counters{})
	if err != nil {
		log.Fatalf("setup: cannot log in as %s0: %v", *flagPrefix, err)
	}
	defer cl.close()

	// Reuse the group recorded by a previous run, if it still works.
	group := ""
	if _, prev, err := loadIDs(*flagOut); err == nil && prev != "" {
		if _, err := cl.call("get", map[string]any{"topic": prev, "what": "desc"}); err == nil {
			group = prev
		}
	}
	if group == "" {
		r, err := cl.call("sub", map[string]any{
			"topic": "new",
			"desc":  map[string]any{"public": map[string]any{"fn": "wsload group"}},
		})
		if err != nil {
			log.Fatalf("setup: cannot create group: %v", err)
		}
		group = r.topic
	}
	// The protocol adds one member per {set}, so add them one by one.
	added := 0
	for _, u := range uids {
		if u == "" {
			continue
		}
		if _, err := cl.call("set", map[string]any{
			"topic": group, "sub": map[string]any{"user": u}}); err != nil {
			// The owner is already a member; anything else is fatal.
			// 304: nothing changed (already a member, e.g. the owner).
			if !strings.Contains(err.Error(), "304") {
				log.Fatalf("setup: cannot add %s to %s: %v", u, group, err)
			}
			continue
		}
		added++
	}
	fmt.Fprintf(os.Stderr, "setup: %d members added to %s\n", added, group)

	f, err := os.Create(*flagOut)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	for i, u := range uids {
		if u != "" {
			fmt.Fprintf(w, "%d\t%s\n", i, u)
		}
	}
	fmt.Fprintf(w, "%s\t%s\n", groupKey, group)
	w.Flush()
	fmt.Fprintf(os.Stderr, "setup: group %s, ids written to %s\n", group, *flagOut)
}

// loadIDs returns user uids indexed by setup index and the group topic.
func loadIDs(path string) ([]string, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	byIdx := map[int]string{}
	group := ""
	max := -1
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		p := strings.Split(sc.Text(), "\t")
		if len(p) != 2 {
			continue
		}
		if p[0] == groupKey {
			group = p[1]
			continue
		}
		i, err := strconv.Atoi(p[0])
		if err != nil {
			continue
		}
		byIdx[i] = p[1]
		if i > max {
			max = i
		}
	}
	if max < 0 {
		return nil, "", fmt.Errorf("no users in %s", path)
	}
	users := make([]string, max+1)
	for i := 0; i <= max; i++ {
		users[i] = byIdx[i]
	}
	return users, group, nil
}

// isOurData reports whether a {data} message carries our marker.
func isOurData(m map[string]any, marker string) bool {
	d, ok := m["data"].(map[string]any)
	if !ok {
		return false
	}
	s, _ := d["content"].(string)
	return strings.Contains(s, marker)
}

// countData waits for up to n {data} messages (1.5s of silence ends it) and
// returns how many arrived.
func countData(cl *client, n int) int {
	got := 0
	deadline := time.After(1500 * time.Millisecond)
	for got < n {
		select {
		case m, ok := <-cl.in:
			if !ok {
				return got
			}
			if d, isData := m["data"].(map[string]any); isData {
				got++
				cl.lastSeq = dataSeq(m)
				_ = d
				deadline = time.After(1500 * time.Millisecond)
			}
		case <-deadline:
			return got
		}
	}
	return got
}

// dataSeq returns the server-assigned seq of a {data} message.
func dataSeq(m map[string]any) int {
	d, _ := m["data"].(map[string]any)
	seq, _ := d["seq"].(float64)
	return int(seq)
}

// waitData waits for the echo of our own message and returns its server seq.
func waitData(cl *client, marker string) (int, error) {
	deadline := time.After(time.Duration(*flagTimeout) * time.Second)
	for {
		if len(cl.pending) > 0 {
			m := cl.pending[0]
			cl.pending = cl.pending[1:]
			if isOurData(m, marker) {
				return dataSeq(m), nil
			}
			continue
		}
		select {
		case m, ok := <-cl.in:
			if !ok {
				return 0, fmt.Errorf("connection closed")
			}
			if isOurData(m, marker) {
				return dataSeq(m), nil
			}
			if _, isData := m["data"]; !isData {
				cl.pending = append(cl.pending, m)
			}
		case <-deadline:
			return 0, fmt.Errorf("timeout waiting for data")
		}
	}
}

func runLoad(users []string, group string) {
	start := time.Now()
	c := &counters{}
	var wg sync.WaitGroup
	dur := time.Duration(*flagRamp) * time.Second
	if dur < time.Duration(*flagN)*2*time.Millisecond {
		dur = time.Duration(*flagN) * 2 * time.Millisecond
	}
	for i := 0; i < *flagN; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			// Ramp-up: session i starts after i/n of the ramp period.
			target := start.Add(dur * time.Duration(i) / time.Duration(*flagN))
			if d := time.Until(target); d > 0 {
				time.Sleep(d)
			}
			if i >= len(users) || users[i] == "" {
				c.errf("no user with index %d", i)
				return
			}
			u := fmt.Sprintf("%s%d", *flagPrefix, i)
			cl, err := login(i, u, u+"123", c)
			if err != nil {
				return
			}
			defer cl.close()
			if _, err := cl.call("sub", map[string]any{
				"topic": "me", "get": map[string]any{"what": "sub desc"}}); err != nil {
				c.errf("sub me: %v", err)
				return
			}
			c.inc(&c.subOK)

			var dst string
			switch *flagMode {
			case "p2p":
				dst = users[(i+1)%len(users)]
				if dst == "" {
					dst = users[0]
				}
			case "group":
				if group == "" {
					c.errf("mode group: no group in ids file")
					return
				}
				dst = group
			case "me":
				dst = "me"
			default:
				log.Fatalf("unknown -mode %q", *flagMode)
			}
			// Publishing requires an explicit attach to the topic first
			// ("me" is already attached by the login flow).
			if *flagMode != "me" {
				if _, err := cl.call("sub", map[string]any{"topic": dst}); err != nil {
					c.errf("attach: %v", err)
					return
				}
				cl.pending = nil // drop the initial history, if any
			}
			if false {
				c.errf("attach: %v", err)
				return
			}
			cl.pending = nil // drop the initial history, if any

			// "me" cannot be published to; that mode only holds connections.
			nMsgs := *flagMsgs
			if *flagMode == "me" {
				nMsgs = 0
			}
			for k := 0; k < nMsgs; k++ {
				if *flagPause > 0 {
					time.Sleep(time.Duration(rand.Intn(*flagPause)) * time.Millisecond)
				}
				marker := fmt.Sprintf("[wsload %d/%d]", i, k)
				t0 := time.Now()
				if _, err := cl.call("pub", map[string]any{
					"topic": dst, "content": "msg " + marker}); err != nil {
					c.errf("pub: %v", err)
					c.inc(&c.pubBad)
					return
				}
				seq, err := waitData(cl, marker)
				if err != nil {
					c.errf("echo: %v", err)
					c.inc(&c.pubBad)
					return
				}
				if *flagAck {
					// Fire-and-forget, as real clients do.
					cl.ws.WriteJSON(map[string]any{"note": map[string]any{
						"topic": dst, "what": "recv", "seq": seq}})
				}
				c.inc(&c.pubOK)
				c.mu.Lock()
				c.rtts = append(c.rtts, float64(time.Since(t0).Microseconds())/1000)
				c.mu.Unlock()
			}
			if *flagHold > 0 {
				time.Sleep(time.Duration(*flagHold) * time.Second)
			}
		}(i)
	}
	wg.Wait()
	report(c, time.Since(start))
	serverMem()
	if c.pubBad > 0 || c.loginBad > 0 || c.connectBad > 0 {
		os.Exit(1)
	}
}

func pct(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	return sorted[int(float64(len(sorted)-1)*p)]
}

func report(c *counters, elapsed time.Duration) {
	c.mu.Lock()
	rtts := append([]float64(nil), c.rtts...)
	errs := map[string]int{}
	for k, v := range c.errs {
		errs[k] = v
	}
	c.mu.Unlock()
	sort.Float64s(rtts)
	fmt.Printf("mode=%s sessions=%d msgs/session=%d elapsed=%s\n",
		*flagMode, *flagN, *flagMsgs, elapsed.Round(time.Millisecond))
	fmt.Printf("connect ok=%d bad=%d | login ok=%d bad=%d | sub-me ok=%d\n",
		c.connectOK, c.connectBad, c.loginOK, c.loginBad, c.subOK)
	fmt.Printf("published ok=%d bad=%d  rate=%.0f msg/s\n",
		c.pubOK, c.pubBad, float64(c.pubOK)/elapsed.Seconds())
	fmt.Printf("rtt ms: p50=%.1f p95=%.1f p99=%.1f max=%.1f\n",
		pct(rtts, .5), pct(rtts, .95), pct(rtts, .99), pct(rtts, 1))
	if len(errs) > 0 {
		keys := make([]string, 0, len(errs))
		for k := range errs {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return errs[keys[i]] > errs[keys[j]] })
		fmt.Println("errors:")
		for i, k := range keys {
			if i >= 15 {
				break
			}
			fmt.Printf("  %6d  %s\n", errs[k], k)
		}
	}
}

// serverMem prints the server's memory usage read from expvar (/debug/vars).
// serverMem prints the server's memory usage read from expvar (/debug/vars).
func serverMem() {
	if *flagHTTP == "" {
		return
	}
	resp, err := http.Get(*flagHTTP + "/debug/vars")
	if err != nil {
		fmt.Println("server memory: expvar unreachable")
		return
	}
	defer resp.Body.Close()
	var v struct {
		Mem map[string]float64 `json:"memstats"`
	}
	if json.NewDecoder(resp.Body).Decode(&v) != nil || v.Mem == nil {
		return
	}
	m := func(k string) uint64 { return uint64(v.Mem[k]) >> 20 }
	fmt.Printf("server memory: Alloc=%dMB HeapInuse=%dMB Sys=%dMB\n", m("Alloc"), m("HeapInuse"), m("Sys"))
}

func main() {
	flag.Parse()
	if *flagAPIKey == "" {
		log.Fatal("-apikey is required")
	}
	if *flagSetup {
		if *flagCount <= 0 {
			log.Fatal("-setup requires -count")
		}
		runSetup()
		return
	}
	if *flagHistory != "" {
		users, _, err := loadIDs(*flagIn)
		if err != nil {
			log.Fatalf("cannot read ids file: %v (run with -setup first)", err)
		}
		i, err := strconv.Atoi(*flagHistory)
		if err != nil || i < 0 || i+1 >= len(users) || users[i] == "" || users[i+1] == "" {
			log.Fatalf("-history: bad user index %q", *flagHistory)
		}
		u := fmt.Sprintf("%s%d", *flagPrefix, i)
		cl, err := login(i, u, u+"123", &counters{})
		if err != nil {
			log.Fatal(err)
		}
		defer cl.close()
		topic := users[i+1]
		if _, err := cl.call("sub", map[string]any{"topic": topic, "get": map[string]any{"what": "data"}}); err != nil {
			log.Fatal(err)
		}
		n, plain := 0, 0
		deadline := time.After(1500 * time.Millisecond)
	loop:
		for {
			select {
			case m, ok := <-cl.in:
				if !ok {
					break loop
				}
				if d, isData := m["data"].(map[string]any); isData {
					n++
					if _, isString := d["content"].(string); isString {
						plain++
					}
					deadline = time.After(1500 * time.Millisecond)
				}
			case <-deadline:
				break loop
			}
		}
		fmt.Printf("user %d, chat with user %d: server returned %d messages, %d with text content\n", i, i+1, n, plain)
		return
	}
	if *flagOIDCKey != "" {
		runOidcCheck()
		return
	}
	if *flagCheckLogin != "" {
		runLoginCheck(*flagCheckLogin)
		return
	}
	if *flagCheckPush >= 0 {
		runPushCheck(*flagCheckPush)
		return
	}
	if *flagAuxCheck {
		users, _, err := loadIDs(*flagIn)
		if err != nil {
			log.Fatalf("cannot read ids file: %v (run with -setup first)", err)
		}
		runAuxCheck(users)
		return
	}
	if *flagDelivery {
		users, group, err := loadIDs(*flagIn)
		if err != nil {
			log.Fatalf("cannot read ids file: %v (run with -setup first)", err)
		}
		runDeliveryCheck(users, group)
		return
	}
	users, group, err := loadIDs(*flagIn)
	if err != nil {
		log.Fatalf("cannot read ids file: %v (run with -setup first)", err)
	}
	runLoad(users, group)
}

// runDeliveryCheck verifies delete-on-receipt through the protocol only.
//
//  1. 1:1, topic loaded: B acknowledges -> A's history is empty.
//  2. 1:1, topic unloaded: both detach, B acknowledges without attaching -> history is empty.
//  3. Group of three: one member has not acknowledged -> messages stay; once they do -> gone.
func runDeliveryCheck(users []string, groupUnused string) {
	c := &counters{}
	group := groupUnused
	mustLogin := func(i int) *client {
		u := fmt.Sprintf("%s%d", *flagPrefix, i)
		cl, err := login(i, u, u+"123", c)
		if err != nil {
			log.Fatalf("login %s: %v", u, err)
		}
		return cl
	}
	attach := func(cl *client, topic string) {
		if _, err := cl.call("sub", map[string]any{"topic": topic, "get": map[string]any{"what": "desc"}}); err != nil {
			log.Fatalf("attach: %v", err)
		}
	}
	detach := func(cl *client, topic string) {
		if _, err := cl.call("leave", map[string]any{"topic": topic}); err != nil {
			log.Fatalf("leave: %v", err)
		}
	}
	// leaveAndClose detaches first: the topic must unload once nobody is attached.
	leaveAndClose := func(cl *client, topic string) {
		detach(cl, topic)
		cl.close()
	}
	// publish sends messages and returns the server seq of the last one.
	publish := func(cl *client, topic string, from, to int) int {
		last := 0
		for k := from; k < to; k++ {
			marker := fmt.Sprintf("[check %d]", k)
			if _, err := cl.call("pub", map[string]any{"topic": topic, "content": "msg " + marker}); err != nil {
				log.Fatalf("pub: %v", err)
			}
			seq, err := waitData(cl, marker)
			if err != nil {
				log.Fatalf("echo: %v", err)
			}
			last = seq
		}
		return last
	}
	// historyCount re-attaches and counts the {data} messages the server still has.
	historyCount := func(i int, topic string) int {
		cl := mustLogin(i)
		defer cl.close()
		cl.call("sub", map[string]any{"topic": topic, "get": map[string]any{"what": "data"}})
		n := 0
		deadline := time.After(1500 * time.Millisecond)
		for {
			select {
			case m, ok := <-cl.in:
				if !ok {
					return n
				}
				if d, isData := m["data"].(map[string]any); isData {
					n++
					if *flagDebug && n <= 3 {
						fmt.Fprintf(os.Stderr, "history[%d]: topic=%v seq=%v ts=%v\n", n, d["topic"], d["seq"], d["ts"])
					}
					deadline = time.After(1500 * time.Millisecond)
				}
			case <-deadline:
				return n
			}
		}
	}
	ack := func(cl *client, topic string, seq int) {
		if err := cl.ws.WriteJSON(map[string]any{"note": map[string]any{
			"topic": topic, "what": "recv", "seq": seq}}); err != nil {
			log.Fatal(err)
		}
	}
	expect := func(stage string, got, want int) {
		status := "ok  "
		if got != want {
			status = "FAIL"
		}
		fmt.Printf("%s %-52s history=%d (want %d)\n", status, stage, got, want)
		if got != want {
			os.Exit(1)
		}
	}

	a, b := users[0], users[1]

	// 1. Loaded topic.
	A, B := mustLogin(0), mustLogin(1)
	attach(A, b)
	attach(B, a)
	seq := publish(A, b, 0, 5)
	// B drains what it received before acknowledging.
	if n := countData(B, 5); n < 5 {
		log.Fatalf("B received %d of 5 messages", n)
	}
	time.Sleep(deliveredSweepInterval + 500*time.Millisecond)
	ack(B, a, seq)
	time.Sleep(deliveredSweepInterval + 500*time.Millisecond)
	leaveAndClose(A, b)
	leaveAndClose(B, a)
	expect("1:1, loaded, B acknowledged", historyCount(0, b), 0)

	// 2. Unloaded topic: nobody attached when the acknowledgement arrives.
	A, B = mustLogin(0), mustLogin(1)
	attach(A, b)
	attach(B, a)
	seq = publish(A, b, 10, 13)
	if n := countData(B, 3); n < 3 {
		log.Fatalf("B received %d of 3 messages", n)
	}
	leaveAndClose(A, b)
	leaveAndClose(B, a)
	fmt.Println("     waiting for the topic to unload...")
	time.Sleep(7 * time.Second)
	B = mustLogin(1) // logged in, not attached
	ack(B, a, seq)
	time.Sleep(500 * time.Millisecond)
	B.close()
	expect("1:1, unloaded, B acknowledged", historyCount(0, b), 0)
	expect("1:1, unloaded, B acknowledged (B's own view)", historyCount(1, a), 0)

	// 3. Group: the third member has not acknowledged yet.
	G, H, I := mustLogin(0), mustLogin(1), mustLogin(2)
	// A dedicated group, so old messages of the shared load-test group do not
	// interfere.
	r, err := G.call("sub", map[string]any{"topic": "new",
		"desc": map[string]any{"public": map[string]any{"fn": "wsload delivery check"}}})
	if err != nil {
		log.Fatalf("create group: %v", err)
	}
	group = r.topic
	for _, uid := range users[1:3] {
		if _, err := G.call("set", map[string]any{"topic": group, "sub": map[string]any{"user": uid}}); err != nil {
			log.Fatalf("add member: %v", err)
		}
	}
	for _, cl := range []*client{H, I} { // G is attached by creating the group
		attach(cl, group)
	}
	gseq := publish(G, group, 20, 23)
	if n := countData(H, 3); n < 3 {
		log.Fatalf("H received %d of 3 messages", n)
	}
	ack(H, group, gseq)
	time.Sleep(deliveredSweepInterval + 500*time.Millisecond)
	leaveAndClose(G, group)
	leaveAndClose(H, group)
	leaveAndClose(I, group)
	expect("group, one of three members has not acknowledged", historyCount(0, group), 3)

	I = mustLogin(2)
	attach(I, group)
	ack(I, group, gseq)
	time.Sleep(deliveredSweepInterval + 500*time.Millisecond)
	leaveAndClose(I, group)
	expect("group, all members acknowledged", historyCount(1, group), 0)
	fmt.Println("all delivery checks passed")
}

// ---- External login (OpenID Connect) check ---------------------------------

// The test provider's coordinates; they must match "auth_config.oidc" of the
// server configuration.
const (
	oidcIssuer   = "http://localhost:8099"
	oidcAudience = "itango"
)

// testIdp is a miniature identity provider: one RSA signing key published as
// a JWKS document, and a token mint.
type testIdp struct {
	key  *rsa.PrivateKey
	hits int32
	// A new key id per run, so that a server which still caches the key set of
	// an earlier run has to fetch it again.
	kid string
}

func (idp *testIdp) handleJwks(w http.ResponseWriter, r *http.Request) {
	atomic.AddInt32(&idp.hits, 1)
	pub := idp.key.Public().(*rsa.PublicKey)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": idp.kid, "use": "sig", "alg": "RS256",
		"n": b64url(pub.N.Bytes()), "e": b64url(big.NewInt(int64(pub.E)).Bytes()),
	}}})
}

// token mints a signed ID token for the subject.
func (idp *testIdp) token(sub string, tweak func(map[string]any)) string {
	now := time.Now()
	head, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": idp.kid, "typ": "JWT"})
	body := map[string]any{"iss": oidcIssuer, "sub": sub, "aud": oidcAudience,
		"exp": now.Add(time.Hour).Unix(), "iat": now.Unix(), "name": sub}
	if tweak != nil {
		tweak(body)
	}
	b, _ := json.Marshal(body)
	signed := b64url(head) + "." + b64url(b)
	digest := sha256.Sum256([]byte(signed))
	sig, _ := rsa.SignPKCS1v15(crand.Reader, idp.key, crypto.SHA256, digest[:])
	return signed + "." + b64url(sig)
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func runOidcCheck() {
	pemBytes, err := os.ReadFile(*flagOIDCKey)
	if err != nil {
		log.Fatalf("cannot read the key: %v", err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		log.Fatal("not a PEM file")
	}
	idp := &testIdp{kid: fmt.Sprintf("wsload-%d", time.Now().UnixNano())}
	// "openssl genrsa" writes PKCS#1 up to OpenSSL 1.x and PKCS#8 from 3.0 on.
	if idp.key, err = x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
		var key any
		if key, err = x509.ParsePKCS8PrivateKey(block.Bytes); err != nil {
			log.Fatal(err)
		}
		idp.key = key.(*rsa.PrivateKey)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/jwks.json", idp.handleJwks)
	srv := &http.Server{Addr: ":8099", Handler: mux}
	go func() {
		if err := srv.ListenAndServe(); err != nil {
			fmt.Fprintln(os.Stderr, "wsload: test identity provider stopped:", err)
		}
	}()
	defer srv.Close()
	// Wait for the provider to accept connections.
	for i := 0; i < 50; i++ {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:8099", 100*time.Millisecond)
		if err == nil {
			conn.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	sub := fmt.Sprintf("wsload-%d", time.Now().UnixNano())
	expectUid := ""
	expect := func(stage string, ok bool, detail string) {
		status := "ok  "
		if !ok {
			status = "FAIL"
		}
		fmt.Printf("%s %-50s %s\n", status, stage, detail)
		if !ok {
			os.Exit(1)
		}
	}
	// 1. First login creates the account.
	cl, err := dial(0, &counters{})
	if err != nil {
		log.Fatal(err)
	}
	r, err := cl.call("acc", map[string]any{
		"user": "new", "login": true, "scheme": "oidc", "secret": b64(idp.token(sub, nil)),
		"desc": map[string]any{"public": map[string]any{"fn": sub}},
	})
	if err != nil {
		log.Fatalf("account creation failed: %v", err)
	}
	uid, _ := r.params["user"].(string)
	expectUid = uid
	cl.close()
	expect("first login creates the account", uid != "" && strings.HasPrefix(uid, "usr"), uid)

	// 2. A fresh token for the same subject opens the same account.
	cl, err = loginAcc("oidc", idp.token(sub, nil))
	if err != nil {
		log.Fatalf("second login failed: %v", err)
	}
	same := cl.uid == expectUid
	cl.close()
	expect("second login returns the same account", same, cl.uid)

	// 3. Another subject gets another account.
	c2, err := dial(0, &counters{})
	if err != nil {
		log.Fatal(err)
	}
	r, err = c2.call("acc", map[string]any{
		"user": "new", "login": true, "scheme": "oidc", "secret": b64(idp.token(sub+"-other", nil)),
		"desc": map[string]any{"public": map[string]any{"fn": sub + "-other"}},
	})
	if err != nil {
		log.Fatalf("third login failed: %v", err)
	}
	other, _ := r.params["user"].(string)
	c2.close()
	expect("another subject is another account", other != "" && other != expectUid, other)

	// 4. Tokens that must be refused.
	for name, tok := range map[string]string{
		"expired":        idp.token(sub, func(b map[string]any) { b["exp"] = time.Now().Add(-time.Minute).Unix() }),
		"wrong audience": idp.token(sub, func(b map[string]any) { b["aud"] = "someone-else" }),
		"wrong issuer":   idp.token(sub, func(b map[string]any) { b["iss"] = "https://evil.example.com" }),
		"tampered":       tamper(idp.token(sub, nil)),
		"garbage":        "not.a.token",
	} {
		_, err := loginAcc("oidc", tok)
		expect("refused: "+name, err != nil, "")
	}

	// 5. An unknown subject cannot just log in; it has to sign up first.
	_, err = loginAcc("oidc", idp.token(sub+"-nobody", nil))
	expect("unknown subject must sign up first", err != nil, "")

	// 6. The key set was fetched for the new key id and then reused: the
	// first token has an unknown kid (one forced fetch), all later ones are
	// served from the cache.
	expect("signing keys fetched once and cached", atomic.LoadInt32(&idp.hits) == 1,
		fmt.Sprintf("%d fetches", idp.hits))
	fmt.Println("all external login checks passed")
}

func tamper(tok string) string {
	parts := strings.Split(tok, ".")
	b, _ := json.Marshal(map[string]any{"iss": oidcIssuer, "sub": "somebody-else", "aud": oidcAudience,
		"exp": time.Now().Add(time.Hour).Unix()})
	return parts[0] + "." + b64url(b) + "." + parts[2]
}

// loginAcc is login() for schemes other than "basic".
func loginAcc(scheme, secret string) (*client, error) {
	cl, err := dial(0, &counters{})
	if err != nil {
		return nil, err
	}
	r, err := cl.call("login", map[string]any{"scheme": scheme, "secret": b64(secret)})
	if err != nil {
		cl.close()
		return nil, err
	}
	cl.uid, _ = r.params["user"].(string)
	return cl, nil
}

// runPushCheck publishes one message to a user who is offline. A login of
// wsload registers the device "wsload-<index>", so the recipient is logged in
// once and disconnected: it now has a device and no session, and the server
// must push the message to FCM; fakefcm -expect looks for it.
func runPushCheck(i int) {
	users, _, err := loadIDs(*flagIn)
	if err != nil {
		log.Fatalf("cannot read ids file: %v (run with -setup first)", err)
	}
	if i+1 >= len(users) || users[i+1] == "" {
		log.Fatalf("no user with index %d in the ids file", i+1)
	}
	c := &counters{}
	// The recipient gets its device, then goes offline.
	v := fmt.Sprintf("%s%d", *flagPrefix, i+1)
	rc, err := login(i+1, v, v+"123", c)
	if err != nil {
		log.Fatalf("login as %s: %v", v, err)
	}
	rc.close()
	// A moment, so that the server has retired the recipient's session.
	time.Sleep(time.Second)

	u := fmt.Sprintf("%s%d", *flagPrefix, i)
	cl, err := login(i, u, u+"123", c)
	if err != nil {
		log.Fatalf("login as %s: %v", u, err)
	}
	defer cl.close()
	if _, err = cl.call("sub", map[string]any{"topic": "me", "get": map[string]any{"what": "sub desc"}}); err != nil {
		log.Fatalf("sub me: %v", err)
	}
	if _, err = cl.call("sub", map[string]any{"topic": users[i+1]}); err != nil {
		log.Fatalf("attach: %v", err)
	}
	cl.pending = nil
	marker := fmt.Sprintf("[wsload push %d]", i)
	if _, err = cl.call("pub", map[string]any{"topic": users[i+1], "content": "msg " + marker}); err != nil {
		log.Fatalf("pub: %v", err)
	}
	// The echo proves the server has routed the message, and with it the push.
	if _, err = waitData(cl, marker); err != nil {
		log.Fatalf("echo: %v", err)
	}
	fmt.Printf("ok   message to offline user %d (%s) published; expect a push to device wsload-%d\n", i+1, users[i+1], i+1)
}

// runLoginCheck logs one account in: the way to prove that an existing
// account still works after its rows were sealed again.
func runLoginCheck(userpass string) {
	user, pass, ok := strings.Cut(userpass, ":")
	if !ok || user == "" || pass == "" {
		log.Fatalf("-check-login wants <login>:<password>, got %q", userpass)
	}
	cl, err := loginAcc("basic", user+":"+pass)
	if err != nil {
		fmt.Printf("FAIL login of '%s': %v\n", user, err)
		os.Exit(1)
	}
	defer cl.close()
	// The account's own profile must load: it is one of the sealed rows.
	uid := cl.uid
	// Attach to the account's own topic and read the description: the
	// profile is one of the sealed rows.
	if _, err = cl.call("sub", map[string]any{"topic": "me", "get": map[string]any{"what": "desc"}}); err != nil {
		fmt.Printf("FAIL profile of '%s': %v\n", user, err)
		os.Exit(1)
	}
	deadline := time.After(time.Duration(*flagTimeout) * time.Second)
	for {
		select {
		case m := <-cl.in:
			if g, ok := m["meta"].(map[string]any); ok {
				if _, ok := g["desc"].(map[string]any); ok {
					break
				}
			}
			continue
		case <-deadline:
			fmt.Printf("FAIL profile of '%s': no description received\n", user)
			os.Exit(1)
		}
		break
	}
	fmt.Printf("ok   login of '%s' (%s), profile loads\n", user, uid)
}

// runAuxCheck verifies the data a member publishes about themselves in a topic:
// only the member sets it, every member sees it, null clears it, oversized
// values are refused.
func runAuxCheck(users []string) {
	expect := func(stage string, ok bool, detail string) {
		status := "ok  "
		if !ok {
			status = "FAIL"
		}
		fmt.Printf("%s %-52s %s\n", status, stage, detail)
		if !ok {
			os.Exit(1)
		}
	}
	c := &counters{}
	G := mustLogin(c, 0)
	r, err := G.call("sub", map[string]any{"topic": "new",
		"desc": map[string]any{"public": map[string]any{"fn": "wsload aux check"}}})
	if err != nil {
		log.Fatal(err)
	}
	group := r.topic
	if _, err := G.call("set", map[string]any{"topic": group, "sub": map[string]any{"user": users[1]}}); err != nil {
		log.Fatal(err)
	}
	H := mustLogin(c, 1)
	if _, err := H.call("sub", map[string]any{"topic": group}); err != nil {
		log.Fatal(err)
	}

	// memberAux reads the member list through 'who' and returns 'uid's aux.
	memberAux := func(who *client, uid string) (any, *ctrl) {
		// Send without waiting for the {ctrl}: the {meta} with the member list
		// arrives before it.
		who.nextID++
		who.ws.WriteJSON(map[string]any{"get": map[string]any{"id": strconv.Itoa(who.nextID),
			"topic": group, "what": "sub"}})
		deadline := time.After(2 * time.Second)
		for {
			select {
			case m := <-who.in:
				if raw, ok := m["meta"].(map[string]any); ok {
					b, _ := json.Marshal(raw)
					var meta struct {
						Sub []struct {
							User string `json:"user"`
							Aux  any    `json:"aux"`
						} `json:"sub"`
					}
					if json.Unmarshal(b, &meta) == nil {
						for _, s := range meta.Sub {
							if s.User == uid {
								return s.Aux, nil
							}
						}
					}
				}
			case <-deadline:
				return "<not listed>", nil
			}
		}
	}

	aux, _ := memberAux(H, users[0])
	expect("no aux initially", aux == nil, fmt.Sprintf("%v", aux))

	cr, err := G.call("set", map[string]any{"topic": group, "sub": map[string]any{"aux": map[string]any{"agent": true}}})
	expect("member sets own aux", err == nil && cr != nil, fmt.Sprintf("%v", err))
	// H is attached: it must be told to refetch the member list.
	gotUpd := false
	deadline := time.After(1500 * time.Millisecond)
readUpd:
	for {
		select {
		case m := <-H.in:
			if p, ok := m["pres"].(map[string]any); ok && p["what"] == "upd" {
				gotUpd = true
				break readUpd
			}
		case <-deadline:
			break readUpd
		}
	}
	expect("attached member is told to refetch", gotUpd, "")
	aux, _ = memberAux(H, users[0])
	b, _ := json.Marshal(aux)
	expect("other member sees it", string(b) == `{"agent":true}`, string(b))

	_, err = G.call("set", map[string]any{"topic": group, "sub": map[string]any{"aux": nil}})
	expect("null clears the value", err == nil, fmt.Sprintf("%v", err))
	aux, _ = memberAux(H, users[0])
	expect("value is gone", aux == nil, fmt.Sprintf("%v", aux))

	_, err = H.call("set", map[string]any{"topic": group, "sub": map[string]any{"user": users[0], "aux": map[string]any{"x": 1}}})
	expect("cannot set another member's aux", err != nil, "")
	_, err = H.call("set", map[string]any{"topic": group, "sub": map[string]any{"aux": strings.Repeat("x", 3000)}})
	expect("oversized value is refused", err != nil, "")
	_, err = G.call("sub", map[string]any{"topic": "nch", "desc": map[string]any{"public": map[string]any{"fn": "x"}}})
	expect("channels are disabled", err != nil, "")

	// From a session that is not attached to the topic.
	if _, err := H.call("leave", map[string]any{"topic": group}); err != nil {
		log.Fatal(err)
	}
	_, err = H.call("set", map[string]any{"topic": group, "sub": map[string]any{"aux": map[string]any{"away": true}}})
	expect("member sets own aux while not attached", err == nil, fmt.Sprintf("%v", err))
	aux, _ = memberAux(G, users[1])
	b, _ = json.Marshal(aux)
	expect("seen by the other member", string(b) == `{"away":true}`, string(b))
	fmt.Println("all member aux checks passed")
}

func mustLogin(c *counters, i int) *client {
	u := fmt.Sprintf("%s%d", *flagPrefix, i)
	cl, err := login(i, u, u+"123", c)
	if err != nil {
		log.Fatal(err)
	}
	return cl
}
