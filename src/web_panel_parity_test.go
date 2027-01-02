package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"testing"
	"time"
)

func TestWebPanelParityDemoAuthBackupAndJobs(t *testing.T) {
	p := newPanelHTTP(newDemoPanel(), "demo-test-password", "http://127.0.0.1:18881", true)
	do := func(method, path string, data any, c *http.Cookie, status int) []byte {
		t.Helper()
		body := ""
		if data != nil {
			b, e := json.Marshal(data)
			if e != nil {
				t.Fatal(e)
			}
			body = string(b)
		}
		w := panelTestCall(p, method, path, body, c, p.origin, "1")
		if w.Code != status {
			t.Fatalf("%s %s: %d != %d %s", method, path, w.Code, status, w.Body.String())
		}
		return w.Body.Bytes()
	}
	do("GET", "/api/parity/catalog", nil, nil, 401)
	w := panelTestCall(p, "POST", "/api/login", `{"password":"demo-test-password"}`, nil, p.origin, "1")
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	c := w.Result().Cookies()[0]
	if w = panelTestCall(p, "POST", "/api/parity/backup-create", `{"passphrase":"a-long-encryption-password","repeat":"a-long-encryption-password"}`, c, p.origin, ""); w.Code != 403 {
		t.Fatalf("missing CSRF accepted: %d", w.Code)
	}
	if w = panelTestCall(p, "POST", "/api/parity/backup-create", `{"passphrase":"a-long-encryption-password","repeat":"a-long-encryption-password"}`, c, "https://unrelated.invalid", "1"); w.Code != 403 {
		t.Fatalf("foreign origin accepted: %d", w.Code)
	}
	var cat struct {
		Cases []struct{ ID string }
		Demo  bool
	}
	if e := json.Unmarshal(do("GET", "/api/parity/catalog", nil, c, 200), &cat); e != nil || len(cat.Cases) != len(connectionCases) || !cat.Demo {
		t.Fatal("wrong case catalog", e)
	}
	pass := "a-long-encryption-password"
	var backup struct {
		Archive []byte
		Demo    bool
	}
	if e := json.Unmarshal(do("POST", "/api/parity/backup-create", map[string]any{"passphrase": pass, "repeat": pass}, c, 200), &backup); e != nil || !backup.Demo || len(backup.Archive) == 0 {
		t.Fatal("backup missing", e)
	}
	m, e := decryptBackup(backup.Archive, []byte(pass))
	if e != nil || len(m.Native) != 1 || m.Native[0].Name != "demo-backup" {
		t.Fatal("not a real encrypted portable manifest", e)
	}
	b := map[string]any{"archive": backup.Archive, "passphrase": pass}
	do("POST", "/api/parity/backup-preview", b, c, 200)
	do("POST", "/api/parity/backup-restore", b, c, 400)
	b["confirmation"] = "RESTORE STOPPED CONFIGURATIONS"
	do("POST", "/api/parity/backup-restore", b, c, 200)
	for _, path := range []string{"update-status", "update-check"} {
		do("POST", "/api/parity/"+path, map[string]any{}, c, 200)
	}
	do("POST", "/api/parity/budget-status", map[string]any{"budget": "tcp"}, c, 200)
	do("POST", "/api/parity/doctor", map[string]any{"family": "native", "name": "atlas-core"}, c, 200)
	q := map[string]any{"role": "server", "confirmation": "START TEMPORARY TEST", "cases": []string{"mekrov-tcp"}, "base": 28000, "host": "127.0.0.1"}
	var job struct {
		JobID string `json:"jobId"`
	}
	if e = json.Unmarshal(do("POST", "/api/parity/connection-start", q, c, 202), &job); e != nil || job.JobID == "" {
		t.Fatal("job id missing", e)
	}
	do("POST", "/api/parity/connection-start", q, c, 400)
	do("POST", "/api/parity/job-cancel", map[string]any{"jobId": "wrong"}, c, 400)
	do("POST", "/api/parity/job-cancel", map[string]any{"jobId": job.JobID}, c, 200)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && p.parity.snapshot().Status == "running" {
		time.Sleep(10 * time.Millisecond)
	}
	j := p.parity.snapshot()
	if j.Status != "cancelled" || j.PairingLink != "" {
		t.Fatalf("cancel cleanup incomplete: %+v", j)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	p.stopParityJobs(ctx)
	if _, e = p.startParityJob("closed", func(context.Context, string) (any, error) { return nil, nil }); e == nil {
		t.Fatal("job accepted after shutdown")
	}
}
func TestWebPanelParityConnectionPlanValidation(t *testing.T) {
	q := panelParityRequest{panelRequest: panelRequest{Role: "server", Host: "127.0.0.1"}, Cases: []string{"mekrov-tcp", "tcp-tls"}, Base: 28000}
	p, m, e := parityConnectionPlan(q)
	if e != nil || len(p.Cases) != 2 || m.KeyPEM == "" {
		t.Fatal(e)
	}
	link, e := encodeConnectionPlan(p)
	if e != nil {
		t.Fatal(e)
	}
	d, e := decodeConnectionPlan(link)
	if e != nil || d.Noise != p.Noise {
		t.Fatal(e)
	}
	q.Cases = []string{"mekrov-tcp", "mekrov-tcp"}
	if _, _, e = parityConnectionPlan(q); e == nil {
		t.Fatal("duplicate accepted")
	}
	q.Cases = []string{"mekrov-tcp", "tcp-tls"}
	q.ExactControl = 28001
	if _, _, e = parityConnectionPlan(q); e == nil {
		t.Fatal("exact port with multiple cases accepted")
	}
}
func TestWebPanelParityProductionRejectsUnconfirmedOrInvalid(t *testing.T) {
	p := newPanelHTTP(newDemoPanel(), "test-administrator-password", "https://192.0.2.10:54321", false)
	login := panelTestCall(p, "POST", "/api/login", `{"password":"test-administrator-password"}`, nil, p.origin, "1")
	if login.Code != 200 {
		t.Fatal(login.Code)
	}
	c := login.Result().Cookies()[0]
	for _, r := range []struct {
		path, body string
		status     int
	}{{"connection-start", `{"role":"server","host":"127.0.0.1","cases":["mekrov-tcp"],"base":28000}`, 400}, {"doctor", `{"name":"../../etc","family":"native"}`, 400}, {"update-stage", `{"expectedVersion":"0.2.99","url":"https://evil.invalid"}`, 400}, {"../../command", `{"command":"id"}`, 400}, {"unknown", `{}`, 404}, {"budget-apply", `{"budget":"tcp"}`, 400}} {
		w := panelTestCall(p, "POST", "/api/parity/"+r.path, r.body, c, p.origin, "1")
		if w.Code != r.status {
			t.Fatalf("%s got %d: %s", r.path, w.Code, w.Body.String())
		}
	}
}
func TestWebPanelParitySharedConnectionRunnerReal(t *testing.T) {
	bin := os.Getenv("MEKROV_MEASURE_TEST_BINARY")
	if bin == "" {
		t.Skip("actual released measurement helper unavailable")
	}
	old := checkHelperBinary
	checkHelperBinary = bin
	defer func() { checkHelperBinary = old }()
	if e := checkAvailable(); e != nil {
		t.Fatal(e)
	}
	p, m := connectionFixture(t, "127.0.0.1", []string{"mekrov-tcp"})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pair := make(chan string, 1)
	report := make(chan connectionBoardReport, 100)
	noNote := func(string) {}
	view := connectionTestView{draw: func(r connectionBoardReport, _ bool) {
		r.Rows = append([]connectionBoardRow(nil), r.Rows...)
		select {
		case report <- r:
		default:
		}
	}, pair: func(s string) { pair <- s }, wait: func(int, int, int, time.Duration) {}, waitDone: func() {}, detail: func([]connectionBoardRow) {}, note: noNote}
	srvDone := make(chan error, 1)
	go func() { srvDone <- executeConnectionTestServer(ctx, p, m, view) }()
	var link string
	select {
	case link = <-pair:
	case e := <-srvDone:
		t.Fatal(e)
	case <-ctx.Done():
		t.Fatal("server never issued pairing")
	}
	peer, e := decodeConnectionPlan(link)
	if e != nil {
		t.Fatal(e)
	}
	clientReport := make(chan connectionBoardReport, 100)
	cv := connectionTestView{draw: func(r connectionBoardReport, _ bool) {
		r.Rows = append([]connectionBoardRow(nil), r.Rows...)
		select {
		case clientReport <- r:
		default:
		}
	}, detail: func([]connectionBoardRow) {}}
	cliDone := make(chan error, 1)
	go func() { cliDone <- executeConnectionTestClient(ctx, peer, cv) }()
	gotServer, gotClient := false, false
	for !gotServer || !gotClient {
		select {
		case r := <-report:
			for _, row := range r.Rows {
				gotServer = gotServer || row.OK > 0
			}
		case r := <-clientReport:
			for _, row := range r.Rows {
				gotClient = gotClient || row.OK > 0
			}
		case <-ctx.Done():
			t.Fatalf("actual web executor progress missing server=%v foreign=%v", gotServer, gotClient)
		}
	}
	cancel()
	for _, d := range []chan error{srvDone, cliDone} {
		select {
		case e := <-d:
			if e != nil && !errors.Is(e, context.Canceled) {
				t.Errorf("cleanup error: %v", e)
			}
		case <-time.After(15 * time.Second):
			t.Fatal("executor did not clean up on cancellation")
		}
	}
	c, _, _ := connectionCaseByID("mekrov-tcp")
	ctrl, pub, target := connectionPorts(p, c)
	for _, port := range []int{ctrl, pub, target} {
		l, e := net.Listen("tcp", addrFor("127.0.0.1", port))
		if e != nil {
			t.Fatalf("temporary listener %d remained after stop: %v", port, e)
		}
		l.Close()
	}
	t.Log("actual authenticated echo and mirrored progress through real shared runner on loopback; all temporary listeners removed")
}
