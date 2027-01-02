package main

// Privileged parity operations are fixed, typed and identity-scoped. No shell,
// arbitrary unit name or user-selected filesystem path crosses this interface.
import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type panelParityRequest struct {
	panelRequest
	Confirmation    string   `json:"confirmation"`
	Cases           []string `json:"cases"`
	Base            int      `json:"base"`
	ExactControl    int      `json:"exactControl"`
	EthernetPeer    string   `json:"ethernetPeer"`
	XDIHost         string   `json:"xdiHost"`
	XDIPreset       string   `json:"xdiPreset"`
	XDIGuard        bool     `json:"xdiGuard"`
	Gaming          bool     `json:"gaming"`
	JobID           string   `json:"jobId"`
	Passphrase      string   `json:"passphrase"`
	Repeat          string   `json:"repeat"`
	Archive         []byte   `json:"archive"`
	ExpectedVersion string   `json:"expectedVersion"`
	ExpectedCurrent string   `json:"expectedCurrent"`
	Budget          string   `json:"budget"`
	Before          string   `json:"before"`
	After           string   `json:"after"`
	Route           string   `json:"route"`
}
type panelParityJob struct {
	ID          string                 `json:"id"`
	Kind        string                 `json:"kind"`
	Status      string                 `json:"status"`
	Stage       string                 `json:"stage"`
	Started     int64                  `json:"started"`
	Finished    int64                  `json:"finished,omitempty"`
	PairingLink string                 `json:"pairingLink,omitempty"`
	Report      *connectionBoardReport `json:"report,omitempty"`
	Result      any                    `json:"result,omitempty"`
	Error       string                 `json:"error,omitempty"`
	Notes       []string               `json:"notes,omitempty"`
}
type panelParity struct {
	mu     sync.Mutex
	latest panelParityJob
	cancel context.CancelFunc
	done   chan struct{}
	closed bool
}

func (p *panelParity) snapshot() panelParityJob {
	p.mu.Lock()
	defer p.mu.Unlock()
	v := p.latest
	v.Notes = append([]string(nil), v.Notes...)
	if v.Report != nil {
		r := *v.Report
		r.Rows = append([]connectionBoardRow(nil), r.Rows...)
		r.Retired = append([]string(nil), r.Retired...)
		v.Report = &r
	}
	return v
}
func (p *panelParity) stop(ctx context.Context) {
	p.mu.Lock()
	p.closed = true
	cancel, done := p.cancel, p.done
	p.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
		}
	}
}
func (p *panelHTTP) stopParityJobs(ctx context.Context) {
	if p.parity != nil {
		p.parity.stop(ctx)
	}
}
func (p *panelParity) cancelJob(id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.latest.ID != id || p.cancel == nil {
		return errors.New("No matching running operation")
	}
	if p.latest.Kind != "connection-test" {
		return errors.New("Only a temporary Connection Test can be cancelled. A verified software update must finish its staging transaction.")
	}
	p.cancel()
	p.latest.Stage = "Cancellation requested; cleaning up"
	return nil
}
func (p *panelParity) mutate(id string, fn func(*panelParityJob)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.latest.ID == id {
		fn(&p.latest)
	}
}
func (p *panelHTTP) startParityJob(kind string, run func(context.Context, string) (any, error)) (string, error) {
	// The same management lock as synchronous tunnel operations is retained for
	// the full asynchronous operation, including cancellation cleanup.
	select {
	case p.ops <- struct{}{}:
	default:
		return "", errors.New("Another management operation is running")
	}
	p.parity.mu.Lock()
	if p.parity.closed || p.parity.cancel != nil {
		p.parity.mu.Unlock()
		<-p.ops
		return "", errors.New("Another operation is running or panel is stopping")
	}
	var idb [16]byte
	if _, e := rand.Read(idb[:]); e != nil {
		p.parity.mu.Unlock()
		<-p.ops
		return "", e
	}
	id := hex.EncodeToString(idb[:])
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	p.parity.cancel, p.parity.done = cancel, done
	p.parity.latest = panelParityJob{ID: id, Kind: kind, Status: "running", Stage: "Preparing", Started: time.Now().UnixMilli()}
	p.parity.mu.Unlock()
	go func() {
		defer func() { cancel(); <-p.ops; close(done) }()
		result, e := run(ctx, id)
		p.parity.mu.Lock()
		defer p.parity.mu.Unlock()
		v := &p.parity.latest
		v.Finished = time.Now().UnixMilli()
		v.PairingLink = ""
		v.Result = result
		v.Status = "complete"
		if e != nil {
			v.Status = "failed"
			v.Error = redactConnectionText(e.Error())
		}
		if ctx.Err() != nil {
			v.Status = "cancelled"
		}
		p.parity.cancel = nil
	}()
	return id, nil
}
func (p *panelHTTP) serveParity(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/parity/")
	if path == "job" && r.Method == "GET" {
		panelJSON(w, 200, p.parity.snapshot())
		return
	}
	if path == "catalog" && r.Method == "GET" {
		var cases []map[string]any
		for _, c := range connectionCases {
			cases = append(cases, map[string]any{"id": c.ID, "label": checkRowName(c.ID), "ethernet": c.Ethernet, "xdi": c.XDI, "protocol": c.Protocol})
		}
		panelJSON(w, 200, map[string]any{"cases": cases, "demo": p.demo})
		return
	}
	if r.Method != "POST" {
		panelErr(w, 405, errors.New("POST required"))
		return
	}
	var q panelParityRequest
	// Backups are encrypted, bounded archives. Other JSON calls retain a much
	// smaller ordinary payload cap. No multipart filenames or host paths.
	maxBody := int64(128 << 10)
	if path == "backup-preview" || path == "backup-restore" {
		maxBody = int64(backupMaxSize)*4/3 + 8192
	}
	if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		panelErr(w, 400, errors.New("JSON required"))
		return
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	d.DisallowUnknownFields()
	if e := d.Decode(&q); e != nil {
		panelErr(w, 400, errors.New("Invalid operation request"))
		return
	}
	if e := d.Decode(new(any)); e != io.EOF {
		panelErr(w, 400, errors.New("Unexpected trailing request data"))
		return
	}
	// The job cancel endpoint must remain reachable while the job owns the lock.
	if path == "job-cancel" {
		if e := p.parity.cancelJob(q.JobID); e != nil {
			panelErr(w, 400, e)
		} else {
			panelJSON(w, 200, map[string]bool{"ok": true})
		}
		return
	}
	if path == "connection-start" || path == "update-stage" {
		var id string
		var e error
		if path == "connection-start" {
			id, e = p.parityConnection(q)
		} else {
			id, e = p.parityUpdateStage(q)
		}
		if e != nil {
			panelErr(w, 400, errors.New(redactConnectionText(e.Error(), q.PairingLink)))
		} else {
			panelJSON(w, 202, map[string]string{"jobId": id})
		}
		return
	}
	switch path {
	case "backup-create", "backup-preview", "backup-restore", "update-status", "update-check", "update-activate", "update-rollback", "budget-status", "budget-apply", "budget-restore", "budget-boot-enable", "budget-boot-disable", "doctor", "analytics", "smart", "gaming":
	default:
		panelErr(w, 404, errors.New("Unknown advanced operation"))
		return
	}
	select {
	case p.ops <- struct{}{}:
		defer func() { <-p.ops }()
	default:
		panelErr(w, 409, errors.New("Another management operation is running"))
		return
	}
	var result any
	var e error
	switch {
	case strings.HasPrefix(path, "backup-"):
		result, e = p.parityBackup(path, q)
	case strings.HasPrefix(path, "update-"):
		result, e = p.parityUpdate(path, q)
	case strings.HasPrefix(path, "budget-"):
		result, e = p.parityBudget(path, q)
	default:
		result, e = p.parityTunnel(path, q)
	}
	if e != nil {
		panelErr(w, 400, errors.New(redactConnectionText(e.Error(), q.PairingLink, q.Passphrase, q.Repeat)))
		return
	}
	panelJSON(w, 200, result)
}
func parityRequire(q panelParityRequest, expected string) error {
	if q.Confirmation != expected {
		return fmt.Errorf("Type the exact confirmation: %s", expected)
	}
	return nil
}
func (p *panelHTTP) parityConnection(q panelParityRequest) (string, error) {
	if e := parityRequire(q, "START TEMPORARY TEST"); e != nil {
		return "", e
	}
	if q.Role != "server" && q.Role != "client" {
		return "", errors.New("Choose test server or client")
	}
	if p.demo {
		return p.startParityJob("connection-test", func(ctx context.Context, id string) (any, error) {
			cases := q.Cases
			if len(cases) == 0 {
				cases = []string{"mekrov-tcp", "tcp-tls", "frp-quic", "xdi-rvs"}
			}
			if q.Role == "client" && q.PairingLink == "" {
				return nil, errors.New("Demo requires a sample link")
			}
			for i := 0; i <= 12; i++ {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(600 * time.Millisecond):
				}
				r := connectionBoardReport{Stage: "DEMO · sample test progress", Final: i == 12}
				for k, c := range cases {
					if _, _, ok := connectionCaseByID(c); !ok {
						continue
					}
					n := i * 5
					row := connectionBoardRow{ID: c, TestedPort: "Sample endpoint", Status: "testing", Phase: "echo", Tried: n, Total: 60, OK: n, RTT: float64(23 + k*11), RTTKnown: i > 0}
					if i == 12 {
						row.Status = "ok"
						row.Detail = "Synthetic demonstration only; no network measurement"
					}
					r.Rows = append(r.Rows, row)
				}
				p.parity.mutate(id, func(v *panelParityJob) {
					v.Report = &r
					v.Stage = r.Stage
					if q.Role == "server" && i < 12 {
						v.PairingLink = "mekrov-demo://sample-only"
					}
				})
			}
			return map[string]any{"demo": true, "message": "Sample-only; no host touched"}, nil
		})
	}
	if e := ensureRoot(); e != nil {
		return "", e
	}
	if e := checkAvailable(); e != nil {
		return "", e
	}
	var plan connectionPlan
	var master Config
	var e error
	if q.Role == "client" {
		plan, e = decodeConnectionPlan(q.PairingLink)
		if e != nil {
			return "", e
		}
		if plan.XDIGuard && !q.XDIGuard {
			return "", errors.New("The peer requests temporary scoped ICMP guard. Confirm this explicitly on this host.")
		}
	} else {
		plan, master, e = parityConnectionPlan(q)
		if e != nil {
			return "", e
		}
	}
	return p.startParityJob("connection-test", func(ctx context.Context, id string) (any, error) {
		update := func(r connectionBoardReport, _ bool) {
			r = checkSanitizeReport(r)
			r.Retired = append([]string(nil), r.Retired...)
			for i := range r.Rows {
				r.Rows[i].Detail = redactConnectionText(r.Rows[i].Detail, plan.Token, master.KeyPEM, master.NoisePrivate)
			}
			p.parity.mutate(id, func(v *panelParityJob) { v.Report = &r; v.Stage = r.Stage })
		}
		view := connectionTestView{draw: update, pair: func(s string) {
			p.parity.mutate(id, func(v *panelParityJob) { v.PairingLink = s; v.Stage = "Waiting for peer" })
		}, wait: func(a, b, total int, d time.Duration) {
			p.parity.mutate(id, func(v *panelParityJob) {
				v.Stage = fmt.Sprintf("Rendezvous: %d probes · %d/%d verified · %s", a, b, total, d.Round(time.Second))
			})
		}, waitDone: func() {}, detail: func([]connectionBoardRow) {}, note: func(s string) { p.parity.mutate(id, func(v *panelParityJob) { v.Notes = append(v.Notes, s) }) }}
		if q.Role == "server" {
			e = executeConnectionTestServer(ctx, plan, master, view)
		} else {
			e = executeConnectionTestClient(ctx, plan, view)
		}
		if e != nil {
			e = errors.New(redactConnectionText(e.Error(), plan.Token, master.KeyPEM, master.NoisePrivate))
		}
		return nil, e
	})
}
func parityConnectionPlan(q panelParityRequest) (connectionPlan, Config, error) {
	var p connectionPlan
	var m Config
	var e error
	if q.Base < 1024 || q.Base+3*len(connectionCases)-1 > 65535 || !validHost(q.Host) || len(q.Cases) == 0 || len(q.Cases) > len(connectionCases) {
		return p, m, errors.New("Invalid test host, base port or case selection")
	}
	var idb [4]byte
	if _, e = rand.Read(idb[:]); e != nil {
		return p, m, e
	}
	id := "mkvcheck-" + hex.EncodeToString(idb[:])
	m, e = newServer(id, q.Host, "reverse", "tcp", "balanced", "mekrov-tcp", q.Base, q.Base+1, q.Base+2)
	if e != nil {
		return p, m, e
	}
	p = connectionPlan{Version: connectionPlanVersion, Build: version, ID: id, Host: q.Host, Base: q.Base, Token: m.Token, Cert: m.CertPEM, Noise: m.NoisePublic, Cases: append([]string(nil), q.Cases...), EthernetPeer: q.EthernetPeer, XDIPeerIP: q.XDIHost, XDIPreset: q.XDIPreset, XDIGuard: q.XDIGuard, ExactControl: q.ExactControl, Gaming: q.Gaming}
	seen := map[string]bool{}
	for _, c := range p.Cases {
		if _, _, ok := connectionCaseByID(c); !ok || seen[c] {
			return p, m, errors.New("Invalid or duplicated Connection Test case")
		}
		seen[c] = true
		switch c {
		case "xdi-rvs":
			p.XDILogicalID, e = pickXDITestLogicalID(p.XDILogicalUDP)
		case "xdi-rvs-udp":
			p.XDILogicalUDP, e = pickXDITestLogicalID(p.XDILogicalID)
		}
		if e != nil {
			return p, m, e
		}
	}
	return p, m, p.validate()
}
