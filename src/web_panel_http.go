package main

// Web management listener. Production is HTTPS only; the isolated demo is
// explicitly selected and cannot read or modify any host tunnel state.
import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed webpanel/*
var webPanelAssets embed.FS

type panelTunnel struct {
	Name          string   `json:"name"`
	Family        string   `json:"family"`
	Role          string   `json:"role"`
	Direction     string   `json:"direction"`
	Transport     string   `json:"transport"`
	Protocol      string   `json:"protocol"`
	Host          string   `json:"host"`
	ControlPort   int      `json:"controlPort"`
	PublishedPort int      `json:"publishedPort"`
	TargetPort    int      `json:"targetPort"`
	State         string   `json:"state"`
	RTT           *float64 `json:"rttMs"`
	Down          *float64 `json:"downloadMbps"`
	Up            *float64 `json:"uploadMbps"`
	Sessions      *int64   `json:"sessions"`
	Slots         *int     `json:"slots"`
	Capacity      *int     `json:"capacity"`
	Issue         string   `json:"issue"`
	Profile       string   `json:"profile"`
}
type panelHost struct {
	CPU      *float64 `json:"cpuPct"`
	RAM      *float64 `json:"ramPct"`
	RAMUsed  *float64 `json:"ramUsedMiB"`
	RAMTotal *float64 `json:"ramTotalMiB"`
	RX       *float64 `json:"rxMbps"`
	TX       *float64 `json:"txMbps"`
}
type panelState struct {
	Hostname  string        `json:"hostname"`
	HostIP    string        `json:"hostIP"`
	Version   string        `json:"version"`
	Uptime    int64         `json:"uptime"`
	Live      bool          `json:"live"`
	Demo      bool          `json:"demo"`
	UpdatedAt int64         `json:"updatedAt"`
	Host      panelHost     `json:"host"`
	Tunnels   []panelTunnel `json:"tunnels"`
}
type panelPoint struct {
	At       int64    `json:"at"`
	RTT      *float64 `json:"rttMs"`
	Down     *float64 `json:"downloadMbps"`
	Up       *float64 `json:"uploadMbps"`
	Sessions *int64   `json:"sessions"`
}
type panelRequest struct {
	Family              string         `json:"family"`
	Name                string         `json:"name"`
	Action              string         `json:"action"`
	ConfirmName         string         `json:"confirmName"`
	Role                string         `json:"role"`
	Host                string         `json:"host"`
	Transport           string         `json:"transport"`
	Protocol            string         `json:"protocol"`
	Direction           string         `json:"direction"`
	ControlPort         int            `json:"controlPort"`
	PublishedPort       int            `json:"publishedPort"`
	TargetPort          int            `json:"targetPort"`
	PairingLink         string         `json:"pairingLink"`
	Profile             string         `json:"profile"`
	PacketCarrier       string         `json:"packetCarrier"`
	PacketPeerIPv4      string         `json:"packetPeerIPv4"`
	Overlay4            string         `json:"overlay4"`
	Peer4               string         `json:"peer4"`
	TunForward          string         `json:"tunForward"`
	TunRelayPort        int            `json:"tunRelayPort"`
	TunMTU              int            `json:"tunMTU"`
	Port                int            `json:"port"`
	CapacityMode        string         `json:"capacityMode"`
	MaxStreams          *int           `json:"maxStreams"`
	FairRateMbps        *int           `json:"fairRateMbps"`
	ConnectTimeoutSec   *int           `json:"connectTimeoutSec"`
	KeepaliveSec        *int           `json:"keepaliveSec"`
	HealthIntervalSec   *int           `json:"healthIntervalSec"`
	HealthTimeoutSec    *int           `json:"healthTimeoutSec"`
	TargetHost          string         `json:"targetHost"`
	AllowRemoteBackend  bool           `json:"allowRemoteBackend"`
	ListenHost          string         `json:"listenHost"`
	PublishHost         string         `json:"publishHost"`
	NoiseCipher         string         `json:"noiseCipher"`
	PrivacyPadding      *bool          `json:"privacyPadding"`
	ResumeTCP           *bool          `json:"resumeTCP"`
	NoiseOverWeb        *bool          `json:"noiseOverWeb"`
	TLSHybridOnly       *bool          `json:"tlsHybridOnly"`
	DTLSMutualAuth      *bool          `json:"dtlsMutualAuth"`
	AllowLegacyDTLS     bool           `json:"allowLegacyDTLS"`
	AllowEthernet       bool           `json:"allowEthernet"`
	EndpointPorts       map[string]int `json:"endpointPorts"`
	Overlay6            string         `json:"overlay6"`
	Peer6               string         `json:"peer6"`
	UDPPacketSize       *int           `json:"udpPacketSize"`
	Preset              string         `json:"preset"`
	ICMPGuard           *bool          `json:"icmpGuard"`
	VerifiedFingerprint bool           `json:"verifiedFingerprint"`
	ReplaceCredentials  bool           `json:"replaceCredentials"`
	UsePairedPort       bool           `json:"usePairedPort"`
}
type panelBackend interface {
	state() panelState
	history(panelRequest) ([]panelPoint, error)
	config(panelRequest) (map[string]any, error)
	logs(panelRequest) ([]string, error)
	action(panelRequest) error
	pair(panelRequest) (string, error)
	create(panelRequest) (string, error)
	edit(panelRequest) error
	benchmark(panelRequest) (BenchResult, error)
	checkPort(int) (string, error)
}
type panelAttempt struct {
	n     int
	until time.Time
}
type panelHTTP struct {
	backend      panelBackend
	password     string
	secure, demo bool
	origin       string
	mu           sync.Mutex
	sessions     map[[32]byte]time.Time
	attempts     map[string]panelAttempt
	global       panelAttempt
	ops          chan struct{}
	parity       *panelParity
}

func newPanelHTTP(b panelBackend, password, origin string, demo bool) *panelHTTP {
	hash, err := panelHashPassword(password)
	if err != nil {
		panic(err)
	}
	return newPanelHTTPHash(b, hash, origin, demo)
}
func newPanelHTTPHash(b panelBackend, hash, origin string, demo bool) *panelHTTP {
	return &panelHTTP{backend: b, password: hash, secure: !demo, demo: demo, origin: origin, sessions: make(map[[32]byte]time.Time), attempts: make(map[string]panelAttempt), ops: make(chan struct{}, 1), parity: &panelParity{}}
}

const panelCookie = "mekrov_web_session"

func (p *panelHTTP) cookie(w http.ResponseWriter, token string, age int) {
	http.SetCookie(w, &http.Cookie{Name: panelCookie, Value: token, Path: "/", HttpOnly: true, Secure: p.secure, SameSite: http.SameSiteStrictMode, MaxAge: age})
}
func panelJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func panelErr(w http.ResponseWriter, status int, e error) {
	panelJSON(w, status, map[string]string{"error": e.Error()})
}
func (p *panelHTTP) signedIn(r *http.Request) bool {
	c, e := r.Cookie(panelCookie)
	if e != nil || len(c.Value) != 43 {
		return false
	}
	k := sha256.Sum256([]byte(c.Value))
	p.mu.Lock()
	defer p.mu.Unlock()
	expires, ok := p.sessions[k]
	return ok && time.Now().Before(expires)
}
func panelRemoteIP(r *http.Request) string {
	a, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil {
		return "unknown"
	}
	return a
}
func (p *panelHTTP) login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if e := panelDecode(w, r, &req); e != nil {
		panelErr(w, 400, e)
		return
	}
	now := time.Now()
	ip := panelRemoteIP(r)
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, a := range p.attempts {
		if !now.Before(a.until) {
			delete(p.attempts, k)
		}
	}
	for k, t := range p.sessions {
		if !now.Before(t) {
			delete(p.sessions, k)
		}
	}
	if !now.Before(p.global.until) {
		p.global = panelAttempt{until: now.Add(time.Minute)}
	}
	a := p.attempts[ip]
	if !now.Before(a.until) {
		a = panelAttempt{until: now.Add(time.Minute)}
	}
	if a.n >= 5 || p.global.n >= 40 || len(p.attempts) > 512 {
		w.Header().Set("Retry-After", "60")
		panelErr(w, 429, errors.New("Too many attempts. Try again in one minute."))
		return
	}
	if !panelVerifyPassword(p.password, req.Password) {
		a.n++
		p.global.n++
		p.attempts[ip] = a
		panelErr(w, 401, errors.New("Incorrect password"))
		return
	}
	if len(p.sessions) >= 32 {
		panelErr(w, 429, errors.New("Too many active sessions; sign out or wait"))
		return
	}
	delete(p.attempts, ip)
	if old, e := r.Cookie(panelCookie); e == nil {
		delete(p.sessions, sha256.Sum256([]byte(old.Value)))
	}
	token := make([]byte, 32)
	if _, e := rand.Read(token); e != nil {
		panelErr(w, 500, errors.New("Unable to start secure session"))
		return
	}
	t := base64.RawURLEncoding.EncodeToString(token)
	p.sessions[sha256.Sum256([]byte(t))] = now.Add(8 * time.Hour)
	p.cookie(w, t, 8*3600)
	panelJSON(w, 200, map[string]bool{"ok": true})
}
func panelDecode(w http.ResponseWriter, r *http.Request, v any) error {
	if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		return errors.New("JSON required")
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return errors.New("Invalid request body")
	}
	if e := d.Decode(new(any)); e != io.EOF {
		return errors.New("Exactly one JSON request expected")
	}
	return nil
}
func (p *panelHTTP) authorizedOrigin(r *http.Request) bool {
	// Requests must target the configured host, with a matching browser origin.
	u, e := url.Parse(p.origin)
	if e != nil || !strings.EqualFold(r.Host, u.Host) {
		return false
	}
	if o := r.Header.Get("Origin"); o != "" && o != p.origin {
		return false
	}
	return r.Header.Get("Sec-Fetch-Site") != "cross-site"
}
func (p *panelHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'")
	if p.secure {
		w.Header().Set("Strict-Transport-Security", "max-age=86400")
	}
	if !p.authorizedOrigin(r) {
		panelErr(w, 403, errors.New("Invalid panel host or origin"))
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		if r.Method != "GET" && r.Method != "HEAD" {
			w.WriteHeader(405)
			return
		}
		if r.URL.Path == "/" {
			r.URL.Path = "/index.html"
		}
		// No directory listings or arbitrary file access.
		path := strings.TrimPrefix(r.URL.Path, "/")
		if !fs.ValidPath(path) || strings.Contains(path, "..") {
			http.NotFound(w, r)
			return
		}
		if st, e := fs.Stat(webPanelAssets, "webpanel/"+path); e != nil || st.IsDir() {
			http.NotFound(w, r)
			return
		}
		sub, _ := fs.Sub(webPanelAssets, "webpanel")
		if path == "index.html" {
			b, _ := fs.ReadFile(sub, path)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(b)
			return
		}
		http.FileServer(http.FS(sub)).ServeHTTP(w, r)
		return
	}
	if r.Method != "GET" && r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	if r.Method == "POST" && (r.Header.Get("X-Mekrov-Request") != "1" || r.Header.Get("Origin") != p.origin) {
		panelErr(w, 403, errors.New("Request origin verification failed"))
		return
	}
	path := r.URL.Path
	if path == "/api/info" && r.Method == "GET" {
		panelJSON(w, 200, map[string]any{"demo": p.demo, "version": version})
		return
	}
	if path == "/api/login" && r.Method == "POST" {
		p.login(w, r)
		return
	}
	if !p.signedIn(r) {
		panelErr(w, 401, errors.New("Please sign in"))
		return
	}
	if path == "/api/logout" && r.Method == "POST" {
		if c, e := r.Cookie(panelCookie); e == nil {
			p.mu.Lock()
			delete(p.sessions, sha256.Sum256([]byte(c.Value)))
			p.mu.Unlock()
		}
		p.cookie(w, "", -1)
		panelJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	if path == "/api/state" && r.Method == "GET" {
		panelJSON(w, 200, p.backend.state())
		return
	}
	if path == "/api/pair-fingerprint" {
		p.pairPreview(w, r)
		return
	}
	if path == "/api/panel-info" || path == "/api/panel-action" {
		p.serveSelf(w, r)
		return
	}
	if strings.HasPrefix(path, "/api/parity/") {
		p.serveParity(w, r)
		return
	}
	q := panelRequest{Family: r.URL.Query().Get("family"), Name: r.URL.Query().Get("name")}
	if r.Method == "POST" {
		if e := panelDecode(w, r, &q); e != nil {
			panelErr(w, 400, e)
			return
		}
	}
	if path != "/api/checkport" && path != "/api/create" && (!safeName.MatchString(q.Name) || !panelFamily(q.Family)) {
		panelErr(w, 400, errors.New("Invalid tunnel identity"))
		return
	}
	if path == "/api/create" && (!panelFamily(q.Family) || !safeName.MatchString(q.Name)) {
		panelErr(w, 400, errors.New("Invalid new tunnel identity"))
		return
	}
	if r.Method == "POST" && path != "/api/checkport" {
		select {
		case p.ops <- struct{}{}:
			defer func() { <-p.ops }()
		default:
			panelErr(w, 409, errors.New("Another management operation is running"))
			return
		}
	}
	var result any
	var e error
	switch {
	case path == "/api/config" && r.Method == "GET":
		result, e = p.backend.config(q)
	case path == "/api/history" && r.Method == "GET":
		var a []panelPoint
		a, e = p.backend.history(q)
		if a == nil {
			a = []panelPoint{}
		}
		result = map[string]any{"points": a}
	case path == "/api/logs" && r.Method == "GET":
		var a []string
		a, e = p.backend.logs(q)
		if a == nil {
			a = []string{}
		}
		result = map[string]any{"lines": a}
	case path == "/api/pair" && r.Method == "GET":
		var a string
		a, e = p.backend.pair(q)
		result = map[string]string{"pairingLink": a}
	case path == "/api/action" && r.Method == "POST":
		if q.Action == "delete" && q.ConfirmName != q.Name {
			e = errors.New("Type the exact tunnel name to confirm deletion")
		} else {
			e = p.backend.action(q)
		}
		result = map[string]bool{"ok": true}
	case path == "/api/create" && r.Method == "POST":
		var a string
		a, e = p.backend.create(q)
		result = map[string]string{"pairingLink": a}
	case path == "/api/edit" && r.Method == "POST":
		e = p.backend.edit(q)
		result = map[string]bool{"ok": true}
	case path == "/api/benchmark" && r.Method == "POST":
		result, e = p.backend.benchmark(q)
	case path == "/api/checkport" && r.Method == "POST":
		var a string
		a, e = p.backend.checkPort(q.Port)
		result = map[string]string{"text": a}
	default:
		panelErr(w, 404, errors.New("Unknown operation"))
		return
	}
	if e != nil {
		panelErr(w, 400, errors.New(redactConnectionText(e.Error())))
		return
	}
	panelJSON(w, 200, result)
}
func panelFamily(f string) bool { return f == "native" || f == "tun" || f == "frp" || f == "xdi" }
func newPanelServer(addr string, p *panelHTTP) *http.Server {
	return &http.Server{Addr: addr, Handler: p, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
}

// A panel restart cancels in-progress temporary connection tests and permits
// their owned listener/service cleanup before systemd terminates the process.
func serveWebPanelGraceful(p *panelHTTP, srv *http.Server, cert, key string) error {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		if cert != "" {
			done <- srv.ListenAndServeTLS(cert, key)
		} else {
			done <- srv.ListenAndServe()
		}
	}()
	select {
	case e := <-done:
		stop, finish := context.WithTimeout(context.Background(), 10*time.Second)
		defer finish()
		p.stopParityJobs(stop)
		if errors.Is(e, http.ErrServerClosed) {
			return nil
		}
		return e
	case <-ctx.Done():
		stop, finish := context.WithTimeout(context.Background(), 12*time.Second)
		defer finish()
		cleanup := make(chan struct{})
		go func() { p.stopParityJobs(stop); close(cleanup) }()
		e := srv.Shutdown(stop)
		select {
		case <-cleanup:
		case <-stop.Done():
		}
		if e != nil {
			_ = srv.Close()
			return e
		}
		return nil
	}
}
func runWebPanel() error {
	c, e := loadWebPanelConfig()
	if e != nil {
		return e
	}
	if e = ensureRoot(); e != nil {
		return e
	}
	origin := "https://" + net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	b := newProductionPanel(c.Host)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.collect(ctx)
	p := newPanelHTTPHash(b, c.PasswordHash, origin, false)
	srv := newPanelServer(net.JoinHostPort(c.Host, strconv.Itoa(c.Port)), p)
	return serveWebPanelGraceful(p, srv, c.CertPath, c.KeyPath)
}
func runWebPanelDemo() error {
	const addr = "127.0.0.1:18881"
	p := newPanelHTTP(newDemoPanel(), "mekrov-demo-2027", "http://"+addr, true)
	fmt.Println("Mekrov visual demo only: http://" + addr)
	return serveWebPanelGraceful(p, newPanelServer(addr, p), "", "")
}
