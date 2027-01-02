package main

// Panel administration is intentionally separate from tunnel administration.
// The one-shot helper only manages the owned HTTPS panel service. It never
// receives passwords on its command line or accepts arbitrary commands.
import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

type panelSelfRequest struct {
	Action          string `json:"action"`
	CurrentPassword string `json:"currentPassword"`
	NewPassword     string `json:"newPassword"`
	RepeatPassword  string `json:"repeatPassword"`
	Port            int    `json:"port"`
	Confirm         string `json:"confirm"`
}

func (p *panelHTTP) selfReauth(r *http.Request, s string) (bool, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for k, a := range p.attempts {
		if !now.Before(a.until) {
			delete(p.attempts, k)
		}
	}
	if !now.Before(p.global.until) {
		p.global = panelAttempt{until: now.Add(time.Minute)}
	}
	ip := panelRemoteIP(r)
	a := p.attempts[ip]
	if !now.Before(a.until) {
		a = panelAttempt{until: now.Add(time.Minute)}
	}
	if a.n >= 5 || p.global.n >= 40 || len(p.attempts) >= 512 {
		return false, true
	}
	if !panelVerifyPassword(p.password, s) {
		a.n++
		p.global.n++
		p.attempts[ip] = a
		return false, false
	}
	delete(p.attempts, ip)
	return true, false
}
func panelSelfValidate(q panelSelfRequest) error {
	switch q.Action {
	case "password":
		if q.Confirm != "CHANGE PASSWORD" || !webPanelPassword(q.NewPassword) || q.NewPassword != q.RepeatPassword || q.NewPassword == q.CurrentPassword || q.Port != 0 {
			return errors.New("Confirm the password change and enter matching new strong passwords")
		}
	case "port":
		if q.Confirm != "CHANGE PORT" || !webPanelPort(q.Port) || q.NewPassword != "" || q.RepeatPassword != "" {
			return errors.New("Confirm the port change and enter a port from 1024 to 65535")
		}
	case "restart":
		if q.Confirm != "RESTART WEB PANEL" || q.Port != 0 || q.NewPassword != "" || q.RepeatPassword != "" {
			return errors.New("Type RESTART WEB PANEL to confirm")
		}
	case "remove":
		if q.Confirm != "REMOVE WEB PANEL" || q.Port != 0 || q.NewPassword != "" || q.RepeatPassword != "" {
			return errors.New("Type REMOVE WEB PANEL to confirm")
		}
	default:
		return errors.New("Unknown panel administration action")
	}
	return nil
}

func (p *panelHTTP) serveSelf(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/panel-info" && r.Method == "GET" {
		u, _ := url.Parse(p.origin)
		port, _ := strconv.Atoi(u.Port())
		result := map[string]any{"url": p.origin, "port": port, "demo": p.demo, "installed": true}
		if p.demo {
			result["fingerprint"] = "Demo only — no TLS certificate"
		} else {
			c, e := loadWebPanelConfig()
			if e != nil {
				panelErr(w, 500, errors.New("Unable to read panel configuration"))
				return
			}
			fp, e := webPanelFingerprint(c)
			if e != nil {
				panelErr(w, 500, errors.New("Unable to read panel certificate"))
				return
			}
			result["fingerprint"] = fp
			result["port"] = c.Port
			result["url"] = c.url()
		}
		panelJSON(w, 200, result)
		return
	}
	if r.URL.Path != "/api/panel-action" || r.Method != "POST" {
		panelErr(w, 404, errors.New("Unknown panel operation"))
		return
	}
	var q panelSelfRequest
	if e := panelDecode(w, r, &q); e != nil {
		panelErr(w, 400, e)
		return
	}
	if ok, limited := p.selfReauth(r, q.CurrentPassword); !ok {
		if limited {
			w.Header().Set("Retry-After", "60")
			panelErr(w, 429, errors.New("Too many attempts. Try again in one minute."))
		} else {
			panelErr(w, 403, errors.New("Incorrect current password"))
		}
		return
	}
	if e := panelSelfValidate(q); e != nil {
		panelErr(w, 400, e)
		return
	}
	select {
	case p.ops <- struct{}{}:
		defer func() { <-p.ops }()
	default:
		panelErr(w, 409, errors.New("Another management operation is running"))
		return
	}
	if p.demo {
		// Never change a real service or the sample demo login from the preview.
		panelJSON(w, 200, map[string]any{"simulated": true, "message": "Demo only: no server settings changed"})
		return
	}
	lock, e := webPanelLock()
	if e != nil {
		panelErr(w, 409, e)
		return
	}
	defer lock.Close()
	m := defaultWebPanelManager()
	c, e := m.load()
	if e != nil || m.ensureUnit() != nil {
		panelErr(w, 500, errors.New("Unable to verify ownership of the installed panel"))
		return
	}
	if !panelVerifyPassword(c.PasswordHash, q.CurrentPassword) {
		panelErr(w, 409, errors.New("Panel credentials changed; sign in again"))
		return
	}
	if q.Action == "password" {
		hash, err := panelHashPassword(q.NewPassword)
		if err != nil {
			panelErr(w, 500, errors.New("Unable to hash password"))
			return
		}
		c.PasswordHash = hash
		c.Password = ""
		if e = m.save(c); e != nil {
			panelErr(w, 500, errors.New("Unable to save new panel credentials; existing password retained"))
			return
		}
		p.mu.Lock()
		p.password = hash
		clear(p.sessions)
		p.mu.Unlock()
		p.cookie(w, "", -1)
		panelJSON(w, 200, map[string]any{"changed": true, "message": "Password changed. Sign in again."})
		return
	}
	if q.Action == "port" {
		if gen, e := unitBinaryGeneration(updateService{name: "web-panel", panel: true}); e != nil || gen != "current" {
			panelErr(w, 409, errors.New("Activate the staged panel update using Restart Panel before changing port"))
			return
		}
		if q.Port == c.Port {
			panelErr(w, 400, errors.New("Panel already uses this port"))
			return
		}
		if e = m.portFree(q.Port); e != nil {
			panelErr(w, 400, errors.New("Port is occupied or not available"))
			return
		}
	}
	// A transient, fixed-name timer runs outside the current service cgroup
	// so the response can finish before the panel restarts/removes itself.
	// The timer is not an approval or readiness result.
	_, e = runCmd("systemd-run", "--unit=mekrov-web-panel-maintenance", "--collect", "--on-active=3s",
		"--timer-property=AccuracySec=1s", "--property=RuntimeMaxSec=120s", installedExe, "web-panel-maintain",
		q.Action, strconv.Itoa(c.Port), strconv.Itoa(q.Port))
	if e != nil {
		panelErr(w, 500, errors.New("Cannot queue panel maintenance. Use local CLI option 16."))
		return
	}
	result := map[string]any{"queued": true, "message": "Panel maintenance queued; completion is not yet verified"}
	if q.Action == "port" {
		c.Port = q.Port
		result["nextURL"] = c.url()
	}
	panelJSON(w, 202, result)
}

func webPanelMaintenance(args []string) error {
	if e := ensureRoot(); e != nil {
		return e
	}
	if len(args) != 3 {
		return errors.New("Invalid panel maintenance arguments")
	}
	action := args[0]
	from, e := strconv.Atoi(args[1])
	if e != nil || !webPanelPort(from) {
		return errors.New("Invalid prior panel port")
	}
	dest, e := strconv.Atoi(args[2])
	if e != nil {
		return errors.New("Invalid replacement port")
	}
	if action == "port" {
		if !webPanelPort(dest) || dest == from {
			return errors.New("Invalid replacement port")
		}
	} else if (action != "restart" && action != "remove") || dest != 0 {
		return errors.New("Invalid maintenance action")
	}
	lock, e := webPanelLock()
	if e != nil {
		return e
	}
	defer lock.Close()
	m := defaultWebPanelManager()
	c, e := m.load()
	if e != nil {
		return e
	}
	if e = m.ensureUnit(); e != nil {
		return e
	}
	if c.Port != from {
		return errors.New("Panel configuration changed since maintenance request")
	}
	switch action {
	case "port":
		if gen, e := unitBinaryGeneration(updateService{name: "web-panel", panel: true}); e != nil || gen != "current" {
			return errors.New("Panel update must be activated first")
		}
		next := c
		next.Port = dest
		return m.change(c, next)
	case "restart":
		selected := updateService{name: "web-panel", panel: true}
		gen, e := unitBinaryGeneration(selected)
		if e != nil {
			return e
		}
		if gen == "previous" {
			return activateManagedUpdateService(selected, func(s string) { fmt.Println(s) })
		}
		if e = m.service("restart", webPanelUnit); e != nil {
			return e
		}
		return m.ready(c)
	case "remove":
		return m.remove()
	}
	return fmt.Errorf("unknown maintenance action")
}
