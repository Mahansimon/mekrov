package main

// Pair fingerprint calculation is available over the authenticated local
// panel even when a browser does not expose WebCrypto for its private IP
// certificate. Pair material is not persisted or sent to external services.
import (
	"errors"
	"net/http"
	"strings"
)

type panelPairPreviewRequest struct {
	Family      string `json:"family"`
	PairingLink string `json:"pairingLink"`
}

func (p *panelHTTP) pairPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		panelErr(w, 405, errors.New("POST required"))
		return
	}
	var q panelPairPreviewRequest
	if e := panelDecode(w, r, &q); e != nil {
		panelErr(w, 400, e)
		return
	}
	if !panelFamily(q.Family) || strings.TrimSpace(q.PairingLink) == "" {
		panelErr(w, 400, errors.New("Valid tunnel family and pairing link required"))
		return
	}
	out := map[string]any{"fingerprint": pairingFingerprint(q.PairingLink)}
	if p.demo {
		if !strings.HasPrefix(q.PairingLink, "mekrov://demo-only/") {
			panelErr(w, 400, errors.New("Only a demo-only pairing link is accepted here"))
			return
		}
		out["demo"] = true
		panelJSON(w, 200, out)
		return
	}
	switch q.Family {
	case "native", "tun":
		c, e := parsePair(q.PairingLink)
		if e != nil || (q.Family == "tun") != (c.Mode == "tun") {
			panelErr(w, 400, errors.New("Invalid native/TUN pairing for the selected family"))
			return
		}
		out["direction"], out["protocol"], out["host"], out["publishedPort"], out["targetPort"] = c.Direction, c.Mode, c.Host, c.ServicePort, c.TargetPort
	case "frp":
		c, e := parseFRPLink(q.PairingLink)
		if e != nil {
			panelErr(w, 400, errors.New("Invalid FRP pairing"))
			return
		}
		out["direction"], out["protocol"], out["host"], out["publishedPort"], out["targetPort"] = "reverse", c.Protocol, c.Host, c.Published, c.Target
	case "xdi":
		c, e := parseXDIPair(q.PairingLink)
		if e != nil {
			panelErr(w, 400, errors.New("Invalid xDiRvs pairing"))
			return
		}
		out["direction"], out["protocol"], out["host"], out["publishedPort"], out["targetPort"] = "reverse", c.Protocol, c.Host, c.Published, c.Target
		out["preset"], out["targetHost"], out["nonLoopback"] = c.preset(), c.targetHost(), !localBackend(c.targetHost())
	}
	panelJSON(w, 200, out)
}
