# Optional Mekrov Mountain Web Panel (0.2.28)

This optional service embeds the original React/TypeScript frontend and its locally
bundled fonts, shaders, SVG and styles. Existing tunnel protocol, encryption,
carrier implementation, configuration formats and menu options 1–15 are unchanged.
Option 16 adds the independent management service. Nothing installs it automatically.

Install on **each** host through CLI option 16. The default HTTPS bind is 127.0.0.1.
To administer remotely explicitly enter the server's assigned IP; restrict access
to your trusted admin network and verify the shown self-signed TLS certificate
fingerprint. The installer will not modify firewall rules. A random available TCP
port and random administrator password are shown once. Passwords are stored as
salted adaptive one-way hashes, not recoverable plaintext; reset through local root
CLI option 16 if forgotten. The local menu shows URL/fingerprint, changes password
or port, restarts or removes the independent panel. Tunnel services stay unchanged
when managing the panel.

The production panel calls typed local management operations: native and TUN
creation/pairing/management, independent FRP/xDiRvs, configuration edit as supported
by each engine, journal and analytics, real native benchmark, scoped diagnostics,
smart route and gaming policy, local port ownership, real Connection Test engine,
encrypted backup/restore, signed update staging and service activation, and the
existing opt-in host memory profiles. The panel does not claim xDiRvs or FRP have
native engine metrics. Unknown measurements are represented by a dash.
Connection Test remains temporary and uses the CLI's actual authenticated probe
and speed logic. It does not certify a different address, port or application.
Existing independent engines retain their existing configuration constraints.

The login uses a high-resolution, animated cave with layered camera motion,
light and particles on phones; suitable desktops may use adaptive WebGL2.
Reduced motion is respected. The original night and dawn palettes are preserved. The tunnel wizard uses the same case-sensitive name
syntax as CLI (1–48 ASCII letters/digits, hyphen or underscore).
Connection Test visualizes each selected mode as an original mountain passage
with watchtowers and report-driven lantern progress. Actual attempted and
verified echo counts are distinct, with status groups, latency, loss and measured
directional rates; missing data remains unmeasured.
The original backup format excludes xDiRvs.

The 0.2.28 visual revision keeps the existing palette and engine/API. The wizard
uses one persistent, stage-driven original mountain scene and stable form and
navigation geometry; its illustrations are configuration previews, not live
connectivity. All routes have consistent layered scenery, stable page/sheet
transitions and reduced-motion behavior. Local server and TUN views reuse the
Mekrov passage motif; logs, port results, backup, updates and settings use the
same visual system. History charts display only observed samples and keep gaps
unmeasured. No unsupported multi-server controls or remote measurements are
invented.

The root panel is intentionally powerful: only the administrator should access
it. HTTPS, host/origin checks, HttpOnly Secure SameSite=Strict cookie, bounded
attempts, explicit destructive confirmations; no arbitrary shell command or
filesystem path endpoint. Local password reset terminates panel sessions.
Avoid operating on the same instance simultaneously in the local CLI and web UI.

`mekrov web-panel-demo` is an explicit isolated loopback demonstration, **not an
installed service**, using memory-only fixtures and no production service commands.
Do not expose it externally.

## Frontend build

In `web/`, use `npm ci` and `npm run build` with a Node version supported by Vite.
Copy the complete dist directory to `src/webpanel` before compiling Go. CI compares
the rebuilt assets with the embedded assets. Browser runtime dependencies are
React and React DOM only. The panel makes no CDN requests.

