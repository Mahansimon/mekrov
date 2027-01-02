package main

// Stable, explicitly requested release updates. A downloaded installer is
// authenticated by an independently trusted Ed25519 signature and the
// release's exact SHA-256 entry before it can run. Updating disk binaries is separate from activating them in systemd.
import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	updateRepo       = "Mahansimon/mekrov"
	updateLatestURL  = "https://api.github.com/repos/" + updateRepo + "/releases/latest"
	updateReleaseURL = "https://github.com/" + updateRepo + "/releases/download/"
	updateMaxBundle  = int64(128 << 20)
	updateMaxSums    = int64(64 << 10)
	updateManifest   = ".mekrov-binaries.sha256"
	updateConfigHash = ".mekrov-config-sha256"
	updateMarker     = ".mekrov-owned"
	updatePrevious   = "/opt/.mekrov-previous"
	updateOpt        = "/opt"
	updateSigningKey = "/etc/mekrov/update-public-key"
)

var updateComponents = []string{"mekrov", "frpc", "frps", updateMarker}
var updateVersionPattern = regexp.MustCompile(`^v?(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(?:-rc(0|[1-9][0-9]{0,8}))?$`)

type updateVersion struct {
	fields [3]uint64
	pre    int64 // -1 is the stable release following any RC of these fields.
}

func parseUpdateVersion(s string) (updateVersion, error) {
	var v updateVersion
	m := updateVersionPattern.FindStringSubmatch(s)
	if m == nil {
		return v, fmt.Errorf("unsupported release version %q", s)
	}
	for i := range v.fields {
		v.fields[i], _ = strconv.ParseUint(m[i+1], 10, 64)
	}
	v.pre = -1
	if m[4] != "" {
		v.pre, _ = strconv.ParseInt(m[4], 10, 64)
	}
	return v, nil
}
func (v updateVersion) newerThan(o updateVersion) bool {
	for i := range v.fields {
		if v.fields[i] != o.fields[i] {
			return v.fields[i] > o.fields[i]
		}
	}
	return o.pre >= 0 && (v.pre < 0 || v.pre > o.pre)
}

type updateAsset struct {
	Name   string `json:"name"`
	URL    string `json:"browser_download_url"`
	Size   int64  `json:"size"`
	Digest string `json:"digest"`
	State  string `json:"state"`
}
type updateRelease struct {
	Tag        string        `json:"tag_name"`
	Draft      bool          `json:"draft"`
	Prerelease bool          `json:"prerelease"`
	Assets     []updateAsset `json:"assets"`
}
type stableUpdate struct {
	version   string
	bundle    updateAsset
	checksums updateAsset
	signature updateAsset
}

func updateRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Port() != "" {
		return errors.New("unsafe release download redirect")
	}
	switch strings.ToLower(req.URL.Hostname()) {
	case "github.com", "api.github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
		return nil
	default:
		return errors.New("release redirected to an untrusted host")
	}
}
func stableUpdateClient() *http.Client {
	// No shell/curl interpolation and no inherited credentials or tokens.
	return &http.Client{Timeout: 3 * time.Minute, CheckRedirect: updateRedirect}
}

func updateGet(ctx context.Context, hc *http.Client, address, accept string, n int64) (io.ReadCloser, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	r.Header.Set("Accept", accept)
	r.Header.Set("User-Agent", "Mekrov/"+version)
	res, err := hc.Do(r)
	if err != nil {
		return nil, fmt.Errorf("release request failed: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, fmt.Errorf("release request returned HTTP %d", res.StatusCode)
	}
	if res.ContentLength > n {
		res.Body.Close()
		return nil, errors.New("release asset exceeds expected size")
	}
	return res.Body, nil
}
func updateRead(ctx context.Context, hc *http.Client, address, accept string, n int64) ([]byte, error) {
	rc, err := updateGet(ctx, hc, address, accept, n)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, n+1))
	if err != nil || int64(len(b)) > n {
		return nil, errors.New("release response is incomplete or too large")
	}
	return b, nil
}

// Preserve the legacy amd64 asset name for existing clients. An ARM64
// updater must never select or fall back to an amd64 installer.
func installerAssetName(ver, arch string) (string, error) {
	switch arch {
	case "amd64":
		return "Mekrov-" + ver + ".sh", nil
	case "arm64":
		return "Mekrov-" + ver + "-arm64.sh", nil
	default:
		return "", errors.New("stable installer is available only for Linux amd64 and arm64")
	}
}
func selectStableUpdate(r updateRelease, current string) (*stableUpdate, error) {
	return selectStableUpdateForArch(r, current, runtime.GOARCH)
}
func selectStableUpdateForArch(r updateRelease, current, arch string) (*stableUpdate, error) {
	target, err := parseUpdateVersion(r.Tag)
	if err != nil || target.pre >= 0 || r.Draft || r.Prerelease || !strings.HasPrefix(r.Tag, "v") {
		return nil, errors.New("latest release is not a supported stable version")
	}
	cur, err := parseUpdateVersion(current)
	if err != nil {
		return nil, err
	}
	if !target.newerThan(cur) {
		return nil, nil
	}
	s := &stableUpdate{version: strings.TrimPrefix(r.Tag, "v")}
	bname, err := installerAssetName(s.version, arch)
	if err != nil {
		return nil, err
	}
	expected := map[string]*updateAsset{bname: &s.bundle, "SHA256SUMS": &s.checksums, "SHA256SUMS.ed25519": &s.signature}
	for _, a := range r.Assets {
		found := expected[a.Name]
		if found == nil {
			continue
		}
		maxBytes := updateMaxBundle
		if a.Name == "SHA256SUMS" {
			maxBytes = updateMaxSums
		} else if a.Name == "SHA256SUMS.ed25519" {
			maxBytes = ed25519.SignatureSize
		}
		if found.Name != "" || a.State != "uploaded" || a.Size <= 0 || a.Size > maxBytes || a.URL != updateReleaseURL+r.Tag+"/"+a.Name {
			return nil, fmt.Errorf("unexpected or duplicate release asset %s", a.Name)
		}
		*found = a
	}
	if s.bundle.Name == "" || s.checksums.Name == "" {
		return nil, errors.New("stable release lacks the installer or SHA256SUMS")
	}
	return s, nil
}

func latestStable(ctx context.Context, hc *http.Client, address, current string) (*stableUpdate, error) {
	data, err := updateRead(ctx, hc, address, "application/vnd.github+json", 1<<20)
	if err != nil {
		return nil, err
	}
	var r updateRelease
	if err = json.Unmarshal(data, &r); err != nil {
		return nil, errors.New("invalid GitHub release metadata")
	}
	return selectStableUpdate(r, current)
}

// Accept only an exact filename entry, a well-formed 32-byte digest, and no
// ambiguous duplicate. Ignore other release assets.
func exactReleaseHash(data []byte, name string) (string, error) {
	match := ""
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || strings.TrimPrefix(fields[1], "*") != name {
			continue
		}
		b, err := hex.DecodeString(fields[0])
		if err != nil || len(b) != sha256.Size || match != "" {
			return "", errors.New("invalid or duplicate installer checksum")
		}
		match = strings.ToLower(fields[0])
	}
	if match == "" {
		return "", errors.New("checksum for exact installer filename not found")
	}
	return match, nil
}
func matchPublishedDigest(digest, hash string) bool {
	return digest == "" || digest == "sha256:"+hash
}

// The public key is provisioned out-of-band by the operator. It must not be
// retrieved from a release controlled by the account we are defending against.
func readUpdateSigningKey(path string, owner uint32) (ed25519.PublicKey, error) {
	if err := ownedUpdatePath(filepath.Dir(path), owner, true); err != nil {
		return nil, err
	}
	if err := ownedUpdatePath(path, owner, false); err != nil {
		return nil, fmt.Errorf("independent update trust key missing or unsafe: %w", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("invalid Ed25519 update public key")
	}
	return ed25519.PublicKey(raw), nil
}

// ReleasePublicKeyHex is the independent release-signing public key pinned at
// build/review time, never downloaded from GitHub release metadata. A root-only
// local override supports an explicitly managed trust rotation. A malformed
// existing override must fail closed instead of silently reverting to the pin.
const releasePublicKeyHex = "be5940c8682a11d77c37530fa5d164560178f1dca443a7e88e8c36b9ab82a7c2"

func trustedUpdateSigningKey(path string, owner uint32, embedded string) (ed25519.PublicKey, error) {
	if _, err := os.Lstat(path); err == nil {
		return readUpdateSigningKey(path, owner)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	raw, err := hex.DecodeString(embedded)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("independent update trust key missing; provision trusted public key out of band")
	}
	return ed25519.PublicKey(raw), nil
}

func fetchStableBundle(ctx context.Context, hc *http.Client, s *stableUpdate, path string, trust ed25519.PublicKey) error {
	checks, err := updateRead(ctx, hc, s.checksums.URL, "application/octet-stream", updateMaxSums)
	if err != nil {
		return err
	}
	checksHash := fmt.Sprintf("%x", sha256.Sum256(checks))
	if int64(len(checks)) != s.checksums.Size || !matchPublishedDigest(s.checksums.Digest, checksHash) {
		return errors.New("release checksum asset differs from the published metadata")
	}
	{
		if len(trust) != ed25519.PublicKeySize || s.signature.Name == "" || s.signature.Size != ed25519.SignatureSize {
			return errors.New("independent release signature or trusted public key missing")
		}
		sig, err := updateRead(ctx, hc, s.signature.URL, "application/octet-stream", ed25519.SignatureSize)
		if err != nil {
			return err
		}
		if len(sig) != ed25519.SignatureSize || !matchPublishedDigest(s.signature.Digest, fmt.Sprintf("%x", sha256.Sum256(sig))) || !ed25519.Verify(trust, checks, sig) {
			return errors.New("independent release signature verification failed")
		}
	}
	hash, err := exactReleaseHash(checks, s.bundle.Name)
	if err != nil {
		return err
	}
	if !matchPublishedDigest(s.bundle.Digest, hash) {
		return errors.New("GitHub asset digest disagrees with SHA256SUMS")
	}
	rc, err := updateGet(ctx, hc, s.bundle.URL, "application/octet-stream", s.bundle.Size)
	if err != nil {
		return err
	}
	defer rc.Close()
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	keep := false
	defer func() {
		out.Close()
		if !keep {
			os.Remove(path)
		}
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(rc, s.bundle.Size+1))
	if err != nil || n != s.bundle.Size || hex.EncodeToString(h.Sum(nil)) != hash {
		return errors.New("installer download does not match the published size and SHA-256")
	}
	if err = out.Sync(); err != nil {
		return err
	}
	if err = out.Close(); err != nil {
		return err
	}
	keep = true
	return nil
}

func bundleVersionAt(path string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, path, "--version").Output()
	if err != nil {
		return "", errors.New("cannot read installed Mekrov version")
	}
	s := strings.TrimSpace(string(b))
	if !strings.HasPrefix(s, "Mekrov ") {
		return "", errors.New("unexpected installed executable version")
	}
	v := strings.TrimPrefix(s, "Mekrov ")
	if _, err := parseUpdateVersion(v); err != nil {
		return "", err
	}
	return v, nil
}

func verifyDownloadedInstaller(ctx context.Context, path, expected string) error {
	cmd := exec.CommandContext(ctx, "/bin/bash", path, "--verify-bundle")
	out, err := cmd.CombinedOutput()
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if err != nil || len(lines) < 2 || lines[0] != "Mekrov "+expected || lines[len(lines)-1] != "All payload and component checksums verified." {
		return errors.New("installer internal verification or expected version check failed")
	}
	return nil
}

// Bundle generation paths are root-owned and never user-selected. The Linux
// atomic exchange keeps service executable paths valid at every instant. A
// previous generation is retained across process crashes or active services.
func ownedUpdatePath(path string, owner uint32, dir bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return err
	}
	if st.Uid != owner || fi.Mode().Perm()&0022 != 0 || (dir && !fi.IsDir()) || (!dir && !fi.Mode().IsRegular()) {
		return fmt.Errorf("unsafe owner, mode or type at %s", path)
	}
	return nil
}

func bundleManifest(dir string, owner uint32) ([]byte, error) {
	if err := ownedUpdatePath(dir, owner, true); err != nil {
		return nil, err
	}
	var manifest bytes.Buffer
	components := append([]string(nil), updateComponents...)
	// Generations before xDiRvs have no such component. When present it is
	// part of the exact immutable manifest and cannot be silently omitted.
	if _, err := os.Lstat(filepath.Join(dir, "mekrov-xdirvs")); err == nil {
		components = append(components, "mekrov-xdirvs")
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	for _, name := range components {
		path := filepath.Join(dir, name)
		if err := ownedUpdatePath(path, owner, false); err != nil {
			return nil, err
		}
		if name == updateMarker {
			b, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
			if err != nil || len(raw) != sha256.Size {
				return nil, errors.New("bundle does not have a valid manager ownership marker")
			}
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		f.Close()
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&manifest, "%x  %s\n", h.Sum(nil), name)
	}
	return manifest.Bytes(), nil
}
func ensureBundleManifest(dir string, owner uint32, allowLegacy bool) error {
	expected, err := bundleManifest(dir, owner)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, updateManifest)
	if _, err = os.Lstat(path); os.IsNotExist(err) && allowLegacy {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, err = f.Write(expected)
		if err == nil {
			err = f.Sync()
		}
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			os.Remove(path)
		}
		return err
	}
	if err := ownedUpdatePath(path, owner, false); err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(data, expected) {
		return errors.New("installed bundle checksum verification failed")
	}
	return nil
}

func syncBundleDir(dir string) {
	if f, err := os.Open(dir); err == nil {
		_ = f.Sync()
		f.Close()
	}
}

func installBundleSwap(dest, staged, previous string, owner uint32) error {
	if err := ensureBundleManifest(staged, owner, false); err != nil {
		return err
	}
	if _, err := os.Lstat(dest); os.IsNotExist(err) {
		// First install: rename cannot overwrite a concurrently created directory.
		err = unix.Renameat2(unix.AT_FDCWD, staged, unix.AT_FDCWD, dest, unix.RENAME_NOREPLACE)
		if err == nil {
			syncBundleDir(filepath.Dir(dest))
		}
		return err
	} else if err != nil {
		return err
	}
	if err := ensureBundleManifest(dest, owner, true); err != nil {
		return err
	}
	hasPrevious := false
	if _, err := os.Lstat(previous); err == nil {
		if err := ensureBundleManifest(previous, owner, false); err != nil {
			return fmt.Errorf("previous generation invalid; preserve it for inspection: %w", err)
		}
		hasPrevious = true
	} else if !os.IsNotExist(err) {
		return err
	}

	// Save a hardlink snapshot of the current immutable files before the
	// exchange, so even abrupt termination cannot lose the previous bundle.
	snapshot, err := os.MkdirTemp(filepath.Dir(dest), ".mekrov-backup-stage.")
	if err != nil {
		return err
	}
	removeSnapshot := true
	defer func() {
		if removeSnapshot {
			_ = os.RemoveAll(snapshot)
		}
	}()
	if err = os.Chmod(snapshot, 0755); err != nil {
		return err
	}
	if err = copyBundleTree(dest, snapshot); err != nil {
		return err
	}
	if err = ensureBundleManifest(snapshot, owner, false); err != nil {
		return err
	}
	syncBundleDir(snapshot)
	// If there is a previous generation, swap it with this snapshot.
	// Retain the old previous generation at snapshot until activation succeeds.
	if hasPrevious {
		err = unix.Renameat2(unix.AT_FDCWD, snapshot, unix.AT_FDCWD, previous, unix.RENAME_EXCHANGE)
	} else {
		err = unix.Renameat2(unix.AT_FDCWD, snapshot, unix.AT_FDCWD, previous, unix.RENAME_NOREPLACE)
	}
	if err != nil {
		return fmt.Errorf("could not save prior bundle; no binaries changed: %w", err)
	}
	syncBundleDir(filepath.Dir(dest))
	if err := unix.Renameat2(unix.AT_FDCWD, staged, unix.AT_FDCWD, dest, unix.RENAME_EXCHANGE); err != nil {
		if hasPrevious {
			if restore := unix.Renameat2(unix.AT_FDCWD, snapshot, unix.AT_FDCWD, previous, unix.RENAME_EXCHANGE); restore != nil {
				removeSnapshot = false
				return fmt.Errorf("activation did not occur; previous snapshot preserved at %s: %v / %w", snapshot, restore, err)
			}
		} else {
			_ = os.RemoveAll(previous) // a duplicate of the still-current generation
		}
		return fmt.Errorf("atomic activation failed; existing binaries unchanged: %w", err)
	}
	syncBundleDir(filepath.Dir(dest))
	// staged now names the old bundle. Running executables still hold the
	// corresponding inodes; the preserved snapshot hardlinks are usable.
	_ = os.RemoveAll(staged)
	return nil
}

func copyBundleTree(src, dst string) error {
	// Link only immutable root-owned regular files. We never modify binaries
	// in place. Directory names are checked by WalkDir, symlinks are refused.
	return filepath.WalkDir(src, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, p)
		if err != nil || rel == "." {
			return err
		}
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.Mkdir(to, 0755)
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return errors.New("unexpected non-regular file in installed bundle")
		}
		return os.Link(p, to)
	})
}
func rollbackBundleSwap(dest, previous string, owner uint32) error {
	if err := ensureBundleManifest(dest, owner, false); err != nil {
		return err
	}
	if err := ensureBundleManifest(previous, owner, false); err != nil {
		return err
	}
	a, err := os.Stat(filepath.Join(dest, "mekrov"))
	if err != nil {
		return err
	}
	b, err := os.Stat(filepath.Join(previous, "mekrov"))
	if err != nil {
		return err
	}
	if os.SameFile(a, b) {
		return errors.New("no distinct previous generation to restore")
	}
	if err := unix.Renameat2(unix.AT_FDCWD, dest, unix.AT_FDCWD, previous, unix.RENAME_EXCHANGE); err != nil {
		return err
	}
	syncBundleDir(filepath.Dir(dest))
	return nil
}
func withBundleLock(action func() error) error {
	if os.Geteuid() != 0 {
		return errors.New("root is required for bundle changes")
	}
	if err := ownedUpdatePath(updateOpt, 0, true); err != nil {
		return err
	}
	fd, err := unix.Open(filepath.Join(updateOpt, ".mekrov-install.lock"), unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0022 != 0 {
		return errors.New("unsafe installer lock")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errors.New("another update or rollback is in progress")
	}
	defer unix.Flock(fd, unix.LOCK_UN)
	return action()
}
func configurationFingerprint() (string, error) {
	h := sha256.New()
	for _, root := range []string{configRoot, frpRoot, xdiRoot} {
		if _, err := os.Lstat(root); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return "", err
		}
		err := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.Type()&os.ModeSymlink != 0 {
				return errors.New("unexpected symlink in configuration directory")
			}
			if d.IsDir() {
				return nil
			}
			if !d.Type().IsRegular() {
				return errors.New("unexpected configuration file type")
			}
			// Include all private config files and derived FRP settings;
			// only the digest is stored, never secret contents or paths.
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			defer f.Close()
			component := sha256.New()
			if _, err := io.Copy(component, f); err != nil {
				return err
			}
			fmt.Fprintf(h, "%s\x00%x\n", path, component.Sum(nil))
			return nil
		})
		if err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func verifyUnchangedConfiguration() error {
	p := filepath.Join(filepath.Dir(installedExe), updateConfigHash)
	if err := ownedUpdatePath(p, 0, false); err != nil {
		return errors.New("previous configuration fingerprint unavailable")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	current, err := configurationFingerprint()
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(b)) != current {
		return errors.New("configuration changed since installation; automatic binary rollback is unsafe")
	}
	return nil
}

func commitBundleCLI(stage string) error {
	stage = filepath.Clean(stage)
	if filepath.Dir(stage) != updateOpt || !strings.HasPrefix(filepath.Base(stage), ".mekrov-stage.") || stage == filepath.Join(updateOpt, ".mekrov-stage.") {
		return errors.New("invalid installer staging path")
	}
	return withBundleLock(func() error {
		dest := filepath.Dir(installedExe)
		if err := ensureBundleManifest(stage, 0, false); err != nil {
			return err
		}
		if _, err := os.Lstat(dest); err == nil {
			if err := ensureBundleManifest(dest, 0, true); err != nil {
				return err
			}
			target, err := bundleVersionAt(filepath.Join(stage, "mekrov"))
			if err != nil {
				return err
			}
			current, err := bundleVersionAt(installedExe)
			if err != nil {
				return err
			}
			n, _ := parseUpdateVersion(target)
			o, _ := parseUpdateVersion(current)
			if !n.newerThan(o) && target != current {
				return errors.New("bundle downgrade rejected; use the explicit restore option")
			}
			if _, err := os.Lstat(updatePrevious); err == nil {
				// Replacing the sole retained generation while a service
				// uses it would lose the ability to safely activate/restore it.
				services, err := allUpdateServices()
				if err != nil {
					return err
				}
				for _, s := range services {
					gen, er := unitBinaryGeneration(s)
					if er != nil || gen == "previous" {
						return fmt.Errorf("finish activation of %s before installing another update", s.unit())
					}
				}
			} else if !os.IsNotExist(err) {
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		hash, err := configurationFingerprint()
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(stage, updateConfigHash), []byte(hash+"\n"), 0600); err != nil {
			return err
		}
		return installBundleSwap(dest, stage, updatePrevious, 0)
	})
}

// Store format and units remain untouched. Local readiness is not proof of
// peer connectivity; a single carrier necessarily experiences interruption.
type updateService struct {
	name  string
	frp   bool
	xdi   bool
	panel bool
}

func (s updateService) unit() string {
	if s.panel {
		return webPanelUnit
	}
	if s.xdi {
		return xdiUnit(s.name)
	}
	if s.frp {
		return frpUnit(s.name)
	}
	return unit(s.name)
}
func (s updateService) executable() (string, error) {
	if s.xdi {
		return "mekrov-xdirvs", nil
	}
	if !s.frp {
		return "mekrov", nil
	}
	c, err := loadFRP(s.name)
	if err != nil {
		return "", err
	}
	if c.Role == "server" {
		return "frps", nil
	}
	return "frpc", nil
}
func updateServices() []updateService {
	var out []updateService
	for _, n := range names() {
		out = append(out, updateService{name: n})
	}
	for _, n := range frpNames() {
		out = append(out, updateService{name: n, frp: true})
	}
	for _, n := range xdiNames() {
		out = append(out, updateService{name: n, xdi: true})
	}
	if defaultWebPanelManager().ensureUnit() == nil {
		out = append(out, updateService{name: "web-panel", panel: true})
	}
	return out
}
func allUpdateServices() ([]updateService, error) {
	out := updateServices()
	seen := map[updateService]bool{}
	for _, s := range out {
		seen[s] = true
	}
	lines, err := quickStatusCommand("systemctl", "list-units", "--all", "--type=service", "--plain", "--no-legend", "mekrov@*.service", "mekrov-frp@*.service", "mekrov-xdirvs@*.service", webPanelUnit)
	if err != nil {
		return nil, fmt.Errorf("cannot enumerate installed tunnel services: %w", err)
	}
	for _, line := range strings.Split(lines, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		unitName := fields[0]
		var s updateService
		switch {
		case unitName == webPanelUnit:
			if err := defaultWebPanelManager().ensureUnit(); err != nil {
				return nil, errors.New("Unverified web panel unit; resolve before update")
			}
			s.name, s.panel = "web-panel", true
		case strings.HasPrefix(unitName, "mekrov-xdirvs@"):
			s.xdi = true
			s.name = strings.TrimSuffix(strings.TrimPrefix(unitName, "mekrov-xdirvs@"), ".service")
		case strings.HasPrefix(unitName, "mekrov-frp@"):
			s.frp = true
			s.name = strings.TrimSuffix(strings.TrimPrefix(unitName, "mekrov-frp@"), ".service")
		case strings.HasPrefix(unitName, "mekrov@"):
			s.name = strings.TrimSuffix(strings.TrimPrefix(unitName, "mekrov@"), ".service")
		default:
			return nil, errors.New("unexpected service listing")
		}
		if !safeName.MatchString(s.name) || s.unit() != unitName {
			return nil, errors.New("invalid tunnel unit in service listing")
		}
		if !seen[s] {
			out = append(out, s)
			seen[s] = true
		}
	}
	return out, nil
}
func unitBinaryGeneration(s updateService) (generation string, err error) {
	out, err := quickStatusCommand("systemctl", "show", s.unit(), "--property=ActiveState,MainPID")
	if err != nil {
		return "", err
	}
	fields := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			fields[k] = v
		}
	}
	pid, err := strconv.Atoi(fields["MainPID"])
	if err != nil {
		return "", errors.New("unknown service process")
	}
	if (fields["ActiveState"] == "inactive" || fields["ActiveState"] == "failed") && pid == 0 {
		return "stopped", nil
	}
	if fields["ActiveState"] != "active" || pid <= 0 {
		return "", errors.New("service is transitioning")
	}
	process, err := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return "", err
	}
	name, err := s.executable()
	if err != nil {
		return "", err
	}
	for _, dir := range []struct{ path, label string }{{filepath.Dir(installedExe), "current"}, {updatePrevious, "previous"}} {
		info, err := os.Stat(filepath.Join(dir.path, name))
		if err == nil && os.SameFile(process, info) {
			return dir.label, nil
		}
	}
	return "", errors.New("running binary generation cannot be verified")
}
func safeToRollbackBundles() error {
	// A configured web panel cannot run on the pre-panel generation.
	if _, e := os.Lstat(filepath.Join(unitRoot, webPanelUnit)); e == nil {
		old, e := bundleVersionAt(filepath.Join(updatePrevious, "mekrov"))
		if e != nil {
			return errors.New("Cannot verify retained binary supports Web Panel")
		}
		prev, _ := parseUpdateVersion(old)
		min, _ := parseUpdateVersion("0.2.26-rc1")
		if min.newerThan(prev) {
			return errors.New("Retained build predates Web Panel; remove only panel via menu 16 before rollback")
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	if len(xdiNames()) > 0 {
		if _, err := os.Stat(filepath.Join(updatePrevious, "mekrov-xdirvs")); err != nil {
			return errors.New("retained bundle has no xDiRvs engine; remove only test xDiRvs profiles before rolling back")
		}
	}
	if err := verifyUnchangedConfiguration(); err != nil {
		return err
	}
	services, err := allUpdateServices()
	if err != nil {
		return err
	}
	for _, s := range services {
		gen, err := unitBinaryGeneration(s)
		if err != nil || (gen != "previous" && gen != "stopped") {
			return fmt.Errorf("cannot safely roll back: %s is using an updated or unknown binary", s.unit())
		}
	}
	return nil
}
func waitUpdatedUnit(s updateService) error {
	if s.panel {
		c, e := loadWebPanelConfig()
		if e != nil {
			return e
		}
		return webPanelReady(c)
	}
	if s.xdi {
		deadline := time.Now().Add(14 * time.Second)
		consecutive := 0
		for time.Now().Before(deadline) {
			gen, err := unitBinaryGeneration(s)
			if err == nil && gen == "current" {
				if _, err = xdiStatus(s.name); err == nil {
					consecutive++
					if consecutive >= 3 {
						return nil
					}
				} else {
					consecutive = 0
				}
			} else {
				consecutive = 0
			}
			time.Sleep(500 * time.Millisecond)
		}
		return errors.New("xDiRvs daemon did not become locally ready")
	}
	if s.frp {
		c, err := loadFRP(s.name)
		if err != nil {
			return err
		}
		return waitFRPStartup(c)
	}
	deadline := time.Now().Add(14 * time.Second)
	for time.Now().Before(deadline) {
		gen, err := unitBinaryGeneration(s)
		if err == nil && gen == "current" {
			if _, err = quickStatus(s.name); err == nil {
				return nil
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	return errors.New("local daemon did not become ready")
}
func activateUpdateService() error {
	var candidates []updateService
	for _, s := range updateServices() {
		gen, err := unitBinaryGeneration(s)
		if err == nil && gen == "previous" {
			candidates = append(candidates, s)
		}
	}
	if len(candidates) == 0 {
		text("  No running service has a verified staged update.", "dim")
		pause()
		return nil
	}
	title("ACTIVATE UPDATE", "Restart one service only")
	options := []string{"0"}
	for i, s := range candidates {
		opt(i+1, "◇", s.unit(), "Running previous bundle")
		options = append(options, strconv.Itoa(i+1))
	}
	opt(0, "×", "Back", "")
	v, err := choose("Select", "0", options...)
	if err != nil || v == "0" {
		return err
	}
	i, _ := strconv.Atoi(v)
	s := candidates[i-1]
	if !confirm("Restart " + s.unit() + " now? Active flows will briefly disconnect") {
		return nil
	}
	err = activateManagedUpdateService(s, func(s string) { text("  "+s, "green") })
	if err == nil {
		pause()
	}
	return err
}

// Both interfaces share the same verification, single-service activation and
// rollback transaction. The web handler separately prohibits restarting itself.
func activateManagedUpdateService(s updateService, note func(string)) error {
	err := withBundleLock(func() error {
		if gen, err := unitBinaryGeneration(s); err != nil || gen != "previous" {
			return errors.New("service state changed; check again")
		}
		fail := sys("restart", s.unit())
		if fail == nil {
			fail = waitUpdatedUnit(s)
		}
		if fail == nil {
			note("Updated service is locally ready. Check peer connectivity separately.")
			return nil
		}
		// Only restore disk binaries automatically if no other running unit
		// has activated the new generation. Stop just this failed unit first.
		if er := verifyUnchangedConfiguration(); er != nil {
			return fmt.Errorf("restart failed (%v); automatic rollback skipped: %w", fail, er)
		}
		services, er := allUpdateServices()
		if er != nil {
			return fmt.Errorf("restart failed (%v); automatic rollback skipped: %w", fail, er)
		}
		for _, other := range services {
			if other == s {
				continue
			}
			gen, er := unitBinaryGeneration(other)
			if er != nil || (gen != "previous" && gen != "stopped") {
				return fmt.Errorf("restart failed (%v); automatic global rollback skipped because %s has an updated or unknown binary", fail, other.unit())
			}
		}
		if er := sys("stop", s.unit()); er != nil {
			return fmt.Errorf("restart failed (%v); could not stop selected service: %w", fail, er)
		}
		if er := safeToRollbackBundles(); er != nil {
			return fmt.Errorf("restart failed (%v); rollback skipped: %w", fail, er)
		}
		if er := rollbackBundleSwap(filepath.Dir(installedExe), updatePrevious, 0); er != nil {
			return fmt.Errorf("restart failed (%v); automatic rollback failed: %w", fail, er)
		}
		if er := sys("start", s.unit()); er != nil {
			return fmt.Errorf("previous bundle restored; service start failed: %w", er)
		}
		if er := waitUpdatedUnit(s); er != nil {
			return fmt.Errorf("previous bundle restored; local readiness not verified: %w", er)
		}
		note("Update activation failed. Previous bundle and selected service restored.")
		return nil
	})
	return err
}
func getAndInstallStable() error {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		return errors.New("stable installer is available only for Linux x86_64 and ARM64")
	}
	if err := ensureRoot(); err != nil {
		return err
	}
	current, err := bundleVersionAt(installedExe)
	if err != nil {
		return err
	}
	title("STABLE RELEASE", "Checking official GitHub release")
	checkCtx, checkCancel := context.WithTimeout(context.Background(), 25*time.Second)
	hc := stableUpdateClient()
	s, err := latestStable(checkCtx, hc, updateLatestURL, current)
	checkCancel()
	if err != nil {
		return err
	}
	if s == nil {
		text("  Already on the latest stable version (no downgrade).", "green")
		pause()
		return nil
	}
	fmt.Printf("  Installed: %s\n  Available: %s · %.1f MiB\n", current, s.version, float64(s.bundle.Size)/(1024*1024))
	text("  Configurations and running services remain unchanged.", "dim")
	if !confirm("Download, verify and stage this stable update") {
		return nil
	}
	err = stageStableRelease(context.Background(), hc, s, current, os.Stdout, func(s string) { text("  "+s, "green") })
	if err == nil {
		pause()
	}
	return err
}

// Only the already authenticated official release metadata is accepted. No
// user-supplied installer or URL reaches this implementation.
func stageStableRelease(parent context.Context, hc *http.Client, s *stableUpdate, current string, out io.Writer, note func(string)) error {
	work, err := os.MkdirTemp("", "mekrov-release-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	path := filepath.Join(work, s.bundle.Name)
	ctx, cancel := context.WithTimeout(parent, 6*time.Minute)
	defer cancel()
	trust, err := trustedUpdateSigningKey(updateSigningKey, 0, releasePublicKeyHex)
	if err != nil {
		return err
	}
	if err := fetchStableBundle(ctx, hc, s, path, trust); err != nil {
		return err
	}
	note("Independent Ed25519 signature and SHA-256 verified.")
	if err := verifyDownloadedInstaller(ctx, path, s.version); err != nil {
		return err
	}
	// A second operator may have updated while the download was taking
	// place. CommitBundleCLI also takes the bundle lock.
	if v, err := bundleVersionAt(installedExe); err != nil || v != current {
		return errors.New("installed version changed while downloading; re-check the release")
	}
	cmd := exec.CommandContext(ctx, "/bin/bash", path, "--install-only")
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("verified installer could not stage update: %w", err)
	}
	if v, err := bundleVersionAt(installedExe); err != nil || v != s.version {
		return errors.New("updated binary version could not be confirmed")
	}
	note("Stable release staged. To activate, update the other host, then restart one tunnel at a time.")
	return nil
}

func updateMenu() error {
	if err := ensureRoot(); err != nil {
		return err
	}
	for {
		current, err := bundleVersionAt(installedExe)
		if err != nil {
			return err
		}
		title("SOFTWARE UPDATE", "Stable releases · verified offline-compatible bundle")
		fmt.Printf("  Installed on disk: %s\n", current)
		showCertificateWarnings()
		if _, e := trustedUpdateSigningKey(updateSigningKey, 0, releasePublicKeyHex); e != nil {
			text("  Signed updates unavailable: independent trust key missing or invalid.", "gold")
		}
		if prior, err := bundleVersionAt(filepath.Join(updatePrevious, "mekrov")); err == nil {
			fmt.Printf("  Saved generation: %s\n", prior)
		}
		rule()
		opt(1, "↓", "Check & install stable update", "Independent signature + SHA-256; no tunnel restart")
		opt(2, "↻", "Activate selected service", "Restart just one previously running tunnel")
		opt(3, "↶", "Restore previous bundle", "Only if no active service uses the new generation")
		opt(4, "◇", "Kernel TCP memory profile", "Optional host-wide runtime tuning · reversible")
		opt(5, "◇", "Kernel UDP memory profile", "Measured queue budget · reversible")
		opt(0, "×", "Back", "")
		v, err := choose("Select", "0", "0", "1", "2", "3", "4", "5")
		if err != nil || v == "0" {
			return err
		}
		switch v {
		case "1":
			err = getAndInstallStable()
		case "2":
			err = activateUpdateService()
		case "4":
			err = tcpBudgetProfileMenu()
		case "5":
			err = udpBudgetProfileMenu()
		case "3":
			if err = safeToRollbackBundles(); err != nil {
				return err
			}
			if !confirm("Restore previous disk binaries? Existing configurations and running services stay untouched") {
				continue
			}
			err = withBundleLock(func() error {
				if err := safeToRollbackBundles(); err != nil {
					return err
				}
				return rollbackBundleSwap(filepath.Dir(installedExe), updatePrevious, 0)
			})
			if err == nil {
				text("  Previous disk binaries restored; no service was restarted.", "green")
				pause()
			}
		}
		if err != nil {
			return err
		}
	}
}
