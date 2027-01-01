package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

var fixtureSigningKey = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)) // test-only
var fixturePublicKey = fixtureSigningKey.Public().(ed25519.PublicKey)

func releaseFixture(ver string, payload []byte) (updateRelease, []byte) {
	tag := "v" + ver
	name, _ := installerAssetName(ver, runtime.GOARCH)
	sum := fmt.Sprintf("%x  %s\n", sha256.Sum256(payload), name)
	sig := ed25519.Sign(fixtureSigningKey, []byte(sum))
	return updateRelease{
		Tag: tag,
		Assets: []updateAsset{
			{Name: name, URL: updateReleaseURL + tag + "/" + name, State: "uploaded", Size: int64(len(payload)), Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(payload))},
			{Name: "SHA256SUMS", URL: updateReleaseURL + tag + "/SHA256SUMS", State: "uploaded", Size: int64(len(sum)), Digest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(sum)))},
			{Name: "SHA256SUMS.ed25519", URL: updateReleaseURL + tag + "/SHA256SUMS.ed25519", State: "uploaded", Size: int64(len(sig)), Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(sig))},
		},
	}, []byte(sum)
}

type updaterTransport func(*http.Request) (*http.Response, error)

func (f updaterTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }
func updaterMock(r updateRelease, sums, payload []byte) *http.Client {
	return &http.Client{Transport: updaterTransport(func(req *http.Request) (*http.Response, error) {
		var b []byte
		switch req.URL.String() {
		case updateLatestURL:
			b, _ = json.Marshal(r)
		case r.Assets[0].URL:
			b = payload
		case r.Assets[1].URL:
			b = sums
		case updateReleaseURL + r.Tag + "/SHA256SUMS.ed25519":
			b = ed25519.Sign(fixtureSigningKey, sums)
		default:
			return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader("")), ContentLength: 0, Header: http.Header{}}, nil
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(b))), ContentLength: int64(len(b)), Header: http.Header{}}, nil
	})}
}
func TestUpdateStableVersionAndMetadata(t *testing.T) {
	r, _ := releaseFixture("0.2.0", []byte("package"))
	for _, tc := range []struct {
		cur string
		new bool
	}{
		{"0.2.0-rc4", true}, {"0.1.99", true}, {"0.2.0", false}, {"0.2.1", false}, {"1.0.0-rc1", false},
	} {
		got, e := selectStableUpdate(r, tc.cur)
		if e != nil || (got != nil) != tc.new {
			t.Fatalf("%s: %v %v", tc.cur, got, e)
		}
	}
	for _, mutate := range []func(*updateRelease){
		func(r *updateRelease) { r.Prerelease = true },
		func(r *updateRelease) { r.Draft = true },
		func(r *updateRelease) { r.Tag = "v0.2.0-rc4" },
		func(r *updateRelease) { r.Assets[0].URL = "https://attacker.invalid/installer.sh" },
		func(r *updateRelease) { r.Assets[0].Size = updateMaxBundle + 1 },
		func(r *updateRelease) { r.Assets[0].State = "new" },
		func(r *updateRelease) { r.Assets = append(r.Assets, r.Assets[0]) },
		func(r *updateRelease) { r.Assets = r.Assets[:1] },
	} {
		r, _ := releaseFixture("0.2.0", []byte("package"))
		mutate(&r)
		if _, e := selectStableUpdate(r, "0.1.0"); e == nil {
			t.Fatal("unexpected unsafe release accepted")
		}
	}
}
func TestUpdateDownloadChecks(t *testing.T) {
	payload := []byte("#!/bin/bash\nexit 0\n")
	rel, sums := releaseFixture("0.2.0", payload)
	hc := updaterMock(rel, sums, payload)
	ctx := context.Background()
	s, e := latestStable(ctx, hc, updateLatestURL, "0.2.0-rc4")
	if e != nil || s == nil {
		t.Fatalf("metadata: %v", e)
	}
	out := filepath.Join(t.TempDir(), "package.sh")
	if e = fetchStableBundle(ctx, hc, s, out, fixturePublicKey); e != nil {
		t.Fatal(e)
	}
	if b, e := os.ReadFile(out); e != nil || string(b) != string(payload) {
		t.Fatalf("payload: %q %v", b, e)
	}
	// Match exact filename, never another asset or duplicate hash.
	if _, e = exactReleaseHash(append(append([]byte{}, sums...), sums...), s.bundle.Name); e == nil {
		t.Fatal("duplicate hash accepted")
	}
	if _, e = exactReleaseHash(sums, "other.sh"); e == nil {
		t.Fatal("wrong filename accepted")
	}
	for _, bad := range [][]byte{[]byte(strings.Repeat("x", len(payload))), payload[:len(payload)-1], append(append([]byte{}, payload...), byte('x'))} {
		p := filepath.Join(t.TempDir(), "package.sh")
		if e = fetchStableBundle(ctx, updaterMock(rel, sums, bad), s, p, fixturePublicKey); e == nil {
			t.Fatal("bad bundle accepted")
		}
		if _, e = os.Stat(p); !os.IsNotExist(e) {
			t.Fatal("failed download left file")
		}
	}
	badSums := append(append([]byte{}, sums...), byte('x'))
	if e = fetchStableBundle(ctx, updaterMock(rel, badSums, payload), s, filepath.Join(t.TempDir(), "bad.sh"), fixturePublicKey); e == nil {
		t.Fatal("incorrect SHA256SUMS asset accepted")
	}
	// Asset digest mismatch even when checksums file and package agree.
	s.bundle.Digest = "sha256:" + strings.Repeat("0", 64)
	if e = fetchStableBundle(ctx, hc, s, filepath.Join(t.TempDir(), "bad.sh"), fixturePublicKey); e == nil {
		t.Fatal("asset digest disagreement accepted")
	}
}
func TestUpdateVerifyVersionAndRedirect(t *testing.T) {
	for _, tc := range []struct {
		url     string
		allowed bool
	}{
		{"https://release-assets.githubusercontent.com/a", true},
		{"https://objects.githubusercontent.com/a", true},
		{"http://github.com/a", false}, {"https://github.com.evil.invalid/a", false}, {"https://github.com:123/a", false}, {"https://foo@github.com/a", false},
	} {
		req, e := http.NewRequest("GET", tc.url, nil)
		if e != nil {
			t.Fatal(e)
		}
		if (updateRedirect(req, nil) == nil) != tc.allowed {
			t.Fatalf("redirect %s", tc.url)
		}
	}
	p := filepath.Join(t.TempDir(), "package.sh")
	script := "#!/bin/bash\nprintf 'Mekrov 0.2.0\\n0.72.1\\nAll payload and component checksums verified.\\n'\n"
	if e := os.WriteFile(p, []byte(script), 0600); e != nil {
		t.Fatal(e)
	}
	if e := verifyDownloadedInstaller(context.Background(), p, "0.2.0"); e != nil {
		t.Fatal(e)
	}
	if e := verifyDownloadedInstaller(context.Background(), p, "0.3.0"); e == nil {
		t.Fatal("wrong installer version accepted")
	}
}
func writeBundleFixture(t *testing.T, dir, marker string, manifest bool) {
	t.Helper()
	if e := os.Mkdir(dir, 0755); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"mekrov", "frpc", "frps"} {
		if e := os.WriteFile(filepath.Join(dir, name), []byte(marker+" "+name), 0755); e != nil {
			t.Fatal(e)
		}
	}
	mark := fmt.Sprintf("%x\n", sha256.Sum256([]byte(marker)))
	if e := os.WriteFile(filepath.Join(dir, updateMarker), []byte(mark), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(dir, "licenses"), 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "licenses", "LICENSE"), []byte(marker), 0644); e != nil {
		t.Fatal(e)
	}
	if manifest {
		owner := uint32(os.Geteuid())
		if e := ensureBundleManifest(dir, owner, true); e != nil {
			t.Fatal(e)
		}
	}
}
func TestUpdateAtomicSwapAndRollback(t *testing.T) {
	root := t.TempDir()
	owner := uint32(os.Geteuid())
	dest, stage, previous := filepath.Join(root, "mekrov"), filepath.Join(root, "stage"), filepath.Join(root, "previous")
	writeBundleFixture(t, dest, "old", false)
	oldFile, e := os.Stat(filepath.Join(dest, "mekrov"))
	if e != nil {
		t.Fatal(e)
	}
	writeBundleFixture(t, stage, "new", true)
	if e = installBundleSwap(dest, stage, previous, owner); e != nil {
		t.Fatal(e)
	}
	for _, x := range []struct{ path, value string }{{dest, "new mekrov"}, {previous, "old mekrov"}} {
		b, e := os.ReadFile(filepath.Join(x.path, "mekrov"))
		if e != nil || string(b) != x.value {
			t.Fatalf("%s: %q %v", x.path, b, e)
		}
	}
	prior, e := os.Stat(filepath.Join(previous, "mekrov"))
	if e != nil || !os.SameFile(oldFile, prior) {
		t.Fatal("old executable inode not retained")
	}
	dir, e := os.Stat(previous)
	if e != nil || dir.Mode().Perm()&0001 == 0 {
		t.Fatal("previous bundle directory unusable by service")
	}
	if e = rollbackBundleSwap(dest, previous, owner); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(filepath.Join(dest, "mekrov"))
	if e != nil || string(b) != "old mekrov" {
		t.Fatal("rollback failed")
	}
	// An invalid replacement must preserve both current and previous bundles.
	writeBundleFixture(t, stage, "third", true)
	if e = os.WriteFile(filepath.Join(stage, "frpc"), []byte("tampered"), 0755); e != nil {
		t.Fatal(e)
	}
	if e = installBundleSwap(dest, stage, previous, owner); e == nil {
		t.Fatal("tampered stage accepted")
	}
	b, e = os.ReadFile(filepath.Join(dest, "mekrov"))
	if e != nil || string(b) != "old mekrov" {
		t.Fatal("current bundle changed on invalid stage")
	}
	b, e = os.ReadFile(filepath.Join(previous, "mekrov"))
	if e != nil || string(b) != "new mekrov" {
		t.Fatal("previous bundle changed on invalid stage")
	}
	// Also verify subsequent correct replacement retains latest old generation.
	if e = os.RemoveAll(stage); e != nil {
		t.Fatal(e)
	}
	writeBundleFixture(t, stage, "third", true)
	if e = installBundleSwap(dest, stage, previous, owner); e != nil {
		t.Fatal(e)
	}
	b, e = os.ReadFile(filepath.Join(previous, "mekrov"))
	if e != nil || string(b) != "old mekrov" {
		t.Fatal("a second update did not retain the immediate prior generation")
	}
}
func TestUpdateFirstInstallAndRefuseSymlink(t *testing.T) {
	root := t.TempDir()
	owner := uint32(os.Geteuid())
	dest, stage, previous := filepath.Join(root, "mekrov"), filepath.Join(root, "stage"), filepath.Join(root, "previous")
	writeBundleFixture(t, stage, "new", true)
	if e := installBundleSwap(dest, stage, previous, owner); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(previous); !os.IsNotExist(e) {
		t.Fatal("unexpected previous bundle on first install")
	}
	writeBundleFixture(t, stage, "next", true)
	if e := os.Remove(filepath.Join(stage, "frpc")); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(filepath.Join(dest, "frpc"), filepath.Join(stage, "frpc")); e != nil {
		t.Fatal(e)
	}
	if e := installBundleSwap(dest, stage, previous, owner); e == nil {
		t.Fatal("stage symlink accepted")
	}
}

func TestUpdateSelectsExactArchitecture(t *testing.T) {
	ver := "0.2.7"
	tag := "v" + ver
	amd, e := installerAssetName(ver, "amd64")
	if e != nil || amd != "Mekrov-0.2.7.sh" {
		t.Fatalf("amd64 compatibility: %s %v", amd, e)
	}
	arm, e := installerAssetName(ver, "arm64")
	if e != nil || arm != "Mekrov-0.2.7-arm64.sh" {
		t.Fatalf("arm64 name: %s %v", arm, e)
	}
	if _, e = installerAssetName(ver, "arm"); e == nil {
		t.Fatal("32-bit ARM accepted")
	}
	asset := func(name string) updateAsset {
		return updateAsset{Name: name, URL: updateReleaseURL + tag + "/" + name, Size: 50, State: "uploaded"}
	}
	r := updateRelease{Tag: tag, Assets: []updateAsset{asset(amd), asset(arm), asset("SHA256SUMS")}}
	for arch, name := range map[string]string{"amd64": amd, "arm64": arm} {
		got, e := selectStableUpdateForArch(r, "0.2.6", arch)
		if e != nil || got == nil || got.bundle.Name != name {
			t.Fatalf("%s wrong asset %v %v", arch, got, e)
		}
	}
	sums := []byte(fmt.Sprintf("%x  %s\n%x  %s\n", sha256.Sum256([]byte("amd64")), amd, sha256.Sum256([]byte("arm64")), arm))
	for arch, name := range map[string]string{"amd64": amd, "arm64": arm} {
		hash, e := exactReleaseHash(sums, name)
		if e != nil || hash != fmt.Sprintf("%x", sha256.Sum256([]byte(arch))) {
			t.Fatalf("wrong checksum for %s", arch)
		}
	}
	r.Assets = []updateAsset{asset(amd), asset("SHA256SUMS")}
	if _, e = selectStableUpdateForArch(r, "0.2.6", "arm64"); e == nil {
		t.Fatal("ARM accepted amd64 fallback")
	}
	r.Assets = []updateAsset{asset(arm), asset("SHA256SUMS")}
	if _, e = selectStableUpdateForArch(r, "0.2.6", "amd64"); e == nil {
		t.Fatal("amd64 accepted ARM fallback")
	}
}

func TestPinnedUpdateTrustAndExplicitOverride(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, "update-public-key")
	pinned := hex.EncodeToString(fixturePublicKey)
	key, err := trustedUpdateSigningKey(p, uint32(os.Getuid()), pinned)
	if err != nil || !key.Equal(fixturePublicKey) {
		t.Fatal("embedded trust not selected", err)
	}
	if _, err = trustedUpdateSigningKey(p, uint32(os.Getuid()), ""); err == nil {
		t.Fatal("accepted missing trust")
	}
	override, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(p, []byte(hex.EncodeToString(override)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	key, err = trustedUpdateSigningKey(p, uint32(os.Getuid()), pinned)
	if err != nil || !key.Equal(override) {
		t.Fatal("explicit trusted override ignored", err)
	}
	if err = os.WriteFile(p, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = trustedUpdateSigningKey(p, uint32(os.Getuid()), pinned); err == nil {
		t.Fatal("invalid override silently fell back to embedded key")
	}
	if err = os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(filepath.Join(root, "missing"), p); err != nil {
		t.Fatal(err)
	}
	if _, err = trustedUpdateSigningKey(p, uint32(os.Getuid()), pinned); err == nil {
		t.Fatal("unsafe symlink accepted")
	}
}

func TestUpdateXDIRVSGenerationAndLegacyRollback(t *testing.T) {
	root := t.TempDir()
	owner := uint32(os.Geteuid())
	dest, stage, previous := filepath.Join(root, "mekrov"), filepath.Join(root, "stage"), filepath.Join(root, "previous")
	writeBundleFixture(t, dest, "old", true)
	writeBundleFixture(t, stage, "new", true)
	file := filepath.Join(stage, "mekrov-xdirvs")
	if err := os.WriteFile(file, []byte("upstream xDi"), 0755); err != nil {
		t.Fatal(err)
	}
	// An extra runtime component cannot silently bypass the manifest.
	if err := ensureBundleManifest(stage, owner, false); err == nil {
		t.Fatal("untracked xDiRvs binary accepted")
	}
	manifest, err := bundleManifest(stage, owner)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(stage, updateManifest), manifest, 0600); err != nil {
		t.Fatal(err)
	}
	if err = ensureBundleManifest(stage, owner, false); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err = ensureBundleManifest(stage, owner, false); err == nil {
		t.Fatal("removed xDiRvs binary accepted")
	}
	if err = os.WriteFile(file, []byte("upstream xDi"), 0755); err != nil {
		t.Fatal(err)
	}
	if err = installBundleSwap(dest, stage, previous, owner); err != nil {
		t.Fatal(err)
	}
	if err = ensureBundleManifest(dest, owner, false); err != nil {
		t.Fatal(err)
	}
	if err = ensureBundleManifest(previous, owner, false); err != nil {
		t.Fatal("legacy generation:", err)
	}
	if err = rollbackBundleSwap(dest, previous, owner); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(dest, "mekrov-xdirvs")); !os.IsNotExist(err) {
		t.Fatal("legacy restore did not remove new binary")
	}
	if err = ensureBundleManifest(previous, owner, false); err != nil {
		t.Fatal("new retained generation:", err)
	}
}
