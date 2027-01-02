from pathlib import Path
import argparse,base64,hashlib,tarfile,io,lzma,struct
parser=argparse.ArgumentParser(description="Build an offline native Mekrov installer")
parser.add_argument("--arch",choices=("amd64","arm64"),default="amd64")
args=parser.parse_args()
version="0.2.26-rc1"
uname_arch,elf_machine,suffix={"amd64":("x86_64",62,""),"arm64":("aarch64",183,"-arm64")}[args.arch]
filename=f"Mekrov-{version}{suffix}.sh"
p=Path("payload")
assert all((p/x).is_file() for x in ('mekrov','frpc','frps','mekrov-xdirvs','README.txt','BUILD-MANIFEST.txt','XDIRVS-SOURCE.txt'))
# Reject mixed-architecture bundles before hashing or publishing.
for binary in ("mekrov","frpc","frps","mekrov-xdirvs"):
 with (p/binary).open("rb") as f: header=f.read(64)
 if len(header)<64 or header[:6]!=b"\x7fELF\x02\x01" or struct.unpack_from("<H",header,18)[0]!=elf_machine:
  raise SystemExit(f"{binary} is not a Linux {args.arch} ELF64 executable")
files=[f for f in p.rglob("*") if f.is_file()]
# Stable, private archive; standard xz compression for a single-file install.
buf=io.BytesIO()
with tarfile.open(fileobj=buf,mode="w",format=tarfile.PAX_FORMAT) as tar:
 for f in sorted(files):
  a=f.relative_to(p).as_posix()
  ti=tar.gettarinfo(str(f),arcname=a);ti.uid=0;ti.gid=0;ti.uname="root";ti.gname="root";ti.mode=0o755 if a in ("mekrov","frpc","frps","mekrov-xdirvs") else 0o644
  with f.open("rb") as h:tar.addfile(ti,h)
blob=lzma.compress(buf.getvalue(),preset=6)
digest=hashlib.sha256(blob).hexdigest()
hashes={a:hashlib.sha256((p/a).read_bytes()).hexdigest() for a in ('mekrov','frpc','frps','mekrov-xdirvs')}
head=r'''#!/usr/bin/env bash
# Mekrov Tunnel Engine MEKROV_VERSION — standalone offline Linux MEKROV_UNAME installer.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin
die(){ printf 'Mekrov: %s\n' "$*" >&2; exit 1; }
for cmd in base64 tar xz sha256sum mktemp grep; do command -v "$cmd" >/dev/null 2>&1 || die "Missing prerequisite: $cmd"; done
[[ "$(uname -m)" == MEKROV_UNAME && "$(uname -s)" == Linux ]] || die "This bundle requires Linux MEKROV_UNAME"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
base64 -d > "$work/payload.tar.xz" <<'MEKROV_PAYLOAD'
'''
foot=r'''
MEKROV_PAYLOAD
printf '%s  %s\n' 'ARCHIVE_HASH' "$work/payload.tar.xz" | sha256sum -c --status || die "Archive checksum mismatch"
mkdir "$work/files"; tar -xJf "$work/payload.tar.xz" -C "$work/files" --no-same-owner --no-same-permissions
(
 cd "$work/files"
 printf '%s  %s\n' 'MEKROV_HASH' mekrov 'FRPC_HASH' frpc 'FRPS_HASH' frps 'XDI_HASH' mekrov-xdirvs | sha256sum -c --status
) || die "Binary checksum mismatch"
chmod 755 "$work/files/mekrov" "$work/files/frpc" "$work/files/frps" "$work/files/mekrov-xdirvs"
printf '%s' '{"mode":"info"}' | "$work/files/mekrov-xdirvs" mekrov-measure | grep -q 'BackPack v2.2.0 measurement adapter / 3' || die "Missing compatible Connection Test component"
if [[ "${1:-}" == "--verify-bundle" ]]; then
 "$work/files/mekrov" --version
 "$work/files/frps" --version
 "$work/files/frpc" --version
 "$work/files/mekrov-xdirvs" -v
 printf 'All payload and component checksums verified.\n'; exit 0
fi
if [[ "${1:-}" == "--version" ]]; then "$work/files/mekrov" --version; exit 0; fi
[[ "$EUID" == 0 ]] || die "Run: sudo bash MEKROV_FILENAME"
[[ -d /run/systemd/system ]] || die "A running systemd host is required; no changes made"
[[ "$#" == 0 || ( "$#" == 1 && ( "$1" == "--install-only" || "$1" == "--test-iran" || "$1" == "--test-foreign" ) ) ]] || die "Unsupported option"
for cmd in systemctl journalctl useradd getent install readlink cmp find chown chmod ln cp mv grep id cat; do command -v "$cmd" >/dev/null 2>&1 || die "Missing host prerequisite: $cmd"; done
dest=/opt/mekrov; link=/usr/local/bin/mekrov; marker="$dest/.mekrov-owned"
[[ ! -L "$dest" && ! -L "$marker" ]] || die "Refusing symlink directory or marker $dest"
if [[ -e "$dest" && ! -f "$marker" ]]; then die "Existing installation path is not manager-owned"; fi
if [[ -e "$link" || -L "$link" ]]; then [[ -L "$link" && "$(readlink "$link")" == "$dest/mekrov" ]] || die "Command mekrov already belongs to another installation"; fi
for d in /etc/mekrov /etc/mekrov-frp /etc/mekrov-xdirvs /var/lib/mekrov; do
 [[ ! -L "$d" ]] || die "Refusing symlink directory $d"
 if [[ -e "$d" && ! -f "$marker" ]]; then die "Existing directory $d is not manager-owned"; fi
done
if getent passwd mekrovd >/dev/null; then
 [[ -f "$marker" ]] || die "Existing user mekrovd is not manager-owned"
 [[ "$(id -gn mekrovd)" == mekrovd ]] || die "Unexpected service group"
else
 if getent group mekrovd >/dev/null; then die "Existing group mekrovd is not manager-owned"; fi
fi
# Check ownership before touching analytics unit files.
analytics_service=/etc/systemd/system/mekrov-analytics.service
analytics_timer=/etc/systemd/system/mekrov-analytics.timer
for f in "$analytics_service" "$analytics_timer"; do
 [[ ! -L "$f" ]] || die "Refusing analytics symlink $f"
 if [[ -e "$f" ]]; then
  [[ -f "$f" ]] && grep -qx '# Managed by Mekrov analytics' "$f" || die "Existing analytics unit is not Mekrov-owned: $f"
 fi
done
# Optional boot profile timer never replaces an administrator-owned unit.
budget_service=/etc/systemd/system/mekrov-budget-recheck.service
budget_timer=/etc/systemd/system/mekrov-budget-recheck.timer
budget_units_safe=true
for f in "$budget_service" "$budget_timer"; do
 if [[ -L "$f" ]] || { [[ -e "$f" ]] && { [[ ! -f "$f" ]] || ! grep -qx '# Managed by Mekrov budget persistence' "$f"; }; }; then
  budget_units_safe=false
  printf 'Mekrov: boot profile unit not manager-owned; leaving unchanged: %s\n' "$f" >&2
 fi
done
if [[ ! -f "$marker" || "$(cat "$marker")" != "ARCHIVE_HASH" ]] || ! cmp -s "$work/files/mekrov" "$dest/mekrov" || ! cmp -s "$work/files/frpc" "$dest/frpc" || ! cmp -s "$work/files/frps" "$dest/frps" || ! cmp -s "$work/files/mekrov-xdirvs" "$dest/mekrov-xdirvs"; then
 stage="$(mktemp -d /opt/.mekrov-stage.XXXXXX)"
 cp -a "$work/files/." "$stage/"
 printf '%s\n' 'ARCHIVE_HASH' > "$stage/.mekrov-owned"
 # Analytics systemd service is skipped when old binary generation is restored.
 : > "$stage/.analytics-v1"
 : > "$stage/.budget-persist-v1"
 (
  cd "$stage"
  sha256sum mekrov frpc frps .mekrov-owned mekrov-xdirvs > .mekrov-binaries.sha256
 )
 chown -R root:root "$stage"
 find "$stage" -type d -exec chmod 755 {} +
 find "$stage" -type f -exec chmod 644 {} +
 chmod 755 "$stage/mekrov" "$stage/frpc" "$stage/frps" "$stage/mekrov-xdirvs"
 chmod 600 "$stage/.mekrov-owned" "$stage/.mekrov-binaries.sha256"
 # Verified payload performs atomic directory exchange and retains the prior
 # bundle. A failed stage is retained only for precise recovery/inspection.
 "$stage/mekrov" --commit-bundle "$stage"
fi
# Prepare least-privilege account/config paths before activating new binaries.
if ! getent passwd mekrovd >/dev/null; then useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin mekrovd; fi
install -d -o root -g mekrovd -m 0750 /etc/mekrov /etc/mekrov-frp
install -d -o root -g root -m 0700 /var/lib/mekrov /var/lib/mekrov/backups
if [[ ! -L "$link" ]]; then ln -s "$dest/mekrov" "$link"; fi
# Existing eligible reverse TCP backends (native AUTO, TUN TCP forwarding,
# FRP TCP clients) may receive one bounded, reversible runtime TCP memory
# profile. The helper verifies host RAM and saves the previous thresholds.
# A fresh install with no eligible configured backend does not change them.
# Newly created eligible clients run the same check after service startup.
if ! "$dest/mekrov" --auto-tcp-budget; then
 printf 'Mekrov: automatic TCP memory profile could not be applied; review the reported reason. Existing service remains running.\n' >&2
fi
if ! "$dest/mekrov" --auto-udp-budget; then
 printf 'Mekrov: automatic UDP memory profile could not be verified; review the reported reason. Existing services remain running.\n' >&2
fi

# A private, independent collector timer; does not change daemon unit files.
cat > "$work/analytics.service" <<'MEKROV_ANALYTICS_SERVICE'
# Managed by Mekrov analytics
[Unit]
Description=Mekrov analytics sampler
ConditionPathExists=/opt/mekrov/.analytics-v1
[Service]
Type=oneshot
ExecStart=/opt/mekrov/mekrov analytics-collect
TimeoutStartSec=45
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/lib/mekrov
ProtectHome=true
MEKROV_ANALYTICS_SERVICE
cat > "$work/analytics.timer" <<'MEKROV_ANALYTICS_TIMER'
# Managed by Mekrov analytics
[Unit]
Description=Mekrov minute analytics
[Timer]
OnBootSec=45s
OnUnitActiveSec=60s
AccuracySec=5s
Unit=mekrov-analytics.service
[Install]
WantedBy=timers.target
MEKROV_ANALYTICS_TIMER
install -o root -g root -m 0644 "$work/analytics.service" "$analytics_service"
install -o root -g root -m 0644 "$work/analytics.timer" "$analytics_timer"
if ! systemctl daemon-reload || ! systemctl enable --now mekrov-analytics.timer; then
 printf 'Mekrov: analytics timer could not start; existing tunnels remain unchanged.\n' >&2
fi
# Boot rechecks are separate from daemon lifecycle and only execute for a
# previously approved runtime profile whose operator enabled persistence.
# Retrying on a timer allows UDP to demonstrate sustained near-limit usage
# after boot; it never reapplies a profile twice within a boot.
if [[ "$budget_units_safe" == true ]]; then
 cat > "$work/budget-recheck.service" <<'MEKROV_BUDGET_SERVICE'
# Managed by Mekrov budget persistence
[Unit]
Description=Mekrov opt-in boot memory profile recheck
After=systemd-sysctl.service
ConditionPathExists=/opt/mekrov/.budget-persist-v1
ConditionPathExists=|/var/lib/mekrov/tcp-memory-profile.persist
ConditionPathExists=|/var/lib/mekrov/udp-memory-profile.persist
[Service]
Type=oneshot
ExecStart=/opt/mekrov/mekrov --recheck-saved-budget
TimeoutStartSec=10
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelModules=true
ProtectControlGroups=true
ReadWritePaths=/var/lib/mekrov -/opt/.mekrov-install.lock -/proc/sys/net/ipv4/tcp_mem -/proc/sys/net/ipv4/udp_mem
MEKROV_BUDGET_SERVICE
 cat > "$work/budget-recheck.timer" <<'MEKROV_BUDGET_TIMER'
# Managed by Mekrov budget persistence
[Unit]
Description=Mekrov safe optional boot memory profile recheck
[Timer]
OnBootSec=45s
OnCalendar=minutely
AccuracySec=5s
Unit=mekrov-budget-recheck.service
[Install]
WantedBy=timers.target
MEKROV_BUDGET_TIMER
 if ! install -o root -g root -m 0644 "$work/budget-recheck.service" "$budget_service" || ! install -o root -g root -m 0644 "$work/budget-recheck.timer" "$budget_timer" || ! systemctl daemon-reload || ! systemctl enable --now mekrov-budget-recheck.timer; then
  printf 'Mekrov: optional boot profile timer unavailable; existing tunnels remain unchanged.\n' >&2
 fi
fi
printf 'Mekrov ready. Existing tunnel services unchanged.\n'
case "${1:-}" in
 --install-only) exit 0 ;;
 --test-iran) "$link" test-server ;;
 --test-foreign) "$link" test-client ;;
 *) "$link" ;;
esac
'''
foot=foot.replace("ARCHIVE_HASH",digest).replace("MEKROV_HASH",hashes["mekrov"]).replace("FRPC_HASH",hashes["frpc"]).replace("FRPS_HASH",hashes["frps"]).replace("XDI_HASH",hashes["mekrov-xdirvs"])
head=head.replace("MEKROV_VERSION",version).replace("MEKROV_UNAME",uname_arch)
foot=foot.replace("MEKROV_FILENAME",filename)
out=Path(filename)
out.write_text(head+base64.encodebytes(blob).decode().rstrip()+"\n"+foot.lstrip("\n"));out.chmod(0o755)
print(out, out.stat().st_size, hashlib.sha256(out.read_bytes()).hexdigest())
