from pathlib import Path
import base64,hashlib,tarfile,io,lzma
p=Path("payload")
assert all((p/x).is_file() for x in ('mekrov','frpc','frps','README.txt','BUILD-MANIFEST.txt'))
files=[f for f in p.rglob("*") if f.is_file()]
# Stable, private archive; standard xz compression for a single-file install.
buf=io.BytesIO()
with tarfile.open(fileobj=buf,mode="w",format=tarfile.PAX_FORMAT) as tar:
 for f in sorted(files):
  a=f.relative_to(p).as_posix()
  ti=tar.gettarinfo(str(f),arcname=a);ti.uid=0;ti.gid=0;ti.uname="root";ti.gname="root";ti.mode=0o755 if a in ("mekrov","frpc","frps") else 0o644
  with f.open("rb") as h:tar.addfile(ti,h)
blob=lzma.compress(buf.getvalue(),preset=6)
digest=hashlib.sha256(blob).hexdigest()
hashes={a:hashlib.sha256((p/a).read_bytes()).hexdigest() for a in ('mekrov','frpc','frps')}
head=r'''#!/usr/bin/env bash
# Mekrov Tunnel Engine 0.2.0-rc2 — standalone offline Linux x86_64 installer.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin
die(){ printf 'Mekrov: %s\n' "$*" >&2; exit 1; }
for cmd in base64 tar xz sha256sum mktemp; do command -v "$cmd" >/dev/null 2>&1 || die "Missing prerequisite: $cmd"; done
[[ "$(uname -m)" == x86_64 && "$(uname -s)" == Linux ]] || die "Linux x86_64 only"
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
 printf '%s  %s\n' 'MEKROV_HASH' mekrov 'FRPC_HASH' frpc 'FRPS_HASH' frps | sha256sum -c --status
) || die "Binary checksum mismatch"
chmod 755 "$work/files/mekrov" "$work/files/frpc" "$work/files/frps"
if [[ "${1:-}" == "--verify-bundle" ]]; then
 "$work/files/mekrov" --version
 "$work/files/frps" --version
 "$work/files/frpc" --version
 printf 'All payload and component checksums verified.\n'; exit 0
fi
if [[ "${1:-}" == "--version" ]]; then "$work/files/mekrov" --version; exit 0; fi
[[ "$EUID" == 0 ]] || die "Run: sudo bash Mekrov-0.2.0-rc2.sh"
[[ -d /run/systemd/system ]] || die "A running systemd host is required; no changes made"
[[ "$#" == 0 || ( "$#" == 1 && ( "$1" == "--install-only" || "$1" == "--test-iran" || "$1" == "--test-foreign" ) ) ]] || die "Unsupported option"
for cmd in systemctl journalctl useradd getent install readlink; do command -v "$cmd" >/dev/null 2>&1 || die "Missing host prerequisite: $cmd"; done
dest=/opt/mekrov; link=/usr/local/bin/mekrov; marker="$dest/.mekrov-owned"
[[ ! -L "$dest" ]] || die "Refusing symlink directory $dest"
if [[ -e "$dest" && ! -f "$marker" ]]; then die "Existing installation path is not manager-owned"; fi
if [[ -e "$link" || -L "$link" ]]; then [[ -L "$link" && "$(readlink "$link")" == "$dest/mekrov" ]] || die "Command mekrov already belongs to another installation"; fi
for d in /etc/mekrov /etc/mekrov-frp /var/lib/mekrov; do
 [[ ! -L "$d" ]] || die "Refusing symlink directory $d"
 if [[ -e "$d" && ! -f "$marker" ]]; then die "Existing directory $d is not manager-owned"; fi
done
if getent passwd mekrovd >/dev/null; then
 [[ -f "$marker" ]] || die "Existing user mekrovd is not manager-owned"
 [[ "$(id -gn mekrovd)" == mekrovd ]] || die "Unexpected service group"
else
 if getent group mekrovd >/dev/null; then die "Existing group mekrovd is not manager-owned"; fi
fi
if [[ ! -f "$marker" || "$(cat "$marker")" != "ARCHIVE_HASH" ]] || ! cmp -s "$work/files/mekrov" "$dest/mekrov" || ! cmp -s "$work/files/frpc" "$dest/frpc" || ! cmp -s "$work/files/frps" "$dest/frps"; then
 stage="$(mktemp -d /opt/.mekrov-stage.XXXXXX)"
 cp -a "$work/files/." "$stage/"
 printf '%s\n' 'ARCHIVE_HASH' > "$stage/.mekrov-owned"
 chown -R root:root "$stage"
 find "$stage" -type d -exec chmod 755 {} +
 find "$stage" -type f -exec chmod 644 {} +
 chmod 755 "$stage/mekrov" "$stage/frpc" "$stage/frps"
 chmod 600 "$stage/.mekrov-owned"
 if [[ -d "$dest" ]]; then
  old="$(mktemp -d /opt/.mekrov-prev.XXXXXX)"; rmdir "$old"
  mv "$dest" "$old"
  if mv "$stage" "$dest"; then rm -rf -- "$old"; else mv "$old" "$dest"; die "Upgrade failed"; fi
 else mv "$stage" "$dest"; fi
fi
if ! getent passwd mekrovd >/dev/null; then useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin mekrovd; fi
install -d -o root -g mekrovd -m 0750 /etc/mekrov /etc/mekrov-frp
install -d -o root -g root -m 0700 /var/lib/mekrov /var/lib/mekrov/backups
if [[ ! -L "$link" ]]; then ln -s "$dest/mekrov" "$link"; fi
printf 'Mekrov ready. Existing services unchanged.\n'
case "${1:-}" in
 --install-only) exit 0 ;;
 --test-iran) "$link" test-server ;;
 --test-foreign) "$link" test-client ;;
 *) "$link" ;;
esac
'''
foot=foot.replace("ARCHIVE_HASH",digest).replace("MEKROV_HASH",hashes["mekrov"]).replace("FRPC_HASH",hashes["frpc"]).replace("FRPS_HASH",hashes["frps"])
out=Path("Mekrov-0.2.0-rc2.sh")
out.write_text(head+base64.encodebytes(blob).decode().rstrip()+"\n"+foot.lstrip("\n"));out.chmod(0o755)
print(out, out.stat().st_size, hashlib.sha256(out.read_bytes()).hexdigest())
