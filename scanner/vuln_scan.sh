#!/bin/sh
# vuln_scan.sh — periodic homelab/fleet vulnerability scan.
# Reproducible end-to-end: container-image scans (Trivy, digest-pinned from an
# inventory JSON), guest OS package scans (dpkg status collected read-only over
# SSH from hypervisor nodes, scanned as rootfs stubs), CISA KEV + FIRST EPSS
# enrichment, applicability filtering, and a summary JSON.
#
# Runs FROM one central scan host with SSH access to the hypervisor nodes.
# Read-only everywhere else. No sudo on guests. See config.example.env.
#
# Usage:
#   vuln_scan.sh [--dry-run] [--scope images|guests|all] [--out DIR]
# Outputs (default ~/scan-data/YYYY-MM-DD/ — keep this OUTSIDE any repo):
#   raw/p3-img-<n>.json        per-image Trivy JSON
#   raw/p3-dpkg-<guest>.txt    collected dpkg status per guest
#   raw/p3-osrel-<guest>.txt   collected os-release per guest
#   raw/p3-sshd-<guest>.txt    sshd applicability probes (musl links / UsePAM)
#   raw/p3-mixed-release.txt   guests flagged MIXED-RELEASE (skipped, no counts)
#   raw/kev.json               CISA KEV catalog
#   node-kernels.tsv           running + installed kernels per hypervisor node
#   summary.json               counts, KEV/EPSS-enriched top findings,
#                              per-node kernel status (PATCHED/PENDING-REBOOT/
#                              VULNERABLE), kernel-header findings, not-applicable
set -eu

# --- configuration ----------------------------------------------------------
# Values come from config.env (copy config.example.env); env vars win.
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CONFIG="${CONFIG:-$SCRIPT_DIR/config.env}"
if [ -f "$CONFIG" ]; then . "$CONFIG"; fi

INVENTORY="${INVENTORY:-$HOME/scan/inventory.json}"
BIN="${BIN:-$HOME/.local/bin}"
DATE=$(date +%F)
OUT=""
SCOPE="${SCOPE:-all}"
DRY=0
# A CVE that only affects sshd linked against musl WITHOUT PAM (practically:
# Alpine-style images). Add similar CVE ids as needed; probes decide per host.
export SSHOLE_CVE="${SSHOLE_CVE:-CVE-2026-123158}"
# Fixed-in kernel version for the kernel-class findings on YOUR fleet (example
# value from mine). Per-node status compares the RUNNING kernel against this.
export KERNEL_FIXED_VER="${KERNEL_FIXED_VER:-7.0.14-29}"

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY=1; shift ;;
    --scope)   SCOPE="$2"; shift 2 ;;
    --out)     OUT="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done
[ -n "$OUT" ] || OUT="${SCAN_DATA_DIR:-$HOME/scan-data}/$DATE"
# One heartbeat per complete fleet run, including manual runs. A preview or
# partial inventory must never clear the weekly fleet alarm.
hc_ping() {
    printf 'url = "%s%s"\n' "$hc_url" "$1" | curl -q -fsS --proto '=https' --connect-timeout 4 --max-time 10 --retry 2 --config - >/dev/null 2>&1
}
hc_finish() {
    scan_rc=$?
    trap - 0 HUP INT TERM
    suffix=/fail
    if [ "$scan_rc" -eq 0 ]; then suffix=''; fi
    if ! hc_ping "$suffix"; then
        echo "Healthchecks delivery failed (scanner exit $scan_rc)" >&2
        if [ "$scan_rc" -eq 0 ]; then scan_rc=75; fi
    fi
    exit "$scan_rc"
}
if [ "$DRY" = 0 ] && [ "$SCOPE" = all ]; then
    hc_url=${HC_PING_HERMES_WEEKLY_VULN_SCAN:-}
    unset HC_PING_HERMES_WEEKLY_VULN_SCAN
    if [ -n "$hc_url" ]; then
        case "$hc_url" in https://*) ;; *) exit 78 ;; esac
        case "$hc_url" in *[!A-Za-z0-9:/._-]*) exit 78 ;; esac
        trap hc_finish 0
        trap 'exit 129' HUP
        trap 'exit 130' INT
        trap 'exit 143' TERM
        hc_ping /start || echo 'Healthchecks start delivery failed' >&2
    fi
fi
RAW="$OUT/raw"
mkdir -p "$RAW" "$BIN"
export PATH="$BIN:$PATH"
export TRIVY_CACHE_DIR="${TRIVY_CACHE_DIR:-$HOME/.cache/trivy}"

SSH="${SCAN_SSH_OPTS:-ssh -n -o BatchMode=yes -o ConnectTimeout=5}"

log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }

# --- inventory schema -------------------------------------------------------
# inventory.json must contain:
#   docker_containers: [{ image, tag, image_digest?, host_guest?, container? }]
#   guests:            [{ node, vmid, id, node_ip, ips:[{ip}], type: "LXC"|"VM", os }]
# Example guest addresses in docs use the generic 10.10.0.0/16 example space.

# ---------- 1. tool install -------------------------------------------------
if ! command -v trivy >/dev/null 2>&1; then
  log "installing trivy into $BIN"
  TV=$(curl -s https://api.github.com/repos/aquasecurity/trivy/releases/latest |
       sed -n 's/.*"tag_name": *"v\([0-9.]*\)".*/\1/p' | head -1)
  TMPD=$(mktemp -d)
  curl -sL -o "$TMPD/trivy.tgz" \
    "https://github.com/aquasecurity/trivy/releases/download/v$TV/trivy_${TV}_Linux-64bit.tar.gz"
  ( cd "$TMPD" && tar xzf trivy.tgz trivy )
  mv "$TMPD/trivy" "$BIN/trivy"; chmod +x "$BIN/trivy"; rm -rf "$TMPD"
fi
log "trivy: $(trivy --version 2>/dev/null | head -1)"

if [ "$DRY" = 1 ]; then
  log "DRY RUN: listing planned targets only"
fi

# ---------- 2. container image scans ----------------------------------------
# image ref list (digest-pinned) from inventory.json docker_containers
python3 - "$INVENTORY" > "$OUT/images.tsv" <<'PY'
import json, sys
inv = json.load(open(sys.argv[1]))
for c in inv.get("docker_containers", []):
    image, tag, dig = c.get("image",""), c.get("tag","latest"), c.get("image_digest","") or ""
    if dig.startswith("sha256:"):
        ref = f"{image}@{dig}"          # bare digest from docker inspect -> prefix repo
    elif "@" in dig:
        ref = dig if dig.split("/")[0].find(".") >= 0 else f"docker.io/{dig}"
    else:
        ref = f"{image}:{tag}"
        if ref.split("/")[0].find(".") < 0 and "/" in image:
            ref = "docker.io/" + ref    # e.g. registry-owned/community images
    host = c.get("host_guest","?"); name = c.get("container","?")
    print(f"{host}\t{name}\t{ref}")
PY

if [ "$SCOPE" != guests ]; then
  n=0
  while IFS="$(printf '\t')" read -r host name ref; do
    n=$((n+1))
    log "image $n: $ref"
    [ "$DRY" = 1 ] && continue
    if ! trivy image --quiet --format json -o "$RAW/p3-img-$n.json" "$ref" 2>"$RAW/p3-img-$n.err"; then
      log "  FAILED: $(head -c 200 "$RAW/p3-img-$n.err")"
    fi
  done < "$OUT/images.tsv"
fi

# ---------- 3. guest OS package scans ----------------------------------------
# For every apt-based guest: dpkg status + os-release are collected read-only
# through the hypervisor node:
#   ssh root@<node_ip> pct exec <vmid> -- cat /var/lib/dpkg/status
#   ssh root@<node_ip> pct exec <vmid> -- cat /etc/os-release
# (For VMs, a direct-SSH fallback collects the same files, e.g.
#  ssh root@10.10.0.53 cat /var/lib/dpkg/status — example address.)
# Trivy needs etc/debian_version (and etc/lsb-release for Ubuntu) in the stub
# rootfs or it reports family=none.
python3 - "$INVENTORY" "$OUT/not-supported.jsonl" "$SCOPE" > "$OUT/guests.tsv" <<'PY'
import json, sys
inv = json.load(open(sys.argv[1]))
# Parent-node IP lookup: guest rows may omit node_ip; fall back to the hosts[]
# table so one missing field cannot kill the whole scan (KeyError observed in
# production 2026-12-12 when a schema-drift row lacked node_ip).
node_ips = {h.get("name"): h.get("ip") for h in inv.get("hosts", [])
            if isinstance(h, dict) and isinstance(h.get("name"), str)
            and isinstance(h.get("ip"), str)}

def invalid(message):
    print("Invalid inventory: " + message, file=sys.stderr)
    sys.exit(2)


def field(value):
    return isinstance(value, str) and bool(value.strip()) and value.isprintable()


not_supported = []
guests = inv.get("guests") if sys.argv[3] != "images" else []
if not isinstance(guests, list):
    invalid("expected a list of guests")
identifiers, locations = set(), set()
for g in guests:
    if not isinstance(g, dict) or not field(g.get("id")) or not field(g.get("node")):
        invalid("each guest needs a node and an id")
    ident = g["id"].replace(" ", "_")
    number = str(g.get("vmid", ""))
    if not number.isascii() or not number.isdecimal() or "/" in ident or ident in (".", ".."):
        invalid("invalid guest id or number")
    location = (g["node"], int(number))
    if ident in identifiers or location in locations:
        invalid("duplicate guest id or host and guest number")
    identifiers.add(ident)
    locations.add(location)
    if "package_scan" in g:
        policy = g["package_scan"]
        if (not isinstance(policy, dict) or policy.get("status") != "not_supported"
                or not field(policy.get("reason"))):
            invalid("package_scan requires status not_supported and a nonblank reason")
        not_supported.append({"id": ident, "reason": policy["reason"].strip()})
        continue
    node_ip = g.get("node_ip") or node_ips.get(g.get("node"), "")
    print("%s\t%s\t%s\t%s\t%s\t%s" % (g["node"], g["vmid"], ident,
                                   node_ip, (g.get("ips") or [{}])[0].get("ip",""),
                                   g.get("type","")))
with open(sys.argv[2], "w") as stream:
    for item in not_supported:
        print(json.dumps(item), file=stream)
PY

# A package name and version must occur in the same control paragraph.
# This checks for usable input, not the completeness of every package record.
has_package_data() {
  awk 'BEGIN { RS = ""; FS = "\n" }
       {
         name = version = 0
         for (i = 1; i <= NF; i++) {
           if ($i ~ /^Package:[[:blank:]]+[^[:space:]]/) name = 1
           if ($i ~ /^Version:[[:blank:]]+[^[:space:]]/) version = 1
         }
         if (name && version) { valid = 1; exit }
       }
       END { exit !valid }' "$1"
}

if [ "$SCOPE" != images ]; then
  # Running kernel per hypervisor node (read-only): feeds the host-kernel section.
  : > "$OUT/node-kernels.tsv"
  if [ "$DRY" != 1 ]; then
    for nip in $(cut -f4 "$OUT/guests.tsv" | sed '/^$/d' | sort -u); do
      raw=$($SSH "root@$nip" 'uname -r; ls -1 /boot 2>/dev/null | sed -n "s/^vmlinuz-//p"' 2>/dev/null || true)
      k=$(printf '%s\n' "$raw" | head -1); [ -n "$k" ] || k=UNKNOWN
      inst=$(printf '%s\n' "$raw" | tail -n +2 | paste -sd, -)
      printf '%s\t%s\t%s\n' "$nip" "$k" "$inst" >> "$OUT/node-kernels.tsv"
      log "node $nip running kernel: $k (installed: $inst)"
    done
  fi
  : > "$RAW/p3-mixed-release.txt"
  : > "$RAW/p3-skipped-guests.txt"
  : > "$RAW/p3-current-guests.txt"
  # POSIX dash gotchas: IFS=<tab> collapses EMPTY fields (tab is IFS whitespace),
  # which shifted gip/gtype one slot left for guests with no observed IP; and the
  # cron wrapper runs this with /bin/sh (dash), so no bash-only here-strings.
  # Re-split on \x01: non-whitespace delimiter preserves empty fields and cannot
  # appear in a TSV value.
  tr '\t' '\001' < "$OUT/guests.tsv" > "$OUT/guests.x01.tsv"
  while IFS="$(printf '\001')" read -r node vmid gname node_ip gip gtype; do
    log "guest: $gname (type=$gtype)"
    dpkg_f="$RAW/p3-dpkg-$gname.txt"; osr_f="$RAW/p3-osrel-$gname.txt"
    sshd_f="$RAW/p3-sshd-$gname.txt"
    if [ "$DRY" = 1 ]; then continue; fi
    if [ -z "$node_ip" ]; then
      log "  SKIP (no parent-node IP; guest not collected) $gname"
      printf '%s\n' "$gname" >> "$RAW/p3-skipped-guests.txt"
      continue
    fi
    # Package bytes go to the file. The only stdout from each read below
    # is its failure diagnostic. Never accept a stale file or a failed read
    # that left a nonempty prefix behind.
    package_read=no
    if [ "$gtype" = "LXC" ]; then
      if read_error=$(
      $SSH "root@$node_ip" "pct exec $vmid -- cat /var/lib/dpkg/status" > "$dpkg_f" 2>>"$RAW/guest-collect.err" || log "  collect FAILED $gname"
      ) && [ -z "$read_error" ]; then
        package_read=yes
      else
        package_read=no
        printf '%s\n' "$read_error" >&2
      fi
      $SSH "root@$node_ip" "pct exec $vmid -- cat /etc/os-release" > "$osr_f" 2>>"$RAW/guest-collect.err" || true
      # Applicability probes for musl-no-PAM sshd CVEs: musl link count + UsePAM.
      # Not applicable when sshd absent, not musl-linked, or PAM is used.
      $SSH "root@$node_ip" "pct exec $vmid -- sh -c 'command -v sshd >/dev/null 2>&1 || { echo NO_SSHD; exit 0; }; ldd \$(command -v sshd) 2>/dev/null | grep -c musl; (sshd -T 2>/dev/null | grep -i usepam) || (grep -ri \"^UsePAM\" /etc/ssh/sshd_config 2>/dev/null) || echo USEPAM_UNKNOWN; exit 0'" > "$sshd_f" 2>>"$RAW/guest-collect.err" || true
    fi
    # A virtual machine has no earlier read in this run. Ignore any old file.
    if [ -n "$gip" ] && { [ "$gtype" = "VM" ] || [ ! -s "$dpkg_f" ]; }; then
      # VM fallback: direct SSH
      if read_error=$(
      $SSH "root@$gip" "cat /var/lib/dpkg/status" > "$dpkg_f" 2>>"$RAW/guest-collect.err" || log "  collect FAILED (ssh) $gname"
      ) && [ -z "$read_error" ]; then
        package_read=yes
      else
        package_read=no
        printf '%s\n' "$read_error" >&2
      fi
      $SSH "root@$gip" "cat /etc/os-release" > "$osr_f" 2>>"$RAW/guest-collect.err" || true
      $SSH "root@$gip" "sh -c 'command -v sshd >/dev/null 2>&1 || { echo NO_SSHD; exit 0; }; ldd \$(command -v sshd) 2>/dev/null | grep -c musl; (sshd -T 2>/dev/null | grep -i usepam) || (grep -ri \"^UsePAM\" /etc/ssh/sshd_config 2>/dev/null) || echo USEPAM_UNKNOWN; exit 0'" > "$sshd_f" 2>>"$RAW/guest-collect.err" || true
    fi
    if [ "$package_read" != yes ] || ! has_package_data "$dpkg_f"; then
      log "  skip scan (no usable package data) $gname"
      printf '%s\n' "$gname" >> "$RAW/p3-skipped-guests.txt"
      continue
    fi
    # Mixed-release detection (e.g. os-release=new release but packages=old
    # release): a scanner would compare old-release versions against new-release
    # advisories and inflate counts. Flag the guest and skip the OS count.
    mixed=$(python3 - "$osr_f" "$dpkg_f" <<'PY'
import sys, re
osr, dpk = sys.argv[1], sys.argv[2]
cod = ""
try:
    for l in open(osr, encoding="utf-8", errors="replace"):
        if l.startswith("VERSION_CODENAME="):
            cod = l.split("=", 1)[1].strip().strip('"')
except OSError:
    pass
# pairs of adjacent Debian releases; extend for your fleet's releases
other = {"trixie": "bookworm|deb12", "bookworm": "trixie|deb13"}.get(cod)
if not other:
    print("OK"); sys.exit(0)
pat = re.compile(other)
tot = mixedv = 0
for l in open(dpk, encoding="utf-8", errors="replace"):
    if l.startswith("Version:"):
        tot += 1
        if pat.search(l):
            mixedv += 1
print("MIXED_RELEASE" if (tot > 50 and mixedv * 5 > tot) else "OK")
PY
) || mixed=OK
    if [ "$mixed" = "MIXED_RELEASE" ]; then
      log "  MIXED-RELEASE $gname (os-release vs package versions disagree) — skipping inflated OS vuln count"
      printf '%s\tos-release=%s\n' "$gname" "$(grep '^VERSION_CODENAME=' "$osr_f" 2>/dev/null | cut -d= -f2)" >> "$RAW/p3-mixed-release.txt"
      continue
    fi
    stub="$OUT/rootfs/$gname"
    mkdir -p "$stub/etc" "$stub/var/lib/dpkg"
    cp "$dpkg_f" "$stub/var/lib/dpkg/status"
    if [ -s "$osr_f" ]; then cp "$osr_f" "$stub/etc/os-release"; else printf 'ID=debian\nVERSION_ID="13"\n' > "$stub/etc/os-release"; fi
    # Trivy OS detection needs debian_version; Ubuntu needs lsb-release
    if grep -q '^ID=ubuntu' "$stub/etc/os-release" 2>/dev/null; then
      v=$(grep '^VERSION_ID=' "$stub/etc/os-release" | cut -d'"' -f2)
      pretty=$(grep '^PRETTY_NAME=' "$stub/etc/os-release" | cut -d'"' -f2)
      printf 'DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=%s\nDISTRIB_DESCRIPTION="%s"\n' "$v" "$pretty" > "$stub/etc/lsb-release"
    else
      v=$(grep '^DEBIAN_VERSION_FULL=' "$stub/etc/os-release" | cut -d= -f2 | tr -d '"')
      [ -n "$v" ] || v=$(grep '^VERSION_ID=' "$stub/etc/os-release" | cut -d= -f2 | tr -d '"')
    fi
    [ -n "$v" ] && { echo "$v" > "$stub/etc/debian_version"; mkdir -p "$stub/usr/lib"; echo "$v" > "$stub/usr/lib/debian_version"; }
    # A successful exit must also have produced a report in this run.
    result=$(mktemp "$RAW/guest.XXXXXXXX")
    if trivy rootfs --quiet --scanners vuln --format json -o "$result" "$stub" 2>>"$RAW/guest-scan.err" && [ -s "$result" ]; then
      mv "$result" "$RAW/p3-guest-$gname.json"
      printf '%s\n' "$gname" >> "$RAW/p3-current-guests.txt"
    else
      rm -f "$result"
      log "  SCAN FAILED $gname"
    fi
  done < "$OUT/guests.x01.tsv"
  rm -f "$OUT/guests.x01.tsv"
fi

# ---------- 4. KEV + EPSS enrichment + summary --------------------------------
if [ "$DRY" = 1 ]; then
  log "dry-run complete; planned images: $(wc -l < "$OUT/images.tsv"), package lists requested: $(wc -l < "$OUT/guests.tsv"), not supported $(wc -l < "$OUT/not-supported.jsonl")"
  exit 0
fi

KEV_URL="${KEV_URL:-https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json}"
curl -sL -o "$RAW/kev.json" "$KEV_URL" || log "KEV download failed (continuing without)"

python3 - "$RAW" "$OUT/summary.json" "$OUT" "$SCOPE" <<'PY'
import json, glob, os, sys, urllib.request, urllib.parse, time, collections
raw, out, outdir, scope = sys.argv[1:]
scan_guests = scope != "images"
sev = ["CRITICAL","HIGH","MEDIUM","LOW","UNKNOWN"]
SSHOLE = os.environ.get("SSHOLE_CVE", "CVE-2026-123158")  # musl-no-PAM sshd only
EPSS_URL = os.environ.get("EPSS_URL", "https://api.first.org/data/v1/epss")
# sshd applicability probes: line1 = musl link count, line2 = usepam state
probes = {}
for p in (glob.glob(os.path.join(raw, "p3-sshd-*.txt")) if scan_guests else ()):
    g = os.path.basename(p)[len("p3-sshd-"):-4]
    lines = [l.strip() for l in open(p, errors="replace") if l.strip()]
    probes[g] = lines
def sshole_na(guest):
    lines = probes.get(guest)
    if lines is None: return False
    if lines and lines[0] == "NO_SSHD": return True
    musl0 = len(lines) > 0 and lines[0] == "0"
    usepam_yes = len(lines) > 1 and "yes" in lines[1].lower()
    return musl0 or usepam_yes
skipped_guests = []
sp = os.path.join(raw, "p3-skipped-guests.txt")
# The guest pass starts a fresh list. An image-only run must not inherit it.
if scope != "images":
    with open(sp) as skipped:
        skipped_guests = [line.strip() for line in skipped]
missing = len(skipped_guests)
not_supported = []
required, written = set(), set()
if scan_guests:
    with open(os.path.join(outdir, "not-supported.jsonl")) as fh:
        not_supported = [json.loads(line) for line in fh]
    with open(os.path.join(outdir, "guests.tsv")) as fh:
        required = {line.split("\t")[2] for line in fh if line.strip()}
    with open(os.path.join(raw, "p3-current-guests.txt")) as fh:
        written = {line.strip() for line in fh}
n_planned = len(required) + len(not_supported)
mixed_guests = []
mp = os.path.join(raw, "p3-mixed-release.txt")
if scan_guests and os.path.exists(mp):
    mixed_guests = [l.split("\t")[0] for l in open(mp) if l.strip()]
node_kernels = {}
nk = os.path.join(outdir, "node-kernels.tsv")
if scan_guests and os.path.exists(nk):
    for l in open(nk):
        if "\t" in l:
            parts = l.rstrip("\n").split("\t")
            ip, run = parts[0], parts[1] if len(parts) > 1 else ""
            inst = parts[2].split(",") if len(parts) > 2 and parts[2] else ([run] if run else [])
            node_kernels[ip] = {"running": run, "installed": [i for i in inst if i]}
node_names = {}
gt = os.path.join(outdir, "guests.tsv")
if scan_guests and os.path.exists(gt):
    for l in open(gt):
        f = l.rstrip("\n").split("\t")
        if len(f) >= 4 and f[3]: node_names[f[3]] = f[0]
import re
def kver(s):
    d = re.findall(r"\d+", s or "")
    return tuple(int(x) for x in d[:4]) or (0,)
KERNEL_FIXED = os.environ.get("KERNEL_FIXED_VER", "7.0.14-29")
def kernel_status(v):
    if not v["running"] or v["running"] == "UNKNOWN": return "UNKNOWN"  # SSH failed
    fx = kver(KERNEL_FIXED)
    if kver(v["running"]) >= fx: return "PATCHED"
    if any(kver(i) >= fx for i in v["installed"]): return "PENDING-REBOOT"
    return "VULNERABLE"
def reboot_available(v):
    # General ongoing check, independent of the fixed-in campaign: the newest
    # installed kernel is newer than the running one.
    if not v["running"] or v["running"] == "UNKNOWN" or not v["installed"]: return None
    newest = max(v["installed"], key=kver)
    return newest if kver(v["running"]) < kver(newest) else None
# Only a complete OS package inventory can rule out a packaged sshd.
def no_server_package(results):
    inventories = [r.get("Packages") for r in results if r.get("Class") == "os-pkgs"]
    if not inventories:
        return False
    for packages in inventories:
        if not isinstance(packages, list) or not packages:
            return False
        for package in packages:
            name = package.get("Name") if isinstance(package, dict) else None
            if not isinstance(name, str) or not name.strip():
                return False
            name = name.strip().lower().split(":", 1)[0]
            # Some distributions ship the daemon in the unsplit openssh package.
            if name in ("openssh", "sshd") or name.startswith(("openssh-server", "openssh-sshd")):
                return False
    return True

# Select current guest results only. An older run may have used this directory.
attempted = required.difference(skipped_guests, mixed_guests)
guest_reports = {os.path.join(raw, f"p3-guest-{guest}.json"): guest
                 for guest in attempted & written}
scanned = set()
image_excluded = {}
assets, cve_assets, cve_rows = {}, collections.defaultdict(list), collections.defaultdict(list)
kernel_cves = collections.defaultdict(lambda: {"severities": set(), "assets": set()})
report_paths = sorted(glob.glob(os.path.join(raw,"p3-img-*.json")))
report_paths.extend(sorted(guest_reports))
for p in report_paths:
    try:
        with open(p) as stream:
            d = json.load(stream)
    except (OSError, ValueError):
        continue
    if p in guest_reports:
        results = d.get("Results") if isinstance(d, dict) else None
        if (not isinstance(results, list) or not all(isinstance(row, dict) for row in results)
                or not any(row.get("Class") == "os-pkgs" for row in results)):
            continue
        scanned.add(guest_reports[p])
    name = d.get("ArtifactName") or os.path.basename(p)
    if "/rootfs/" in name: name = name.split("/rootfs/")[-1]
    if os.path.basename(p).startswith("p3-img-"):
        image_excluded[name] = image_excluded.get(name, True) and no_server_package(d.get("Results") or [])
    cnt = collections.Counter()
    fixn = 0
    for r in d.get("Results", []):
        for v in r.get("Vulnerabilities") or []:
            # linux-libc-dev = kernel headers in guests, not a running kernel:
            # counted in the kernel-header section only, never in headline counts.
            if v.get("PkgName") == "linux-libc-dev":
                kc = kernel_cves[v["VulnerabilityID"]]
                kc["severities"].add(v.get("Severity","UNKNOWN"))
                kc["assets"].add(name)
                continue
            cnt[v.get("Severity","UNKNOWN")] += 1
            if v.get("FixedVersion"): fixn += 1
            cve_assets[v["VulnerabilityID"]].append(name)
            cve_rows[v["VulnerabilityID"]].append((name, v.get("PkgName"), v.get("Severity"), v.get("FixedVersion")))
    assets[name] = {"total": sum(cnt.values()), "fixable": fixn, "counts": {s: cnt.get(s,0) for s in sev}}
kev, kev_meta = {}, {}
kp = os.path.join(raw,"kev.json")
def _load_kev(p):
    # A catalog we can actually use: valid JSON with a non-empty vulnerabilities list.
    try:
        feed = json.load(open(p))
        if isinstance(feed.get("vulnerabilities"), list) and feed["vulnerabilities"]:
            return feed
    except Exception:
        pass
    return None
feed = _load_kev(kp) if os.path.exists(kp) else None
kev_status, kev_cached_date = ("fresh", None) if feed else ("unavailable", None)
if feed is None:
    # Fetch failed or produced garbage: fall back to the most recent cached
    # kev.json from an earlier scan dir, so one bad fetch can't blind the run.
    root = os.path.dirname(outdir.rstrip("/"))
    cands = []
    for p in glob.glob(os.path.join(root, "*", "raw", "kev.json")):
        d = os.path.basename(os.path.dirname(os.path.dirname(p)))
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", d) and d < time.strftime("%F"):
            cands.append((d, p))
    for d, p in sorted(cands, reverse=True):
        feed = _load_kev(p)
        if feed is not None:
            kev_status, kev_cached_date = "cached", d
            break
if feed is not None:
    kev = {v["cveID"]: v for v in feed["vulnerabilities"]}
    # Feed-level provenance; the old code looked up a "__meta__" key that
    # exists in neither the feed nor this cveID-keyed dict, so the summary's
    # kev_catalog section was always {}.
    kev_meta = {k: feed[k] for k in ("title", "catalogVersion", "dateReleased", "count") if k in feed}
# EPSS for HIGH/CRIT candidates, batches of 90
cand = sorted({c for c, rows in cve_rows.items() if any(r[2] in ("HIGH","CRITICAL") for r in rows)} | set(kev))
epss = {}
for i in range(0, len(cand), 90):
    data = urllib.parse.urlencode({"cve": ",".join(cand[i:i+90])}).encode()
    req = urllib.request.Request(EPSS_URL, data=data,
        headers={"Content-Type":"application/x-www-form-urlencoded","User-Agent":"Mozilla/5.0"})
    for a in range(3):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                for e in json.load(r).get("data", []):
                    epss[e["cve"]] = (float(e["epss"]), float(e.get("percentile") or 0))
            break
        except Exception:
            time.sleep(3)
    time.sleep(0.3)
focus = (set(kev) | {c for c,v in epss.items() if v[0] > 0.1}) & set(cve_rows)
# Applicability filter: drop guest rows where sshd is not musl-linked or uses
# PAM; if every row is n/a the CVE leaves top_findings entirely and is reported
# under not_applicable instead.
not_applicable = []
if SSHOLE in cve_rows:
    live, na, excluded_images = [], [], set()
    for r in cve_rows[SSHOLE]:
        if r[0] in image_excluded:
            if image_excluded[r[0]]:
                excluded_images.add(r[0])
            else:
                live.append(r)
        else:
            (na if sshole_na(r[0]) else live).append(r)
    if excluded_images:
        not_applicable.append({"cve": SSHOLE, "assets": sorted(excluded_images),
                               "reason": "no OpenSSH server package installed"})
    if na:
        not_applicable.append({"cve": SSHOLE, "assets": sorted({r[0] for r in na}),
            "reason": "sshd not musl-linked or UsePAM yes (this CVE affects musl-no-PAM sshd only)"})
    if live: cve_rows[SSHOLE] = live
    else:
        del cve_rows[SSHOLE]
        focus.discard(SSHOLE)
top = []
for cve in focus:
    rows = cve_rows.get(cve, [])
    if not rows: continue
    top.append({"cve": cve, "kev": cve in kev,
                "kev_name": kev[cve].get("vulnerabilityName") if cve in kev else None,
                "epss": epss.get(cve,(0,0))[0],
                "severities": sorted({r[2] for r in rows}),
                "packages": sorted({(r[1], r[3]) for r in rows})[:8],
                "assets": sorted(set(r[0] for r in rows))})
top.sort(key=lambda x: (not x["kev"], -x["epss"]))
host_kernels = {"fixed_kernel": KERNEL_FIXED,
                "nodes": [{"ip": ip, "node": node_names.get(ip, ip), "running": v["running"],
                           "installed": v["installed"], "status": kernel_status(v),
                           "reboot_available": reboot_available(v)}
                          for ip, v in sorted(node_kernels.items())],
                "note": "status compares the RUNNING kernel to the fixed-in version (per-campaign); "
                        "PENDING-REBOOT = fix installed but not booted; VULNERABLE = fix not installed; "
                        "UNKNOWN = node unreachable at scan time. reboot_available is the general "
                        "ongoing check: newest installed kernel newer than the running one."}
# KEV catalog section: status (fresh / cached+date / unavailable — an empty
# section must never be read as "no matches"), feed-level provenance, and the
# entries this run matched, each with an applicability verdict. Applicability
# probes exist only for the SSHOLE-class CVE; other KEV matches are unprobed
# (the scanner has no applicability data for them).
na_by_cve = collections.defaultdict(set)
for exclusion in not_applicable:
    na_by_cve[exclusion["cve"]].update(exclusion["assets"])
def kev_applicability(cve, rows):
    if cve != SSHOLE:
        return {"applicability": "unprobed", "applicable_assets": 0,
                "not_applicable_assets": 0, "unprobed_assets": len({r[0] for r in rows})}
    # A missing, empty or inconclusive probe is not a positive result.
    remaining = {r[0] for r in rows}
    def confirmed(asset):
        if asset in image_excluded:
            return False
        lines = probes.get(asset, [])
        return (len(lines) >= 2 and lines[0].isdecimal() and int(lines[0]) > 0
                and lines[1].lower().split() == ["usepam", "no"])
    applicable = {asset for asset in remaining if confirmed(asset)}
    na = na_by_cve.get(cve, set())
    unprobed = remaining - applicable
    status = "applicable" if applicable else ("unprobed" if unprobed else "not_applicable")
    return {"applicability": status, "applicable_assets": len(applicable),
            "not_applicable_assets": len(na), "unprobed_assets": len(unprobed)}
# Keep matches even when every asset was filtered out of top_findings.
kev_matched = sorted((focus | set(na_by_cve)) & set(kev))
kev_app = {c: kev_applicability(c, cve_rows.get(c, [])) for c in kev_matched}
kev_hit_count = sum(1 for c in kev_matched if kev_app[c]["applicability"] == "applicable")
kev_not_applicable_count = sum(1 for c in kev_matched if kev_app[c]["applicability"] == "not_applicable")
kev_unprobed_count = sum(1 for c in kev_matched if kev_app[c]["applicability"] == "unprobed")
kev_catalog = {"status": kev_status, "cached_date": kev_cached_date}
kev_catalog.update(kev_meta)
kev_catalog["matched"] = [
    dict({"cveID": c, "vulnerabilityName": kev[c].get("vulnerabilityName"),
          "dateAdded": kev[c].get("dateAdded"), "dueDate": kev[c].get("dueDate"),
          "knownRansomwareCampaignUse": kev[c].get("knownRansomwareCampaignUse")},
         **kev_app[c]) for c in kev_matched]
failed_scans = sorted(attempted - scanned)
if not scan_guests:
    package_status = "NOT_REQUESTED"
elif missing:
    package_status = "INCOMPLETE"
elif failed_scans:
    package_status = "FAILED"
else:
    package_status = "OK"
json.dump({"date": time.strftime("%F"), "assets": assets,
           "kev_catalog": kev_catalog, "top_findings": top[:50],
           "host_kernels": host_kernels,
           "kernel_header_findings": {"package": "linux-libc-dev",
               "distinct_cves": len(kernel_cves),
               "note": f"guest kernel-header packages: {len(kernel_cves)}, not host exposure",
               "cves": [{"cve": c, "severities": sorted(v["severities"]),
                         "reported_on_guests": sorted(v["assets"])}
                        for c, v in sorted(kernel_cves.items())]},
           "mixed_release_guests": mixed_guests,
           "scan_scope": scope,
           "guests_planned": n_planned,
           "guests_scanned": len(scanned),
           "guest_scan_failures": failed_scans,
           "guests_skipped": skipped_guests,
           "guests_missing_package_data": missing,
           "guests_not_supported": len(not_supported),
           "not_supported_guests": not_supported,
           "guest_package_status": package_status,
           "not_applicable": not_applicable,
           "kev_hit_count": kev_hit_count,
           "kev_not_applicable_count": kev_not_applicable_count,
           "kev_unprobed_count": kev_unprobed_count},
          open(out,"w"), indent=1)
print("summary written:", out, "| assets:", len(assets),
      "| KEV hits (applicable):", kev_hit_count, "| not-applicable:", kev_not_applicable_count,
      "| unprobed:", kev_unprobed_count, "| catalog:", kev_status + (f" cached {kev_cached_date}" if kev_cached_date else ""),
      "| nodes:", "; ".join(f"{node_names.get(ip,ip)}={kernel_status(v)}(running {v['running']})"
                            + (f" REBOOT-AVAILABLE(newest {reboot_available(v)})" if reboot_available(v) else "")
                            for ip, v in sorted(node_kernels.items())),
      "| guest kernel-header CVEs (not host exposure):", len(kernel_cves),
      "| mixed-release guests:", mixed_guests,
      "| planned guests:", n_planned, "| skipped guests:", skipped_guests,
      "| not-applicable:", [n["cve"] for n in not_applicable])
print(f"Guest packages ({package_status}): scanned {len(scanned)} | missing {missing} | not supported {len(not_supported)}"
      f" | mixed release {len(mixed_guests)} | scan failures {len(failed_scans)}")
# Keep the report, but do not signal a successful run to the caller or monitor.
if missing:
    unit = "guest" if n_planned == 1 else "guests"
    print(f"INCOMPLETE: missing package data for {missing} of {n_planned} planned {unit}")
    sys.exit(3)
if failed_scans:
    print("FAILED: no usable scan result for one or more package lists")
    sys.exit(4)
PY
log "done. outputs in $OUT"
