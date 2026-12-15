# Vulnerability management lab

A working vulnerability-management loop for a small mixed Linux fleet (LXC containers,
KVM VMs, Docker containers), plus the scanner that implements it. This is a write-up of
how the process works, what it got wrong on the first real run, and what I changed
because of it. The asset names and addresses from the real lab are replaced with
examples; the numbers and the mistakes are real.

## Goal

Not "how many CVEs do we have" — any scanner can print a scary number. The goal is a
**ranked, verified, actionable fix list**: for each finding, is it real *on this host*,
how exposed is it, is a fix available, and what single action closes the most real
risk.

## Method

- **Container images:** scanned by digest with Trivy, from an inventory file, so the
  scan matches exactly what's running — not whatever tag `latest` points to today.
- **Guest OS packages:** dpkg status collected **read-only** over SSH (via the
  hypervisor nodes for LXC), reconstructed as a stub rootfs, scanned with Trivy.
  No agents, no writes to guests.
- **Enrichment:** every HIGH/CRIT CVE checked against the **CISA KEV** catalog
  (known actively exploited) and **EPSS** (exploit probability), plus fix availability
  from the scan data.
- **Exposure:** firewall state read from the API (port forwards on WAN = 0 in this
  lab; remote access rides a VPN/tailnet), listener binds from service docs.
  A KEV hit on a host with zero external exposure ranks differently than one behind a
  published port.
- **Ranking:** KEV → EPSS → fix available → exposure. Output is one summary JSON plus
  raw per-asset scans kept outside the repos.

First full run: 10 container images + 10 apt guests, 22 unique KEV-listed CVEs, EPSS
scores for ~3,700 HIGH/CRIT candidates.

## The lesson that shaped everything: #1 was wrong

The automated ranking put a KEV-listed OpenSSH CVE (CVE-2026-123158) at **#1 — eight
guests affected, "sshd listening everywhere"**. It wasn't applicable to a single one of
them.

The advisory details matter: that CVE class only affects sshd linked against **musl
libc without PAM** — practically, Alpine-style images. Every affected-by-the-scanner
guest was glibc Debian or Ubuntu with `UsePAM yes`. One probe per guest proved it
(`ldd $(command -v sshd) | grep -c musl` → 0, PAM enabled → yes), and the Alpine-based
container images didn't even ship an sshd daemon. Finding #1 evaporated on an afternoon
of verification.

Three more artifacts fell in the same review:

- **Kernel CVEs inside LXC guests** were host-kernel exposure: `linux-libc-dev` is a
  headers package, and all containers share the hypervisor kernels. Same CVE, counted
  once per guest, "remediated" by rebooting nodes into an installed kernel — not by
  anything inside guests.
- One guest reported **21,846 findings** because a half-finished Debian release upgrade
  left os-release on the new release while packages stayed on the old one. The scanner
  compared old-release versions to new-release advisories. The count was an order of
  magnitude (or several) of fiction; the real finding was the mixed-release state.
- A "**vulnerable** to an OpenSSH CVE since 2024" claim was a **stale apt database**
  false positive — the installed package was already above the fixed version.

Review is not optional in this pipeline; scanners report *package version states*, and
applicability is a separate, verified judgment.

## What the process actually fixed

The KEV-listed **Brotli CVE-2026-111497** (EPSS 0.826, fix available) was patched on
all 7 patched guests in one change window — snapshot → `apt-get upgrade` per guest →
verify fixed version + services active. Held-back packages were noted, not forced.
The rest of the verified-real tail resolved into three follow-ups. pve-main was
rebooted into the patched kernel; pve-mini followed in a later maintenance window —
the latest scan reports both nodes PATCHED against the campaign's fixed-in kernel.
The rebuild of one stale guest is still pending a rebuild-path decision.

## How the scanner changed afterwards

The corrections became code, not notes (see [`scanner/vuln_scan.sh`](scanner/vuln_scan.sh)):

- **Applicability filter:** probes sshd (musl links, `UsePAM`) and reports the CVE as
  *not applicable* per host instead of ranking it; all rows n/a → the CVE leaves the
  top list entirely.
- **Mixed-release detection:** when a majority of package version strings disagree
  with os-release, the guest is flagged and *skipped* — no inflated count is produced.
- **Host-kernel status checks kernels, not headers:** the first version counted
  guest `linux-libc-dev` findings — package-DB state that says nothing about what
  the nodes are actually running. The scanner now reads each hypervisor node's
  running kernel plus installed kernels (read-only SSH) and classifies every node
  PATCHED / PENDING-REBOOT / VULNERABLE against a configurable fixed-in version
  (UNKNOWN when a node is unreachable at scan time). That fixed-in comparison is
  per-campaign; the scanner also flags REBOOT-AVAILABLE whenever the running
  kernel is older than the newest installed one — the general, ongoing check;
  guest kernel-header packages are still reported, but as a separate low-signal
  count excluded from the headline numbers.
- **One bad inventory row can't kill the run:** a scheduled run died when one guest
  row omitted its parent-node IP (a `KeyError` mid-scan). The guest-list builder now
  falls back to the inventory's host table for node IPs, re-splits the TSV on a
  non-whitespace delimiter so empty fields can't shift columns, and reports guests
  that still can't be collected in `guests_skipped` instead of silently dropping them.
- **Dead-man switch:** when a ping URL is configured, each complete run pings an
  external health-check service at start and at finish — a non-zero exit pings a fail
  variant — so a crashed or hung run alerts instead of silently not running. Preview
  and partial-scope runs never ping, so they can't clear the alarm.
- Raw scan JSON goes to a dated directory **outside every repo** (scan output maps
  every vulnerable package version in the fleet; that shouldn't live in git).

<!-- TODO(portfolio): the scan now runs as a scheduled weekly job. After TWO
     successful scheduled runs, add a line to the Method or scanner section, e.g.
     "The loop runs unattended on a weekly schedule." Do NOT add it before then. -->

## Limits (stated honestly)

- Image checks use package inventories and cannot detect an `sshd` binary installed outside the package manager.
- Applicability probing is only as broad as the probes I've written — musl/PAM was
  one CVE class I checked *because a human asked "is this actually applicable?"*.
- Hosts outside the apt/dpkg world (appliance VMs, cameras, network gear with gated
  credentials) weren't scannable this way; they're listed as unscanned **with reasons**
  rather than silently missing. The Talos control-plane VMs (300–302) are the same
  case: an immutable OS with no package database has nothing for a dpkg-based
  guest scan to read.
- A scan is a snapshot; stale package lists still poison results upstream of any
  enrichment. The scanner reports what package management believes.
- Exposure assessment assumes the firewall state I read at scan time is the state
  later that week.

## Layout

```
scanner/vuln_scan.sh        POSIX sh, runs from one central host; read-only everywhere else
scanner/config.example.env  copy to config.env and adjust
examples/sample-report.md   synthetic summary in the shape the scanner emits
```

MIT licensed. Not hardened, not supported — it's my operations tool, published because
the corrections baked into it are the interesting part.
