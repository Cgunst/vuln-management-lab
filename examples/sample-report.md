# Sample summary (synthetic)

`summary.json` in the shape the scanner emits, with invented data on an invented
fleet (example addressing `10.10.0.0/16`). Not real findings.

```json
{
 "date": "2026-12-15",
 "assets": {
  "guest-web01":  { "total": 412, "fixable": 180, "counts": {"CRITICAL": 2, "HIGH": 31, "MEDIUM": 96, "LOW": 283, "UNKNOWN": 0} },
  "guest-dns01":  { "total": 88,  "fixable": 40,  "counts": {"CRITICAL": 0, "HIGH": 4,  "MEDIUM": 12, "LOW": 72,  "UNKNOWN": 0} },
  "img/app@sha256:<64-hex>": { "total": 57, "fixable": 20, "counts": {"CRITICAL": 1, "HIGH": 6, "MEDIUM": 20, "LOW": 30, "UNKNOWN": 0} }
 },
 "kev_catalog": {},
 "top_findings": [
  {
   "cve": "CVE-2026-222222",
   "kev": true,
   "kev_name": "Example Compression Library Heap Overflow",
   "epss": 0.826,
   "severities": ["CRITICAL", "HIGH"],
   "packages": [["libexample1", "1.1.0-1ubuntu0.1"]],
   "assets": ["guest-web01", "guest-dns01"]
  },
  {
   "cve": "CVE-2025-333333",
   "kev": false,
   "kev_name": null,
   "epss": 0.995,
   "severities": ["HIGH"],
   "packages": [["openssh-server", "1:9.6p1-3ubuntu13.20"]],
   "assets": ["guest-web01"]
  }
 ],
 "host_kernels": {
  "fixed_kernel": "6.9.0-generic-x",
  "nodes": [
   { "ip": "10.10.0.11", "node": "node-a", "running": "6.9.0-generic-x", "installed": ["6.8.0-generic-a", "6.9.0-generic-x"], "status": "PATCHED", "reboot_available": null },
   { "ip": "10.10.0.12", "node": "node-b", "running": "6.8.0-generic-b", "installed": ["6.8.0-generic-b", "6.9.0-generic-x"], "status": "PENDING-REBOOT", "reboot_available": "6.9.0-generic-x" }
  ],
  "note": "status compares the RUNNING kernel to the fixed-in version (per-campaign); PENDING-REBOOT = fix installed but not booted; VULNERABLE = fix not installed; UNKNOWN = node unreachable at scan time. reboot_available is the general ongoing check: newest installed kernel newer than the running one."
 },
 "kernel_header_findings": {
  "package": "linux-libc-dev",
  "distinct_cves": 1,
  "note": "guest kernel-header packages: 1, not host exposure",
  "cves": [
   { "cve": "CVE-2026-555555", "severities": ["LOW"], "reported_on_guests": ["guest-web01", "guest-dns01"] }
  ]
 },
 "mixed_release_guests": [ "guest-nvr01" ],
 "guests_planned": 11,
 "guests_skipped": [],
 "not_applicable": [
  {
   "cve": "CVE-2026-123158",
   "assets": ["guest-web01", "guest-dns01", "guest-agent01"],
   "reason": "sshd not musl-linked or UsePAM yes (this CVE affects musl-no-PAM sshd only)"
  }
 ],
 "kev_hit_count": 3
}
```

Reading it: `top_findings` is KEV → EPSS → fix → exposure ranked **after** the
applicability filter; anything proven inapplicable lives in `not_applicable` with the
probe reason; container guests' kernel-header findings live only in
`kernel_header_findings` — a separate low-signal count, never the headline;
`mixed_release_guests` are deliberately absent from all counts — flagged, not counted;
`host_kernels` compares each node's RUNNING kernel against the campaign's fixed-in
version (PATCHED / PENDING-REBOOT / VULNERABLE / UNKNOWN) plus the general
reboot-available check; and `guests_planned` vs `guests_skipped` makes collection
coverage visible instead of silent. Asset keys are digest-pinned image references for
containers and guest ids for OS scans; `fixable` is the subset with a published fix.
