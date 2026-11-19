# Sample summary (synthetic)

`summary.json` in the shape the scanner emits, with invented data on an invented
fleet (example addressing `10.10.0.0/16`). Not real findings.

```json
{
  "date": "2026-11-18",
  "assets": {
    "guest-web01":  { "total": 412, "counts": {"CRITICAL": 2, "HIGH": 31, "MEDIUM": 96, "LOW": 283, "UNKNOWN": 0} },
    "guest-dns01":  { "total": 88,  "counts": {"CRITICAL": 0, "HIGH": 4,  "MEDIUM": 12, "LOW": 72,  "UNKNOWN": 0} },
    "img/app:1.4":  { "total": 57,  "counts": {"CRITICAL": 1, "HIGH": 6,  "MEDIUM": 20, "LOW": 30,  "UNKNOWN": 0} }
  },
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
  "host_kernel_exposure": {
    "node_running_kernels": { "10.10.0.11": "6.x-generic-a", "10.10.0.12": "6.x-generic-b" },
    "note": "linux-libc-dev in container guests is kernel headers; guests share the host kernels. Remediation: reboot nodes into the installed fixed kernel.",
    "cves": [
      { "cve": "CVE-2026-444444", "kev": true, "epss": 0.981,
        "severities": ["HIGH"], "reported_on_guests": ["guest-web01", "guest-dns01"] }
    ]
  },
  "mixed_release_guests": [ "guest-nvr01" ],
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
`host_kernel_exposure`; and `mixed_release_guests` are deliberately absent from all
counts — flagged, not counted.
