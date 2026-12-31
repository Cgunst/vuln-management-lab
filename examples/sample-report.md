# Sample summary (synthetic)

`summary.json` in the shape the scanner emits, with invented data on an invented
fleet. The catalog, vulnerability identifiers and findings are illustrative.
The addresses use a documentation range. The image digest is a placeholder, not a pullable reference.

Start with `kev_catalog.matched`, then compare it with `top_findings`. The [review guide](../README.md) explains how to prioritize the remaining work.

```json
{
 "date": "2026-12-15",
 "assets": {
  "guest-web01":  { "total": 412, "fixable": 180, "counts": {"CRITICAL": 2, "HIGH": 31, "MEDIUM": 96, "LOW": 283, "UNKNOWN": 0} },
  "guest-dns01":  { "total": 88,  "fixable": 40,  "counts": {"CRITICAL": 0, "HIGH": 4,  "MEDIUM": 12, "LOW": 72,  "UNKNOWN": 0} },
  "img/app@sha256:<64-hex>": { "total": 57, "fixable": 20, "counts": {"CRITICAL": 1, "HIGH": 6, "MEDIUM": 20, "LOW": 30, "UNKNOWN": 0} }
 },
 "kev_catalog": {
  "status": "fresh",
  "cached_date": null,
  "title": "Example Known Exploited Vulnerabilities Catalog",
  "catalogVersion": "2026.12.14",
  "dateReleased": "2026-12-14T12:00:00Z",
  "count": 42,
  "matched": [
   {
    "cveID": "CVE-2026-111111",
    "vulnerabilityName": "Example SSH Server Authentication Error",
    "dateAdded": "2026-12-01",
    "dueDate": "2026-12-22",
    "knownRansomwareCampaignUse": "Unknown",
    "applicability": "not_applicable",
    "applicable_assets": 0,
    "not_applicable_assets": 3,
    "unprobed_assets": 0
   },
   {
    "cveID": "CVE-2026-222222",
    "vulnerabilityName": "Example Compression Library Heap Overflow",
    "dateAdded": "2026-12-03",
    "dueDate": "2026-12-24",
    "knownRansomwareCampaignUse": "Known",
    "applicability": "unprobed",
    "applicable_assets": 0,
    "not_applicable_assets": 0,
    "unprobed_assets": 2
   }
  ]
 },
 "top_findings": [
  {
   "cve": "CVE-2026-222222",
   "kev": true,
   "kev_name": "Example Compression Library Heap Overflow",
   "epss": 0.826,
   "severities": ["CRITICAL", "HIGH"],
   "packages": [["libexample1", "1.1.0-1ubuntu0.1"]],
   "assets": ["guest-dns01", "guest-web01"]
  },
  {
   "cve": "CVE-2025-333333",
   "kev": false,
   "kev_name": null,
   "epss": 0.995,
   "severities": ["HIGH"],
   "packages": [["example-utils", "2.4.1-1"]],
   "assets": ["guest-web01"]
  }
 ],
 "host_kernels": {
  "fixed_kernel": "6.9.0-generic-x",
  "nodes": [
   { "ip": "192.0.2.11", "node": "node-a", "running": "6.9.0-generic-x", "installed": ["6.8.0-generic-a", "6.9.0-generic-x"], "status": "PATCHED", "reboot_available": null },
   { "ip": "192.0.2.12", "node": "node-b", "running": "6.8.0-generic-b", "installed": ["6.8.0-generic-b", "6.9.0-generic-x"], "status": "PENDING-REBOOT", "reboot_available": "6.9.0-generic-x" }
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
 "mixed_release_guests": [ "guest-example03" ],
 "scan_scope": "all",
 "guest_package_status": "INCOMPLETE",
 "guests_planned": 5,
 "guests_scanned": 2,
 "guests_missing_package_data": 1,
 "guests_skipped": ["sample-missing"],
 "guests_not_supported": 1,
 "not_supported_guests": [
   {"id": "sample-appliance", "reason": "This image has no Debian package database."}
 ],
 "guest_scan_failures": [],
 "not_applicable": [
  {
   "cve": "CVE-2026-111111",
   "assets": ["img/app@sha256:<64-hex>"],
   "reason": "no OpenSSH server package installed"
  },
  {
   "cve": "CVE-2026-111111",
   "assets": ["guest-dns01", "guest-web01"],
   "reason": "sshd not musl-linked or UsePAM yes (this CVE affects musl-no-PAM sshd only)"
  }
 ],
 "kev_hit_count": 0,
 "kev_not_applicable_count": 1,
 "kev_unprobed_count": 1
}
```

## How I count guest coverage

`scanned 2 | missing 1 | not supported 1 | mixed release 1 | scan failures 0`

Two guests produced package scan reports. One required list was missing, so
the scanner saved the report, printed `INCOMPLETE` and returned exit status 3.
The appliance cannot provide a Debian package list. The fifth guest supplied
a list, but its packages and operating system disagreed about the release.
Neither counts as scanned. Container images do not enter these counts.

I expect a package list unless I add this field to **that guest's inventory
record**. The scanner requires a reason and skips collection for that guest.

```json
{
  "package_scan": {
    "status": "not_supported",
    "reason": "This image has no Debian package database."
  }
}
```

An operating system name or a failed read never creates an exception. A
missing, blank or invalid reason is an inventory error. A failed or empty read
on a required guest counts as missing. `guests_skipped` lists only those gaps.
The report always shows the not supported count, even when it is zero.

If the scanner gets a list but cannot produce a usable package scan report,
it records a scan failure. With no missing lists, that is `FAILED` (exit 4),
not `INCOMPLETE`. An image-only run reports `NOT_REQUESTED` for guest coverage.
`OK` means no required list was missing and no guest scan failed. It does not
mean every guest was assessed or that every package was present in the lists.

## Reading the report

The fresh catalog contains 42 entries. Two matched this fleet, but neither is a
confirmed exposure. The example SSH issue was ruled out on both guests and on
the image, so it stays in `kev_catalog.matched` but drops out of `top_findings`.
The compression library issue still needs investigation on both guests.

- The three `kev_*_count` fields count distinct vulnerabilities, not assets.
  Any applicable asset makes a match `applicable` (`kev_hit_count`). Otherwise,
  any unprobed asset makes it `unprobed`. Only a match ruled out on every
  affected asset is `not_applicable`.
- `status` describes the feed, not exposure. A `cached` feed includes its
  source date in `cached_date`. An `unavailable` feed cannot establish zero matches.
- `top_findings` puts catalog matches first, then sorts by descending Exploit Prediction Scoring System (EPSS) score
  within each group. `not_applicable` groups exclusions by reason.
- `host_kernels` compares running kernels with the fixed version. A newer
  installed kernel may still need a reboot. Guest kernel headers are counted
  separately in `kernel_header_findings`; they do not establish host exposure.
- `guests_planned` includes every guest in scope, including explicit exceptions.
  `mixed_release_guests` lists guests held out of the asset totals for review.
  `fixable` counts findings with a published fix.
