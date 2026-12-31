# Vulnerability management lab

The scanner produces a review queue for Linux guests and container images. The first decision is whether a finding applies to an asset. A high score alone does not justify a maintenance window.

**Start with the [synthetic report](examples/sample-report.md).** It shows why two catalog matches can mean zero confirmed exposures and still leave work to do. The report illustrates the format, not the status of a live fleet.

## Two scheduled runs

The scheduled scans on **December 19, 2026** and **December 26, 2026** both finished with `OK` even though package data was missing for some systems. The agent checked each result against its report. I check coverage separately because a completed job isn’t the same as full coverage.

## How to review a run

1. **Check coverage.** Compare planned guests with the skipped and mixed-release lists. Missing package data is a gap, not a clean scan. The scanner uses Trivy with image digests and guest `dpkg` inventories. An operating system without that package database needs a different assessment.
2. **Check the feed.** The Known Exploited Vulnerabilities (KEV) catalog records exploitation in the wild. If the feed is unavailable, an empty match list cannot rule out known exploitation. Check the date before relying on cached data.
3. **Read the ranking.** For high and critical findings, the scanner puts KEV matches first, then sorts each group by descending Exploit Prediction Scoring System (EPSS) score. It reports up to 50 entries in `top_findings`. A Common Vulnerabilities and Exposures (CVE) identifier can remain in the catalog results even when every affected asset was ruled out.
4. **Decide what needs action.** An unprobed match needs investigation. Verify applicability, exposure and fix availability before scheduling work. Check the running host kernel separately from guest header packages. A campaign version comparison does not establish the state of unrelated vulnerabilities.

## Scanner and configuration

- [Scanner](scanner/vuln_scan.sh): review inventory handling and output fields. Use `--dry-run` to preview planned targets before a scan. Limit the inventory to systems you are authorized to assess.
- [Configuration example](scanner/config.example.env): adapt locally. Keep credentials, inventory and per-asset results outside version control. Raw results can identify vulnerable software on individual systems.
- [MIT license](LICENSE). This is a lab tool, not a supported service.
