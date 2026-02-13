---
description: Aggregates security scan results and implements go/no-go decision logic for change request approval.
---

# Security Gate

Aggregates results from multiple security scanners (Grype, Trivy) and produces a consolidated "Body of Evidence" report suitable for cyber reviewer approval and change request review boards.

## Steps

| Step         | Description                                                                                          |
|--------------|------------------------------------------------------------------------------------------------------|
| `evaluate()` | Aggregates scan results, generates Body of Evidence, runs diff against baseline, and enforces gates. |

## Configuration

| Library Configuration       | Description                                                          | Type      | Default Value                         | Options         |
|-----------------------------|----------------------------------------------------------------------|-----------|---------------------------------------|-----------------|
| `critical_threshold`        | Maximum allowed Critical vulnerabilities before failing              | int       | `0`                                   |                 |
| `high_threshold`            | Maximum allowed High vulnerabilities before failing                  | int       | `0`                                   |                 |
| `medium_threshold`          | Maximum allowed Medium vulnerabilities before warning                | int       | `10`                                  |                 |
| `low_threshold`             | Maximum allowed Low vulnerabilities before warning                   | int       | `50`                                  |                 |
| `enable_diff_mode`          | Compare current scan vs. previous baseline to show only NEW vulns    | Boolean   | `false`                               | `true`, `false` |
| `baseline_report_path`      | Path to the previous baseline consolidated report                    | String    | `security-baseline.json`              |                 |
| `report_title`              | Title for the Body of Evidence report                                | String    | `Security Scan Body of Evidence`      |                 |
| `project_name`              | Project name shown in reports                                        | String    | `env.JOB_NAME`                        |                 |
| `generate_body_of_evidence` | Generate the full Body of Evidence JSON report                       | Boolean   | `true`                                | `true`, `false` |
| `fail_on_new_critical`      | Fail pipeline if any new Critical vulnerabilities appear vs baseline | Boolean   | `true`                                | `true`, `false` |
| `fail_on_new_high`          | Fail pipeline if any new High vulnerabilities appear vs baseline     | Boolean   | `true`                                | `true`, `false` |
| `grype_report_pattern`      | Glob pattern to find Grype structured reports                        | String    | `*-grype-structured-report.json`      |                 |
| `trivy_report_pattern`      | Glob pattern to find Trivy structured reports                        | String    | `*-trivy-structured-report.json`      |                 |
| `trivy_iac_report_pattern`  | Glob pattern to find Trivy IaC structured reports                    | String    | `trivy-iac-structured-report.json`    |                 |

``` groovy title='pipeline_config.groovy'
libraries {
  security_gate {
    critical_threshold = 0
    high_threshold = 0
    medium_threshold = 10
    low_threshold = 50
    enable_diff_mode = true
    baseline_report_path = "security-baseline.json"
    report_title = "Release 2.1 Security Body of Evidence"
    project_name = "my-application"
    fail_on_new_critical = true
    fail_on_new_high = true
  }
}
```

## Body of Evidence Report

The `evaluate()` step generates a consolidated JSON report aggregating findings from all scanners. This report is designed to be submitted to a change request review board as evidence of security due diligence.

```json
{
  "title": "Security Scan Body of Evidence",
  "project": "my-application",
  "generated_at": "2025-01-15T10:30:00Z",
  "pipeline_build": "42",
  "pipeline_url": "https://jenkins.example.com/job/my-app/42/",
  "scanner_results": [
    {
      "scanner": "grype",
      "target": "my-app",
      "total_findings": 5,
      "severity_counts": {"Critical": 0, "High": 2, "Medium": 2, "Low": 1}
    },
    {
      "scanner": "trivy",
      "target": "my-app",
      "total_findings": 4,
      "severity_counts": {"Critical": 0, "High": 1, "Medium": 2, "Low": 1}
    }
  ],
  "aggregate_summary": {
    "total_unique_findings": 7,
    "severity_counts": {"Critical": 0, "High": 2, "Medium": 3, "Low": 2},
    "scanners_used": ["grype", "trivy"]
  },
  "vulnerabilities": [],
  "approval": {
    "status": "PENDING_REVIEW",
    "reviewer": "",
    "reviewed_at": "",
    "notes": ""
  }
}
```

## Human-Readable Summary

The step also generates a plain-text summary designed for change request review boards:

```
========================================================================
  Security Scan Body of Evidence
========================================================================
  Project:      my-application
  Generated:    2025-01-15T10:30:00Z
  Build:        42
  Scanners:     grype, trivy
------------------------------------------------------------------------
  AGGREGATE VULNERABILITY SUMMARY
------------------------------------------------------------------------
  Total Unique Findings: 7
  Critical:  0
  High:      2
  Medium:    3
  Low:       2
------------------------------------------------------------------------
  RECOMMENDATION: NO-GO
  Action Required: Remediate Critical/High findings before deployment
========================================================================
```

## Diff Mode

When `enable_diff_mode` is set to `true`, the security gate compares the current scan results against a previous baseline report to highlight only **new** vulnerabilities introduced since the last scan.

The diff report includes:
- **New vulnerabilities**: Findings present in the current scan but not in the baseline
- **Resolved vulnerabilities**: Findings present in the baseline but no longer detected
- **Persisting vulnerabilities**: Findings present in both scans

This is useful for change request reviews where the board only needs to evaluate newly introduced risk rather than re-reviewing the entire vulnerability inventory.

## Go/No-Go Decision Logic

The security gate implements configurable decision logic:

1. **FAIL** if Critical count exceeds `critical_threshold`
2. **FAIL** if High count exceeds `high_threshold`
3. **WARN** if Medium count exceeds `medium_threshold`
4. **WARN** if Low count exceeds `low_threshold`
5. **FAIL** (diff mode) if any new Critical vulnerabilities appear and `fail_on_new_critical` is `true`
6. **FAIL** (diff mode) if any new High vulnerabilities appear and `fail_on_new_high` is `true`

## Dependencies

---

* This library should be invoked after Grype and/or Trivy scans have completed
* Structured report JSON files must be present in the workspace (produced by Grype `scan_container_image()` and Trivy steps)
* Base SDP library
