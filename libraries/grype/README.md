---
description: Uses the Grype CLI to scan container images for vulnerabilities.
---

# Grype

Uses the [Grype CLI](https://github.com/anchore/grype) to scan container images for vulnerabilities.

## Steps

| Step                      | Description                                                                                      |
|---------------------------|--------------------------------------------------------------------------------------------------|
| `container_image_scan()`  | Performs the Grype scan against your scaffold build image (legacy step).                          |
| `scan_container_image()`  | Enhanced scan with structured JSON reports, configurable thresholds, and false positive management. |

## Configuration

| Library Configuration  | Description                                                           | Type    | Default Value        | Options                                                   |
|------------------------|-----------------------------------------------------------------------|---------|----------------------|-----------------------------------------------------------|
| `grype_container`      | The container image to execute the scan within                        | String  | `grype:0.74.0`       |                                                           |
| `report_format`        | The output format of the generated report                             | String  | `json`               | `json`, `table`, `cyclonedx`, `template`                  |
| `fail_on_severity`     | The severity level threshold that will fail the pipeline              | String  | `high`               | `none`, `negligible`, `low`, `medium`, `high`, `critical` |
| `grype_config`         | A custom path to a grype configuration file                           | String  | `null`               |                                                           |
| `scan_sbom`            | Boolean to turn on SBOM scanning                                      | Boolean | `false`              | `true`, `false`                                           |
| `enable_ignore_list`   | Enable false positive filtering via `.grype-ignore.yaml`              | Boolean | `true`               | `true`, `false`                                           |
| `ignore_list_path`     | Path to the ignore list YAML file                                     | String  | `.grype-ignore.yaml` |                                                           |
| `critical_threshold`   | Maximum allowed Critical vulnerabilities before failing               | int     | `0`                  |                                                           |
| `high_threshold`       | Maximum allowed High vulnerabilities before failing                   | int     | `0`                  |                                                           |
| `medium_threshold`     | Maximum allowed Medium vulnerabilities before warning                 | int     | `10`                 |                                                           |
| `low_threshold`        | Maximum allowed Low vulnerabilities before warning                    | int     | `50`                 |                                                           |

``` groovy title='pipeline_config.groovy'
libraries {
  grype {
    grype_container = "grype:0.74.0"
    report_format = "json"
    fail_on_severity = "high"
    scan_sbom = true
    enable_ignore_list = true
    ignore_list_path = ".grype-ignore.yaml"
    critical_threshold = 0
    high_threshold = 0
    medium_threshold = 10
    low_threshold = 50
  }
}
```

## False Positive Management

The enhanced `scan_container_image()` step supports a `.grype-ignore.yaml` allowlist file that teams can maintain to suppress known false positives. Each entry requires:

| Field        | Description                                        | Required |
|--------------|----------------------------------------------------|----------|
| `cve_id`     | The CVE identifier to suppress (e.g., CVE-2023-1234) | Yes      |
| `reason`     | Justification for why this CVE is being suppressed | Yes      |
| `reviewer`   | Name or ID of the person who reviewed the CVE      | Yes      |
| `expiration` | ISO 8601 date when the suppression expires         | No       |

``` yaml title='.grype-ignore.yaml'
ignore:
  - cve_id: CVE-2023-44487
    reason: "HTTP/2 rapid reset - mitigated by WAF rule at load balancer"
    reviewer: "jane.doe"
    expiration: "2025-06-01"

  - cve_id: CVE-2023-39325
    reason: "Go net/http2 - application does not expose HTTP/2 endpoints"
    reviewer: "john.smith"
    expiration: "2025-03-15"
```

Entries missing required fields or past their expiration date are automatically skipped (with a warning logged).

## Structured Report Format

The `scan_container_image()` step produces a structured JSON report with the following schema:

```json
{
  "scanner": "grype",
  "image": "my-app",
  "scan_timestamp": "2025-01-15T10:30:00Z",
  "vulnerabilities": [
    {
      "id": "CVE-2023-44487",
      "severity": "High",
      "package": "golang.org/x/net",
      "version": "0.7.0",
      "type": "go-module",
      "locations": ["/app/go.sum"],
      "data_source": "https://nvd.nist.gov/vuln/detail/CVE-2023-44487",
      "description": "HTTP/2 rapid reset attack",
      "fix_versions": ["0.17.0"],
      "related_vulnerabilities": ["GHSA-qppj-fm5r-hxr3"]
    }
  ],
  "summary": {
    "total": 1,
    "severity_counts": {
      "Critical": 0,
      "High": 1,
      "Medium": 0,
      "Low": 0,
      "Negligible": 0
    }
  }
}
```

## Grype Configuration File

If `grype_config` isn't provided, the default locations for an application are `.grype.yaml`, `.grype/config.yaml`.

Read [the grype docs](https://github.com/anchore/grype#configuration) to learn more about the Grype configuration file.

## Dependencies

---

* This library requires that the `docker` library also be loaded and `build()` be invoked before `container_image_scan()` or `scan_container_image()`
* If `scan_sbom` is enabled, the `syft` library should generate an SBOM first via `generate_sbom()`
* If the default `grype_container` is replaced, it must be able to run docker containers (packages: docker-ce, docker-ce-cli and containerd.io).
