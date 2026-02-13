---
description: End-to-end security scanning pipeline using Grype, Trivy, and Security Gate libraries.
---

# Security Scanning Pipeline

This guide demonstrates how to set up a comprehensive security scanning pipeline using the Grype, Trivy, and Security Gate SDP libraries.

## Overview

The security scanning pipeline automates vulnerability detection and change request evidence generation through three stages:

1. **Grype Scan** - Container image vulnerability scanning with SBOM support and false positive management
2. **Trivy Scan** - Container, filesystem, and IaC misconfiguration scanning with OPA policy support
3. **Security Gate** - Aggregation, Body of Evidence generation, baseline diffing, and go/no-go decisions

## Sample Jenkinsfile

``` groovy title='Jenkinsfile'
build()
generate_sbom()
scan_container_image()
container_image_scan()
filesystem_scan()
iac_scan()
evaluate()
```

## Pipeline Configuration

``` groovy title='pipeline_config.groovy'
libraries {
  docker
  sdp

  syft {
    sbom_format = ['json', 'cyclonedx-json']
  }

  grype {
    grype_container = "grype:0.74.0"
    scan_sbom = true
    enable_ignore_list = true
    ignore_list_path = ".grype-ignore.yaml"
    critical_threshold = 0
    high_threshold = 0
    medium_threshold = 10
    low_threshold = 50
  }

  trivy {
    trivy_container = "aquasec/trivy:0.50.0"
    severity_levels = "CRITICAL,HIGH,MEDIUM,LOW"
    ignore_unfixed = true
    enable_opa_policies = true
    opa_policy_path = ".trivy-policies"
    critical_threshold = 0
    high_threshold = 0
  }

  security_gate {
    critical_threshold = 0
    high_threshold = 0
    medium_threshold = 10
    low_threshold = 50
    enable_diff_mode = true
    baseline_report_path = "security-baseline.json"
    report_title = "Release Security Body of Evidence"
    project_name = "my-application"
    fail_on_new_critical = true
    fail_on_new_high = true
  }
}
```

## False Positive Management

Teams maintain a `.grype-ignore.yaml` file in their repository root to suppress known false positives:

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

Each entry requires:

- `cve_id` - The CVE identifier
- `reason` - Justification for suppression
- `reviewer` - Who approved the suppression
- `expiration` (optional) - When the suppression expires and must be re-evaluated

## OPA/Rego Custom Policies

Place custom Rego policies in `.trivy-policies/` to enforce organization-specific security requirements:

``` rego title='.trivy-policies/deny_privileged_containers.rego'
package user.terraform.deny_privileged

deny[msg] {
    input.resource_type == "aws_ecs_task_definition"
    container := input.config.container_definitions[_]
    container.privileged == true
    msg := sprintf("Privileged container not allowed: %s", [container.name])
}
```

## Pipeline Outputs

The pipeline produces the following artifacts:

| Artifact                              | Description                                                    |
|---------------------------------------|----------------------------------------------------------------|
| `*-grype-results.json`               | Raw Grype scan results                                         |
| `*-grype-structured-report.json`     | Structured Grype report with normalized schema                 |
| `*-trivy-results.json`               | Raw Trivy scan results                                         |
| `*-trivy-structured-report.json`     | Structured Trivy report with normalized schema                 |
| `trivy-iac-results.json`             | Raw Trivy IaC misconfiguration results                         |
| `trivy-iac-structured-report.json`   | Structured IaC report                                          |
| `security-gate-consolidated.json`    | Consolidated Body of Evidence report                           |
| `security-gate-summary.txt`          | Human-readable summary for review boards                       |
| `security-gate-diff.json`            | Diff report showing new/resolved vulnerabilities vs. baseline  |

## Change Request Automation

The Body of Evidence report (`security-gate-consolidated.json`) is designed to be attached directly to change requests as evidence of security due diligence. The human-readable summary (`security-gate-summary.txt`) provides a quick overview suitable for review board meetings.

The diff mode allows review boards to focus on **newly introduced** vulnerabilities rather than re-reviewing the entire inventory, significantly reducing the time required for CVE triage during change request reviews.
