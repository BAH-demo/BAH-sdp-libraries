---
description: Uses the Trivy scanner for container image, filesystem, and IaC misconfiguration scanning.
---

# Trivy

Uses [Trivy](https://github.com/aquasecurity/trivy) to perform comprehensive security scanning including container image vulnerabilities, filesystem dependency scanning, and Infrastructure-as-Code (IaC) misconfiguration detection.

## Steps

| Step                      | Description                                                                          |
|---------------------------|--------------------------------------------------------------------------------------|
| `container_image_scan()`  | Scans container images for OS and library vulnerabilities using Trivy.                |
| `filesystem_scan()`       | Scans the project filesystem for dependency vulnerabilities.                          |
| `iac_scan()`              | Scans IaC files (Terraform, CloudFormation, etc.) for misconfigurations.              |

## Configuration

| Library Configuration   | Description                                                           | Type    | Default Value          | Options                                     |
|-------------------------|-----------------------------------------------------------------------|---------|------------------------|---------------------------------------------|
| `trivy_container`       | The container image containing the Trivy executable                   | String  | `aquasec/trivy:0.50.0` |                                             |
| `severity_levels`       | Comma-separated severity levels to report                             | String  | `CRITICAL,HIGH,MEDIUM,LOW` |                                         |
| `fail_on_severity`      | The severity level threshold that will fail the pipeline              | String  | `high`                 | `none`, `low`, `medium`, `high`, `critical` |
| `scan_type`             | Type of scan to perform                                               | String  | `image`                | `image`, `fs`, `config`                     |
| `output_format`         | Output format for the raw Trivy report                                | String  | `json`                 | `json`, `table`, `sarif`, `cyclonedx`       |
| `iac_scan_path`         | Path to scan for IaC misconfigurations                                | String  | `.`                    |                                             |
| `enable_opa_policies`   | Enable custom OPA/Rego policy evaluation                              | Boolean | `false`                | `true`, `false`                             |
| `opa_policy_path`       | Path to the directory containing OPA/Rego policy files                | String  | `.trivy-policies`      |                                             |
| `ignore_unfixed`        | Skip vulnerabilities without a published fix                          | Boolean | `false`                | `true`, `false`                             |
| `vuln_type`             | Types of vulnerabilities to scan for                                  | String  | `os,library`           |                                             |
| `skip_dirs`             | Comma-separated directories to skip during scanning                   | String  | `null`                 |                                             |
| `skip_files`            | Comma-separated files to skip during scanning                         | String  | `null`                 |                                             |
| `trivy_config`          | Path to a custom Trivy configuration file                             | String  | `null`                 |                                             |
| `critical_threshold`    | Maximum allowed Critical vulnerabilities before failing               | int     | `0`                    |                                             |
| `high_threshold`        | Maximum allowed High vulnerabilities before failing                   | int     | `0`                    |                                             |
| `medium_threshold`      | Maximum allowed Medium vulnerabilities before warning                 | int     | `10`                   |                                             |
| `low_threshold`         | Maximum allowed Low vulnerabilities before warning                    | int     | `50`                   |                                             |

``` groovy title='pipeline_config.groovy'
libraries {
  trivy {
    trivy_container = "aquasec/trivy:0.50.0"
    severity_levels = "CRITICAL,HIGH,MEDIUM,LOW"
    fail_on_severity = "high"
    ignore_unfixed = true
    vuln_type = "os,library"
    enable_opa_policies = true
    opa_policy_path = ".trivy-policies"
    critical_threshold = 0
    high_threshold = 0
  }
}
```

## IaC Scanning

The `iac_scan()` step detects misconfigurations in Infrastructure-as-Code files including:

* **Terraform** (`.tf`, `.tfvars`)
* **CloudFormation** (JSON/YAML templates)
* **Kubernetes** manifests
* **Dockerfile** best practices
* **Helm** charts

``` groovy title='Jenkinsfile'
iac_scan()
```

## OPA/Rego Policy-as-Code

Trivy supports custom policies written in [OPA Rego](https://www.openpolicyagent.org/docs/latest/policy-language/). Place your `.rego` files in the configured `opa_policy_path` directory.

Example policy structure:
```
.trivy-policies/
  deny_privileged_containers.rego
  require_resource_limits.rego
  enforce_image_tags.rego
```

Example Rego policy:

``` rego title='.trivy-policies/deny_privileged_containers.rego'
package user.terraform.deny_privileged

deny[msg] {
    input.resource_type == "aws_ecs_task_definition"
    container := input.config.container_definitions[_]
    container.privileged == true
    msg := sprintf("Privileged container not allowed: %s", [container.name])
}
```

## Structured Report Format

All Trivy steps produce structured JSON reports in the same format as the Grype library for unified downstream processing:

```json
{
  "scanner": "trivy",
  "image": "my-app",
  "scan_timestamp": "2025-01-15T10:30:00Z",
  "vulnerabilities": [
    {
      "id": "CVE-2023-44487",
      "severity": "High",
      "package": "golang.org/x/net",
      "version": "0.7.0",
      "type": "go-module",
      "locations": ["go.sum"],
      "data_source": "https://nvd.nist.gov/vuln/detail/CVE-2023-44487",
      "description": "HTTP/2 rapid reset attack",
      "fix_versions": ["0.17.0"],
      "related_vulnerabilities": []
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

## Dependencies

---

* This library requires that the `docker` library also be loaded for `container_image_scan()`
* The `filesystem_scan()` and `iac_scan()` steps can run independently of Docker
* Base SDP library
