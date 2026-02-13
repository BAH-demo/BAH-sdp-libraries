fields{
    optional{
        trivy_container = String
        severity_levels = String
        fail_on_severity = ["none", "low", "medium", "high", "critical"]
        scan_type = ["image", "fs", "config"]
        output_format = ["json", "table", "sarif", "cyclonedx"]
        iac_scan_path = String
        enable_opa_policies = Boolean
        opa_policy_path = String
        ignore_unfixed = Boolean
        vuln_type = String
        skip_dirs = String
        skip_files = String
        trivy_config = String
        critical_threshold = int
        high_threshold = int
        medium_threshold = int
        low_threshold = int
    }
}
