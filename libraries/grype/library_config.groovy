fields{
    optional{
        grype_container = String
        report_format = ["json", "table", "cyclonedx", "template"]
        fail_on_severity = ["none", "negligible", "low", "medium", "high", "critical"]
        grype_config = String
        scan_sbom = Boolean
        enable_ignore_list = Boolean
        ignore_list_path = String
        critical_threshold = int
        high_threshold = int
        medium_threshold = int
        low_threshold = int
    }
}
