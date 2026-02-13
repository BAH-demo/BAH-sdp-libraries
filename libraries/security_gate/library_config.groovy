fields{
    optional{
        critical_threshold = int
        high_threshold = int
        medium_threshold = int
        low_threshold = int
        enable_diff_mode = Boolean
        baseline_report_path = String
        report_title = String
        project_name = String
        reviewers = ArrayList
        generate_body_of_evidence = Boolean
        fail_on_new_critical = Boolean
        fail_on_new_high = Boolean
        grype_report_pattern = String
        trivy_report_pattern = String
        trivy_iac_report_pattern = String
    }
}
