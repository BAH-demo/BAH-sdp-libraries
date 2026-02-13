package libraries.security_gate.steps

void call() {
    stage("Security Gate: Evaluate") {
        Integer criticalThreshold = config?.critical_threshold ?: 0
        Integer highThreshold = config?.high_threshold ?: 0
        Integer mediumThreshold = config?.medium_threshold ?: 10
        Integer lowThreshold = config?.low_threshold ?: 50
        Boolean enableDiffMode = config?.enable_diff_mode ?: false
        String baselineReportPath = config?.baseline_report_path ?: "security-baseline.json"
        String reportTitle = config?.report_title ?: "Security Scan Body of Evidence"
        String projectName = config?.project_name ?: env.JOB_NAME ?: "Unknown Project"
        Boolean generateBoe = config?.generate_body_of_evidence ?: true
        Boolean failOnNewCritical = config?.fail_on_new_critical ?: true
        Boolean failOnNewHigh = config?.fail_on_new_high ?: true
        String grypePattern = config?.grype_report_pattern ?: "*-grype-structured-report.json"
        String trivyPattern = config?.trivy_report_pattern ?: "*-trivy-structured-report.json"
        String trivyIacPattern = config?.trivy_iac_report_pattern ?: "trivy-iac-structured-report.json"
        Boolean shouldFail = false

        unstash "workspace"

        def grypeReports = findFiles(glob: grypePattern)
        def trivyReports = findFiles(glob: trivyPattern)
        def trivyIacReports = findFiles(glob: trivyIacPattern)

        echo "Security Gate: Found ${grypeReports.size()} Grype report(s), ${trivyReports.size()} Trivy report(s), ${trivyIacReports.size()} Trivy IaC report(s)"

        def boeScript = resource("generate-body-of-evidence.sh")
        writeFile file: "generate-body-of-evidence.sh", text: boeScript
        sh "chmod +x generate-body-of-evidence.sh"

        def summaryScript = resource("generate-summary.sh")
        writeFile file: "generate-summary.sh", text: summaryScript
        sh "chmod +x generate-summary.sh"

        String allReports = ""
        (grypeReports + trivyReports + trivyIacReports).each { report ->
            allReports += "${report} "
        }

        if (allReports.trim().isEmpty()) {
            echo "Security Gate: No scan reports found. Skipping evaluation."
            return
        }

        String consolidatedReport = "security-gate-consolidated.json"
        String boeReport = "body-of-evidence.json"
        String summaryFile = "security-gate-summary.txt"
        String diffReport = "security-gate-diff.json"

        try {
            sh "/bin/bash generate-body-of-evidence.sh '${allReports.trim()}' '${consolidatedReport}' '${projectName}' '${reportTitle}'"

            sh "/bin/bash generate-summary.sh '${consolidatedReport}' '${summaryFile}'"

            echo sh(script: "cat ${summaryFile}", returnStdout: true).trim()

            if (enableDiffMode && fileExists(baselineReportPath)) {
                echo "Security Gate: Running diff against baseline ${baselineReportPath}"
                def diffScript = resource("diff-baseline.sh")
                writeFile file: "diff-baseline.sh", text: diffScript
                sh "chmod +x diff-baseline.sh"
                sh "/bin/bash diff-baseline.sh '${consolidatedReport}' '${baselineReportPath}' '${diffReport}'"

                def diffCounts = readJSON(text: sh(script: """
                    cat ${diffReport} | python3 -c "
import json, sys
data = json.load(sys.stdin)
counts = data.get('new_vulnerability_counts', {})
print(json.dumps(counts))
"
                """, returnStdout: true).trim())

                Integer newCritical = diffCounts?.Critical ?: 0
                Integer newHigh = diffCounts?.High ?: 0

                echo "Security Gate Diff: New Critical=${newCritical}, New High=${newHigh}"

                if (failOnNewCritical && newCritical > 0) {
                    shouldFail = true
                    echo "Security Gate: ${newCritical} new Critical vulnerabilities detected since baseline"
                }
                if (failOnNewHigh && newHigh > 0) {
                    shouldFail = true
                    echo "Security Gate: ${newHigh} new High vulnerabilities detected since baseline"
                }

                archiveArtifacts artifacts: diffReport, allowEmptyArchive: true
            }

            def totalCounts = readJSON(text: sh(script: """
                cat ${consolidatedReport} | python3 -c "
import json, sys
data = json.load(sys.stdin)
counts = data.get('aggregate_summary', {}).get('severity_counts', {})
print(json.dumps(counts))
"
            """, returnStdout: true).trim())

            Integer totalCritical = totalCounts?.Critical ?: 0
            Integer totalHigh = totalCounts?.High ?: 0
            Integer totalMedium = totalCounts?.Medium ?: 0
            Integer totalLow = totalCounts?.Low ?: 0

            if (totalCritical > criticalThreshold) {
                shouldFail = true
                echo "Security Gate: Critical count (${totalCritical}) exceeds threshold (${criticalThreshold})"
            }
            if (totalHigh > highThreshold) {
                shouldFail = true
                echo "Security Gate: High count (${totalHigh}) exceeds threshold (${highThreshold})"
            }
            if (totalMedium > mediumThreshold) {
                echo "WARNING: Medium count (${totalMedium}) exceeds threshold (${mediumThreshold})"
            }
            if (totalLow > lowThreshold) {
                echo "WARNING: Low count (${totalLow}) exceeds threshold (${lowThreshold})"
            }

        } catch (Exception err) {
            shouldFail = true
            echo "Security Gate evaluation failed: ${err}"
        } finally {
            archiveArtifacts artifacts: "${consolidatedReport}, ${summaryFile}", allowEmptyArchive: true
        }

        stash "workspace"

        if (shouldFail) {
            error "Security Gate: Pipeline failed due to vulnerability thresholds being exceeded"
        }

        echo "Security Gate: All checks passed"
    }
}
