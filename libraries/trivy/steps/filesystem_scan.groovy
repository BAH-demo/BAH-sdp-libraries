package libraries.trivy.steps

void call() {
    stage("Trivy: Filesystem Scan") {
        String trivyContainer = config?.trivy_container ?: "aquasec/trivy:0.50.0"
        String severityLevels = config?.severity_levels ?: "CRITICAL,HIGH,MEDIUM,LOW"
        String failOnSeverity = config?.fail_on_severity ?: "high"
        Boolean ignoreUnfixed = config?.ignore_unfixed ?: false
        String vulnType = config?.vuln_type ?: "os,library"
        Boolean shouldFail = false

        inside_sdp_image(trivyContainer) {
            unstash "workspace"

            String rawResultsFile = "trivy-filesystem-results.json"
            String structuredReportFile = "trivy-filesystem-structured-report.json"
            String ARGS = "--format json --severity ${severityLevels}"

            if (ignoreUnfixed) {
                ARGS += " --ignore-unfixed"
            }
            if (vulnType) {
                ARGS += " --vuln-type ${vulnType}"
            }
            if (config?.skip_dirs) {
                ARGS += " --skip-dirs ${config.skip_dirs}"
            }
            if (config?.skip_files) {
                ARGS += " --skip-files ${config.skip_files}"
            }

            try {
                echo "Trivy: Running filesystem scan on workspace"
                sh "trivy fs ${ARGS} --output ${rawResultsFile} . || true"

                def parseScript = resource("parse-trivy-results.sh")
                writeFile file: "parse-trivy-results.sh", text: parseScript
                sh "chmod +x parse-trivy-results.sh"
                sh "/bin/bash parse-trivy-results.sh ${rawResultsFile} ${structuredReportFile} filesystem trivy"

                def counts = readJSON(text: sh(script: """
                    cat ${structuredReportFile} | python3 -c "
import json, sys
data = json.load(sys.stdin)
counts = data.get('summary', {}).get('severity_counts', {})
print(json.dumps(counts))
"
                """, returnStdout: true).trim())

                Integer critCount = counts?.CRITICAL ?: counts?.Critical ?: 0
                Integer highCount = counts?.HIGH ?: counts?.High ?: 0

                echo "Trivy Filesystem Results: Critical=${critCount}, High=${highCount}"

                if (critCount > 0 || highCount > 0) {
                    shouldFail = true
                    echo "Trivy: Filesystem scan found Critical or High vulnerabilities"
                }
            } catch (Exception err) {
                shouldFail = true
                echo "Trivy filesystem scan failed: ${err}"
            } finally {
                archiveArtifacts artifacts: "${rawResultsFile}, ${structuredReportFile}", allowEmptyArchive: true
            }

            stash "workspace"

            if (shouldFail) {
                error "Trivy: Filesystem scan found vulnerabilities exceeding thresholds"
            }
        }
    }
}
