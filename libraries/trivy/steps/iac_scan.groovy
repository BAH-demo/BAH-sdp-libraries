package libraries.trivy.steps

void call() {
    stage("Trivy: IaC Misconfiguration Scan") {
        String trivyContainer = config?.trivy_container ?: "aquasec/trivy:0.50.0"
        String severityLevels = config?.severity_levels ?: "CRITICAL,HIGH,MEDIUM,LOW"
        String iacScanPath = config?.iac_scan_path ?: "."
        Boolean enableOpaPolicies = config?.enable_opa_policies ?: false
        String opaPolicyPath = config?.opa_policy_path ?: ".trivy-policies"
        Boolean shouldFail = false

        inside_sdp_image(trivyContainer) {
            unstash "workspace"

            String rawResultsFile = "trivy-iac-results.json"
            String structuredReportFile = "trivy-iac-structured-report.json"
            String ARGS = "--format json --severity ${severityLevels} --scanners misconfig"

            if (config?.skip_dirs) {
                ARGS += " --skip-dirs ${config.skip_dirs}"
            }

            if (enableOpaPolicies && fileExists(opaPolicyPath)) {
                echo "Trivy: Loading OPA/Rego policies from ${opaPolicyPath}"
                ARGS += " --config-policy ${opaPolicyPath}"
            }

            try {
                echo "Trivy: Scanning IaC configurations at ${iacScanPath}"
                sh "trivy config ${ARGS} --output ${rawResultsFile} ${iacScanPath} || true"

                def parseScript = resource("parse-trivy-iac-results.sh")
                writeFile file: "parse-trivy-iac-results.sh", text: parseScript
                sh "chmod +x parse-trivy-iac-results.sh"
                sh "/bin/bash parse-trivy-iac-results.sh ${rawResultsFile} ${structuredReportFile}"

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
                Integer medCount = counts?.MEDIUM ?: counts?.Medium ?: 0

                echo "Trivy IaC Results: Critical=${critCount}, High=${highCount}, Medium=${medCount}"

                if (critCount > 0 || highCount > 0) {
                    shouldFail = true
                    echo "Trivy: IaC scan found Critical or High misconfigurations"
                }
            } catch (Exception err) {
                shouldFail = true
                echo "Trivy IaC scan failed: ${err}"
            } finally {
                archiveArtifacts artifacts: "${rawResultsFile}, ${structuredReportFile}", allowEmptyArchive: true
            }

            stash "workspace"

            if (shouldFail) {
                error "Trivy: IaC scan found misconfigurations exceeding thresholds"
            }
        }
    }
}
