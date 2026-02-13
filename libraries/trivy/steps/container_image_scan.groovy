package libraries.trivy.steps

void call() {
    stage("Trivy: Container Image Scan") {
        String trivyContainer = config?.trivy_container ?: "aquasec/trivy:0.50.0"
        String severityLevels = config?.severity_levels ?: "CRITICAL,HIGH,MEDIUM,LOW"
        String failOnSeverity = config?.fail_on_severity ?: "high"
        Boolean ignoreUnfixed = config?.ignore_unfixed ?: false
        String vulnType = config?.vuln_type ?: "os,library"
        String trivyConfig = config?.trivy_config
        Integer criticalThreshold = config?.critical_threshold ?: 0
        Integer highThreshold = config?.high_threshold ?: 0
        Integer mediumThreshold = config?.medium_threshold ?: 10
        Integer lowThreshold = config?.low_threshold ?: 50
        Boolean shouldFail = false

        inside_sdp_image(trivyContainer) {
            login_to_registry {
                unstash "workspace"

                def images = get_images_to_build()
                images.each { img ->
                    String imageName = img.repo.contains("/") ? img.repo.split("/").last() : img.repo
                    String rawResultsFile = "${imageName}-trivy-results.json"
                    String structuredReportFile = "${imageName}-trivy-structured-report.json"
                    String ARGS = "--format json --severity ${severityLevels}"

                    if (ignoreUnfixed) {
                        ARGS += " --ignore-unfixed"
                    }
                    if (vulnType) {
                        ARGS += " --vuln-type ${vulnType}"
                    }
                    if (trivyConfig) {
                        ARGS += " --config ${trivyConfig}"
                    }
                    if (config?.skip_dirs) {
                        ARGS += " --skip-dirs ${config.skip_dirs}"
                    }
                    if (config?.skip_files) {
                        ARGS += " --skip-files ${config.skip_files}"
                    }

                    try {
                        echo "Trivy: Scanning image ${img.registry}/${img.repo}:${img.tag}"
                        sh "trivy image ${ARGS} --output ${rawResultsFile} ${img.registry}/${img.repo}:${img.tag} || true"

                        def parseScript = resource("parse-trivy-results.sh")
                        writeFile file: "parse-trivy-results.sh", text: parseScript
                        sh "chmod +x parse-trivy-results.sh"
                        sh "/bin/bash parse-trivy-results.sh ${rawResultsFile} ${structuredReportFile} ${imageName} trivy"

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
                        Integer lowCount = counts?.LOW ?: counts?.Low ?: 0

                        echo "Trivy Results for ${imageName}: Critical=${critCount}, High=${highCount}, Medium=${medCount}, Low=${lowCount}"

                        if (critCount > criticalThreshold || highCount > highThreshold) {
                            shouldFail = true
                            echo "Trivy: Severity threshold exceeded for ${imageName}"
                        }
                    } catch (Exception err) {
                        shouldFail = true
                        echo "Trivy container scan failed for ${imageName}: ${err}"
                    } finally {
                        archiveArtifacts artifacts: "${rawResultsFile}, ${structuredReportFile}", allowEmptyArchive: true
                    }
                }
            }
            stash "workspace"

            if (shouldFail) {
                error "Trivy: One or more container image scans exceeded severity thresholds"
            }
        }
    }
}
