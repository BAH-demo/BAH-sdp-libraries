package libraries.grype.steps

void call() {
    stage("Grype: Enhanced Container Image Scan") {
        String grypeContainer = config?.grype_container ?: "grype:0.74.0"
        String outputFormat = config?.report_format ?: "json"
        String severityThreshold = config?.fail_on_severity ?: "high"
        String grypeConfig = config?.grype_config
        Boolean scanSbom = config?.scan_sbom ?: false
        Boolean enableIgnoreList = config?.enable_ignore_list ?: true
        String ignoreListPath = config?.ignore_list_path ?: ".grype-ignore.yaml"
        Integer criticalThreshold = config?.critical_threshold ?: 0
        Integer highThreshold = config?.high_threshold ?: 0
        Integer mediumThreshold = config?.medium_threshold ?: 10
        Integer lowThreshold = config?.low_threshold ?: 50
        ArrayList syftSbom = []
        Boolean shouldFail = false

        inside_sdp_image(grypeContainer) {
            login_to_registry {
                unstash "workspace"

                def images = get_images_to_build()
                images.each { img ->
                    String imageName = img.repo.contains("/") ? img.repo.split("/").last() : img.repo
                    String rawResultsFile = "${imageName}-grype-results.json"
                    String structuredReportFile = "${imageName}-grype-structured-report.json"
                    String ARGS = "-o json "

                    if (severityThreshold != "none") {
                        ARGS += "--fail-on ${severityThreshold} "
                    }

                    if (grypeConfig != null) {
                        ARGS += "--config ${grypeConfig} "
                    } else if (fileExists(".grype.yaml")) {
                        ARGS += "--config .grype.yaml "
                    } else if (fileExists(".grype/config.yaml")) {
                        ARGS += "--config .grype/config.yaml "
                    }

                    if (scanSbom) {
                        String reportBase = "${img.repo}-${img.tag}".replaceAll("/", "-")
                        syftSbom = findFiles(glob: "${reportBase}-*-json.json", excludes: "${reportBase}-*-*dx-json.json")
                        if (syftSbom.size() == 0) {
                            syftSbom = findFiles(glob: "${reportBase}-*-cyclonedx*")
                            if (syftSbom.size() == 0) {
                                syftSbom = findFiles(glob: "${reportBase}-*-spdx*")
                            }
                        }
                    }

                    try {
                        if (scanSbom && syftSbom) {
                            echo "Grype: Scanning SBOM artifact for ${imageName}"
                            sh "grype sbom:${syftSbom[0]} ${ARGS} > ${rawResultsFile} || true"
                        } else {
                            echo "Grype: Scanning image ${img.registry}/${img.repo}:${img.tag}"
                            sh "grype ${img.registry}/${img.repo}:${img.tag} ${ARGS} > ${rawResultsFile} || true"
                        }

                        def parseScript = resource("parse-grype-results.sh")
                        writeFile file: "parse-grype-results.sh", text: parseScript
                        sh "chmod +x parse-grype-results.sh"

                        if (enableIgnoreList && fileExists(ignoreListPath)) {
                            echo "Grype: Applying ignore list from ${ignoreListPath}"
                            def ignoreScript = resource("apply-ignore-list.sh")
                            writeFile file: "apply-ignore-list.sh", text: ignoreScript
                            sh "chmod +x apply-ignore-list.sh"
                            sh "/bin/bash apply-ignore-list.sh ${rawResultsFile} ${ignoreListPath} ${rawResultsFile}"
                        }

                        sh "/bin/bash parse-grype-results.sh ${rawResultsFile} ${structuredReportFile} ${imageName} grype"

                        def counts = readJSON(text: sh(script: """
                            cat ${structuredReportFile} | python3 -c "
import json, sys
data = json.load(sys.stdin)
counts = data.get('summary', {}).get('severity_counts', {})
print(json.dumps(counts))
"
                        """, returnStdout: true).trim())

                        Integer critCount = counts?.Critical ?: 0
                        Integer highCount = counts?.High ?: 0
                        Integer medCount = counts?.Medium ?: 0
                        Integer lowCount = counts?.Low ?: 0

                        echo "Grype Results for ${imageName}: Critical=${critCount}, High=${highCount}, Medium=${medCount}, Low=${lowCount}"

                        if (critCount > criticalThreshold || highCount > highThreshold) {
                            shouldFail = true
                            echo "Grype: Severity threshold exceeded for ${imageName}"
                        }
                        if (medCount > mediumThreshold) {
                            echo "WARNING: Medium vulnerability count (${medCount}) exceeds threshold (${mediumThreshold})"
                        }
                        if (lowCount > lowThreshold) {
                            echo "WARNING: Low vulnerability count (${lowCount}) exceeds threshold (${lowThreshold})"
                        }
                    } catch (Exception err) {
                        shouldFail = true
                        echo "Grype scan failed for ${imageName}: ${err}"
                    } finally {
                        archiveArtifacts artifacts: "${rawResultsFile}, ${structuredReportFile}", allowEmptyArchive: true
                    }
                }
            }
            stash "workspace"

            if (shouldFail) {
                error "Grype: One or more image scans exceeded severity thresholds"
            }
        }
    }
}
