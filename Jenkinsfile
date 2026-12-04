pipeline {
    agent {
        docker {
            image 'casjaysdev/go:latest'
        }
    }

    options {
        disableConcurrentBuilds()
        timeout(time: 30, unit: 'MINUTES')
    }

    triggers {
        cron('H 6 * * 1')
    }

    environment {
        CGO_ENABLED = '0'
    }

    stages {
        stage('Security') {
            parallel {
                stage('Secret Scan') {
                    steps {
                        script {
                            def base = ''
                            def scheduled = currentBuild.getBuildCauses().any { cause ->
                                cause._class?.contains('TimerTrigger')
                            }
                            if (!scheduled && env.CHANGE_TARGET) {
                                base = sh(script: "git merge-base origin/${env.CHANGE_TARGET} HEAD", returnStdout: true).trim()
                            } else if (!scheduled) {
                                base = sh(script: 'git rev-parse HEAD^ 2>/dev/null || true', returnStdout: true).trim()
                            }
                            def scanArgs = '--results=verified --exclude-paths=.github/trufflehog-exclude.txt --fail'
                            if (base ==~ /[0-9a-fA-F]{40}/) {
                                scanArgs = "--since-commit ${base} --results=verified,unknown --exclude-paths=.github/trufflehog-exclude.txt --fail"
                            }
                            docker.image('trufflesecurity/trufflehog@sha256:9c7a8325d43a4af2960d3f21d61a08981d8a1bf0542e007efa2e47097e386452').inside('--entrypoint=""') {
                                sh "trufflehog git file://. ${scanArgs}"
                            }
                        }
                    }
                }

                stage('Workflow Policy') {
                    steps {
                        sh '''
                            set -eu
                            failed=0
                            for file in .github/workflows/*.yml .github/workflows/*.yaml .gitea/workflows/*.yml .gitea/workflows/*.yaml .forgejo/workflows/*.yml .forgejo/workflows/*.yaml; do
                                [ -f "$file" ] || continue
                                if grep -E '^[[:space:]]*-[[:space:]]*uses:' "$file" | grep -Ev '@[0-9a-fA-F]{40}([[:space:]]+#.*)?$'; then
                                    echo "Unpinned external action in $file" >&2
                                    failed=1
                                fi
                                if grep -nE '^[[:space:]]*pull_request_target:' "$file"; then
                                    echo "Forbidden pull_request_target in $file" >&2
                                    failed=1
                                fi
                            done
                            exit "$failed"
                        '''
                    }
                }

                stage('Vulnerability Scan') {
                    when {
                        expression { fileExists('go.sum') }
                    }
                    steps {
                        sh 'govulncheck ./...'
                    }
                }
            }
        }
    }
}
