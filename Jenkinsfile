pipeline {
    agent none

    options {
        disableConcurrentBuilds()
        timeout(time: 3, unit: 'HOURS')
        skipDefaultCheckout()
    }

    parameters {
        booleanParam(name: 'RUN_E2E', defaultValue: false, description: 'Run the on-demand browser beta tests')
    }

    triggers {
        cron('0 3 * * *\n0 4 * * *')
    }

    environment {
        PROJECT_NAME = 'dict'
        PROJECT_ORG = 'apimgr'
        INTERNAL_NAME = 'dict'
        PROJECT_TMP_DIR = "${env.TMPDIR ?: env.HOME + '/.local/tmp'}/${PROJECT_ORG}/${INTERNAL_NAME}"
        BINDIR = "${PROJECT_TMP_DIR}/go/bin"
        RELDIR = "${PROJECT_TMP_DIR}/go/release"
        ARCHIVE_DIR = 'binaries'
        GO_CACHE = "${PROJECT_TMP_DIR}/go/mod"
        GO_BUILD = "${PROJECT_TMP_DIR}/go/build"
        CGO_ENABLED = '0'
        GOFLAGS = '-buildvcs=false'
        OFFICIAL_SITE = ''
        GIT_FQDN = 'github.com'
        GIT_CREDENTIALS_ID = 'github-token'
        REGISTRY = "ghcr.io/${PROJECT_ORG}/${INTERNAL_NAME}".toLowerCase()
        DOCS_URL = "https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}/tree/main/docs"
        MAINTAINER = 'apimgr'
        DISTRIBUTION_LICENSE = 'GPL-3.0-or-later'
    }

    stages {
        stage('Setup') {
            agent { label 'amd64' }
            steps {
                checkout scm
                script {
                    if ((env.TAG_NAME ?: '') ==~ /^(\d{14}|[vV]?\d+\.\d+\.\d+)-beta$/) {
                        env.BUILD_TYPE = 'beta'
                        env.VERSION = env.TAG_NAME.replaceFirst('^[vV]', '')
                    } else if (env.TAG_NAME && !(env.TAG_NAME ==~ /^[vV]?\d+\.\d+\.\d+$/)) {
                        error("Tag '${env.TAG_NAME}' is not a stable or beta release tag")
                    } else if (env.TAG_NAME) {
                        env.BUILD_TYPE = 'release'
                        env.VERSION = env.TAG_NAME.replaceFirst('^[vV]', '')
                    } else if (env.BRANCH_NAME == 'main') {
                        env.BUILD_TYPE = 'devel'
                        env.VERSION = sh(script: 'git rev-parse --short=7 HEAD', returnStdout: true).trim()
                    } else if (env.CHANGE_ID) {
                        env.BUILD_TYPE = 'pr'
                        env.VERSION = sh(script: 'git rev-parse --short=7 HEAD', returnStdout: true).trim()
                    } else {
                        error('Only main, supported release tags, and pull requests may run this pipeline')
                    }
                    env.COMMIT_ID = sh(script: 'git rev-parse --short=7 HEAD', returnStdout: true).trim()
                    env.BUILD_EPOCH = sh(script: 'date -u +%s', returnStdout: true).trim()
                    env.BUILD_DATE = sh(script: "date -u -d @${env.BUILD_EPOCH} +\"%Y-%m-%dT%H:%M:%SZ\"", returnStdout: true).trim()
                    env.OFFICIAL_SITE = sh(script: '''
                        if [ -f site.txt ]; then SITE="$(head -n 1 site.txt)"; else SITE="${OFFICIAL_SITE:-}"; fi
                        case "$SITE" in ''|http://*|https://*) ;; *) echo "OFFICIAL_SITE must be an http(s) URL" >&2; exit 1 ;; esac
                        if printf '%s' "$SITE" | grep -q '[^A-Za-z0-9._~:/?#@!&()*+,;=%-]'; then echo "OFFICIAL_SITE has characters outside a URL" >&2; exit 1; fi
                        printf '%s' "$SITE"
                    ''', returnStdout: true).trim()
                    env.LDFLAGS = "-s -w -X 'main.Version=${env.VERSION}' -X 'main.CommitID=${env.COMMIT_ID}' -X 'main.BuildEpoch=${env.BUILD_EPOCH}' -X 'main.OfficialSite=${env.OFFICIAL_SITE}'"
                    env.SERVER_LDFLAGS = "${env.LDFLAGS} -X 'main.InternalName=${env.INTERNAL_NAME}' -X 'main.InternalOrg=${env.PROJECT_ORG}'"
                }
                sh 'mkdir -p "${BINDIR}" "${RELDIR}" "${GO_CACHE}" "${GO_BUILD}" "${PROJECT_TMP_DIR}/runs"'
                echo "Build type: ${BUILD_TYPE}, Version: ${VERSION}"
            }
        }

        stage('Build Server and CLI') {
            steps {
                script {
                    def targets = [
                        [os: 'linux', arch: 'amd64', label: 'amd64'],
                        [os: 'linux', arch: 'arm64', label: 'arm64'],
                        [os: 'darwin', arch: 'amd64', label: 'amd64'],
                        [os: 'darwin', arch: 'arm64', label: 'arm64'],
                        [os: 'windows', arch: 'amd64', label: 'amd64', ext: '.exe'],
                        [os: 'windows', arch: 'arm64', label: 'arm64', ext: '.exe'],
                        [os: 'freebsd', arch: 'amd64', label: 'amd64'],
                        [os: 'freebsd', arch: 'arm64', label: 'arm64']
                    ]
                    def builds = [:]
                    targets.each { item ->
                        def target = item
                        def extension = target.ext ?: ''
                        builds["${target.os}-${target.arch}"] = {
                            node(target.label) {
                                checkout scm
                                sh "mkdir -p '${BINDIR}' '${GO_CACHE}' '${GO_BUILD}'"
                                withEnv(["TARGET_OS=${target.os}", "TARGET_ARCH=${target.arch}", "TARGET_EXT=${extension}"]) {
                                    sh '''
                                        docker run --rm \\
                                            --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \\n' | cut -c1-8)" \\
                                            -v "${WORKSPACE}:/app" \\
                                            -v "${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR}" \\
                                            -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \\
                                            -v "${GO_BUILD}:/usr/local/share/go/cache" \\
                                            -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \\
                                            -e "GOOS=${TARGET_OS}" -e "GOARCH=${TARGET_ARCH}" \\
                                            casjaysdev/go:latest \\
                                            go build -buildvcs=false -trimpath -ldflags "${SERVER_LDFLAGS}" \\
                                                -o "${BINDIR}/${PROJECT_NAME}-${TARGET_OS}-${TARGET_ARCH}${TARGET_EXT}" ./src
                                        docker run --rm \\
                                            --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \\n' | cut -c1-8)" \\
                                            -v "${WORKSPACE}:/app" \\
                                            -v "${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR}" \\
                                            -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \\
                                            -v "${GO_BUILD}:/usr/local/share/go/cache" \\
                                            -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \\
                                            -e "GOOS=${TARGET_OS}" -e "GOARCH=${TARGET_ARCH}" \\
                                            casjaysdev/go:latest \\
                                            go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" \\
                                                -o "${BINDIR}/${PROJECT_NAME}-cli-${TARGET_OS}-${TARGET_ARCH}${TARGET_EXT}" ./src/client
                                    '''
                                }
                            }
                        }
                    }
                    builds.failFast = false
                    parallel builds
                }
            }
        }

        stage('Lint') {
            agent { label 'amd64' }
            steps {
                checkout scm
                sh '''
                    docker run --rm \\
                        --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \\n' | cut -c1-8)" \\
                        -v "${WORKSPACE}:/app" \\
                        -v "${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR}" \\
                        -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \\
                        -v "${GO_BUILD}:/usr/local/share/go/cache" \\
                        -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \\
                        casjaysdev/go:latest sh -ec 'go vet ./... && staticcheck ./... && if ls tests/*.sh >/dev/null 2>&1; then shellcheck tests/*.sh && shfmt -d -i 2 -ci tests/*.sh; fi && actionlint -color=false -ignore '\''label "(ubuntu-latest|docker)" is unknown'\'' .github/workflows/*.yml .gitea/workflows/*.yml .forgejo/workflows/*.yml'
                '''
            }
        }

        stage('Test') {
            agent { label 'amd64' }
            steps {
                checkout scm
                sh '''
                    set -eu
                    COVDIR="$(mktemp -d "${PROJECT_TMP_DIR}/runs/dict-XXXXXX")"
                    trap 'rm -r -- "$COVDIR"' EXIT
                    mkdir -p "$COVDIR/data"
                    docker run --rm \\
                        --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \\n' | cut -c1-8)" \\
                        -v "${WORKSPACE}:/app" -v "$COVDIR:/cov" \\
                        -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \\
                        -v "${GO_BUILD}:/usr/local/share/go/cache" \\
                        -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \\
                        casjaysdev/go:latest sh -ec ' \\
                            mkdir -p /cov/data; \\
                            GOMEMLIMIT=4GiB govulncheck ./...; \\
                            TMPDIR=/cov go test -v -cover ./... -args -test.gocoverdir=/cov/data; \\
                            go tool covdata textfmt -i=/cov/data -o=/cov/coverage.out; \\
                            coverage=$(go tool cover -func=/cov/coverage.out | awk \'/^total:/ {gsub("%", "", $3); print $3}\'); \\
                            awk -v coverage="$coverage" \'BEGIN { if (coverage + 0 < 60) exit 1 }\' \\
                        '
                '''
            }
        }

        stage('E2E (On Demand)') {
            when {
                expression { params.RUN_E2E == true }
            }
            agent { label 'amd64' }
            steps {
                checkout scm
                sh '''
                    set -eu
                    export DICT_E2E_ARTIFACT_DIR='binaries/e2e-failures'
                    ./tests/e2e.sh
                '''
            }
            post {
                failure {
                    archiveArtifacts artifacts: 'binaries/e2e-failures/**', fingerprint: false, allowEmptyArchive: true
                }
                always {
                    sh '''
                        if [ -d binaries/e2e-failures ] && [ ! -L binaries/e2e-failures ]; then
                            rm -r -- binaries/e2e-failures
                        fi
                    '''
                }
            }
        }

        stage('Database Compatibility') {
            when {
                expression {
                    def timerCauses = currentBuild.getBuildCauses('hudson.triggers.TimerTrigger$TimerTriggerCause')
                    def utc = Calendar.getInstance(TimeZone.getTimeZone('UTC'))
                    utc.setTimeInMillis(currentBuild.startTimeInMillis)
                    return env.BRANCH_NAME == 'main' && !timerCauses.isEmpty() &&
                        utc.get(Calendar.DAY_OF_MONTH) == 1 &&
                        [Calendar.JANUARY, Calendar.APRIL, Calendar.JULY, Calendar.OCTOBER].contains(utc.get(Calendar.MONTH))
                }
            }
            agent { label 'amd64' }
            steps {
                checkout scm
                sh '''
                    set +x
                    set -eu
                    suffix="$(printf '%s' "${JOB_NAME:-dict}-${BUILD_NUMBER}" | sha256sum | cut -c1-12)"
                    network="dict-compat-${suffix}"
                    mssql_password="DictCompatA-${BUILD_NUMBER}b"
                    container_names="dict-compat-libsql-${suffix} dict-compat-postgres-${suffix} dict-compat-mysql-${suffix} dict-compat-mariadb-${suffix} dict-compat-mssql-${suffix}"
                    cleanup() {
                        for name in $container_names; do docker rm -f -- "$name" >/dev/null 2>&1 || true; done
                        docker network rm -- "$network" >/dev/null 2>&1 || true
                    }
                    trap cleanup EXIT INT TERM
                    docker network create "$network" >/dev/null
                    docker run -d --rm --name "dict-compat-libsql-${suffix}" --network "$network" --network-alias libsql \\
                        -e SQLD_NODE=primary \\
                        ghcr.io/tursodatabase/libsql-server:latest@sha256:df2fc3d8753aa096b0df0d1f2a16d6009442992f62b2bc6292d96b8a3f5f6de9 >/dev/null
                    docker run -d --rm --name "dict-compat-postgres-${suffix}" --network "$network" --network-alias postgres \\
                        -e POSTGRES_HOST_AUTH_METHOD=trust \\
                        postgres:17@sha256:00bac32e99d4924150fa2a55aa5ae7ef0cea493b04f9484af55219ca20152a57 >/dev/null
                    docker run -d --rm --name "dict-compat-mysql-${suffix}" --network "$network" --network-alias mysql \\
                        -e MYSQL_ALLOW_EMPTY_PASSWORD=yes \\
                        mysql:8.4@sha256:40cbe63f35f4ebcf8261d4bf3eceabce8a7d0043fef38b36315206a0c91a60ea >/dev/null
                    docker run -d --rm --name "dict-compat-mariadb-${suffix}" --network "$network" --network-alias mariadb \\
                        -e MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=yes \\
                        mariadb:11.8@sha256:2b25eed044d8a905fc485627cd479a424b44561ae5f5a39b63cc3e89edbb20d8 >/dev/null
                    docker run -d --rm --name "dict-compat-mssql-${suffix}" --network "$network" --network-alias mssql \\
                        -e ACCEPT_EULA=Y -e MSSQL_PID=Developer -e "MSSQL_SA_PASSWORD=${mssql_password}" \\
                        mcr.microsoft.com/mssql/server:2022-latest@sha256:aa8b3d8c1fcfbc2613c30c9f47df4cdb83cca7d1af3793809be23d9268dc8aff >/dev/null
                    docker run --rm --network "$network" \\
                        -v "${WORKSPACE}:/app" -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \\
                        -v "${GO_BUILD}:/usr/local/share/go/cache" -w /app \\
                        -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \\
                        -e DICT_TEST_REQUIRED_DRIVERS=sqlite,libsql,postgres,mysql,mariadb,mssql \\
                        -e DICT_TEST_SQLITE_URL=:memory: \\
                        -e DICT_TEST_LIBSQL_URL=http://libsql:8080 -e DICT_TEST_LIBSQL_TOKEN="local-${suffix}" \\
                        -e DICT_TEST_POSTGRES_URL=postgres://postgres@postgres:5432/postgres?sslmode=disable \\
                        -e DICT_TEST_MYSQL_URL=mysql://root@mysql:3306/mysql \\
                        -e DICT_TEST_MARIADB_URL=mysql://root@mariadb:3306/mysql \\
                        -e "DICT_TEST_MSSQL_URL=sqlserver://sa:${mssql_password}@mssql:1433?database=master&encrypt=disable" \\
                        casjaysdev/go:latest ./tests/database_compatibility.sh
                '''
            }
        }

        stage('Security') {
            agent { label 'amd64' }
            parallel {
                stage('Secret Scan') {
                    steps {
                        checkout scm
                        script {
                            sh '''
                                set -eu
                                if [ "$(git rev-parse --is-shallow-repository)" = true ]; then
                                    git fetch --quiet --unshallow
                                else
                                    git fetch --quiet --tags
                                fi
                                if [ -n "${CHANGE_ID:-}" ] && [ -n "${CHANGE_TARGET:-}" ]; then
                                    git fetch --quiet origin "$CHANGE_TARGET"
                                fi
                            '''
                            def scanBase = env.CHANGE_ID ? sh(script: 'git merge-base HEAD "origin/$CHANGE_TARGET"', returnStdout: true).trim() : env.GIT_PREVIOUS_COMMIT
                            docker.image('trufflesecurity/trufflehog@sha256:9c7a8325d43a4af2960d3f21d61a08981d8a1bf0542e007efa2e47097e386452').inside('--entrypoint=""') {
                                if (scanBase && scanBase != '0000000000000000000000000000000000000000') {
                                    withEnv(["SCAN_BASE=${scanBase}"]) {
                                        sh 'trufflehog git file://. --since-commit "$SCAN_BASE" --results=verified,unknown --exclude-paths=.github/trufflehog-exclude.txt --fail'
                                    }
                                } else {
                                    sh 'trufflehog git file://. --results=verified --exclude-paths=.github/trufflehog-exclude.txt --fail'
                                }
                            }
                        }
                    }
                }
                stage('Vulnerability Scan') {
                    steps {
                        checkout scm
                        sh '''
                            docker run --rm \\
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \\n' | cut -c1-8)" \\
                                -v "${WORKSPACE}:/app" -v "${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR}" \\
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \\
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \\
                                -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \\
                                casjaysdev/go:latest govulncheck ./...
                        '''
                    }
                }
                stage('Workflow Policy') {
                    steps {
                        checkout scm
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
                            bad=$(awk '
                                BEGIN { backslash = sprintf("%c", 92) }
                                { line = $0; if (substr(line, length(line)) == backslash) { buffer = buffer substr(line, 1, length(line) - 1); next }; line = buffer line; buffer = "" }
                                line ~ /docker run|docker[.]image[(]|agent[[:space:]]*[{][[:space:]]*docker|image[[:space:]]+["\047]/ {
                                    count = split(line, fields, /[[:space:]]+/)
                                    for (field_index = 1; field_index <= count; field_index++) {
                                        image = fields[field_index]
                                        gsub("[^-A-Za-z0-9._/:@$]", "", image)
                                        if (image ~ "^[a-z0-9][a-z0-9._-]*([/][a-z0-9][a-z0-9._-]*)*(:[A-Za-z0-9._-]+)?(@sha256:[0-9a-f]+)?$" && image ~ "[/:]" && image !~ "@sha256:" && image != "casjaysdev/go:latest" && image !~ "^local/") print FILENAME ":" FNR ": " image
                                    }
                                }
                            ' Jenkinsfile)
                            if [ -n "$bad" ]; then
                                echo "Unpinned Jenkins images found:" >&2
                                echo "$bad" >&2
                                failed=1
                            fi
                            exit "$failed"
                        '''
                    }
                }
                stage('Image Scan') {
                    when { expression { fileExists('docker/Dockerfile') } }
                    steps {
                        checkout scm
                        sh '''
                            set -eu
                            docker build -t local/scan-target:ci -f docker/Dockerfile .
                            docker run --rm \\
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \\n' | cut -c1-8)" \\
                                -v /var/run/docker.sock:/var/run/docker.sock \\
                                aquasec/trivy:0.70.0@sha256:be1190afcb28352bfddc4ddeb71470835d16462af68d310f9f4bca710961a41e \\
                                image --exit-code 1 --severity CRITICAL,HIGH local/scan-target:ci
                        '''
                    }
                    post {
                        always {
                            sh 'docker rmi local/scan-target:ci || true'
                        }
                    }
                }
            }
        }

        stage('Release: Stable') {
            agent { label 'amd64' }
            when {
                expression { env.BUILD_TYPE == 'release' }
            }
            steps {
                checkout scm
                sh '''
                    set -eu
                    test -n "${VERSION}"
                    echo "${VERSION}" > "${RELDIR}/version.txt"
                    for file in "${BINDIR}"/dict-*; do
                        [ -f "$file" ] || continue
                        cp "$file" "${RELDIR}/"
                    done
                    tar --exclude='.git' --exclude='.github' --exclude='.gitea' --exclude='.forgejo' \\
                        --exclude='.claude/settings.local.json' --exclude='.claude/*.lock' --exclude='.claude/backups' \\
                        --exclude='.claude/cache' --exclude='.claude/history.jsonl' --exclude='.cursor/settings.json' \\
                        --exclude='.windsurf/settings.json' --exclude='CLAUDE.local.md' --exclude='./volumes' \\
                        --exclude='binaries' --exclude='releases' --exclude='*.tar.gz' \\
                        -czf "${RELDIR}/${PROJECT_NAME}-${VERSION}-source.tar.gz" .
                '''
                sh '''
                    docker run --rm \\
                        --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \\n' | cut -c1-8)" \\
                        -v "${WORKSPACE}:/app" \\
                        -v "${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR}" \\
                        -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \\
                        -v "${GO_BUILD}:/usr/local/share/go/cache" \\
                        -w /app -e GOFLAGS=-buildvcs=false \\
                        casjaysdev/go:latest cyclonedx-gomod mod -json -output "${RELDIR}/${PROJECT_NAME}-${VERSION}-sbom.cdx.json"
                '''
                sh '''
                    set -eu
                    cd "${RELDIR}"
                    find . -maxdepth 1 -type f ! -name 'sha256.txt' ! -name 'sha512.txt' -printf '%f\n' | sort > files.txt
                    sha256sum $(cat files.txt) > sha256.txt
                    sha512sum $(cat files.txt) > sha512.txt
                    rm -- files.txt
                    mkdir -p "${WORKSPACE}/${ARCHIVE_DIR}"
                    cp -a . "${WORKSPACE}/${ARCHIVE_DIR}/"
                '''
                archiveArtifacts artifacts: 'binaries/*', fingerprint: true, onlyIfSuccessful: true
            }
            post {
                always {
                    sh 'rm -r -- "${WORKSPACE}/${ARCHIVE_DIR}" 2>/dev/null || true'
                }
            }
        }

        stage('Release: Beta') {
            agent { label 'amd64' }
            when { expression { env.BUILD_TYPE == 'beta' } }
            steps {
                sh '''
                    set -eu
                    test -n "${VERSION}"
                    echo "${VERSION}" > "${RELDIR}/version.txt"
                    for file in "${BINDIR}"/dict-*; do
                        [ -f "$file" ] || continue
                        cp "$file" "${RELDIR}/"
                    done
                    tar --exclude='.git' --exclude='.github' --exclude='.gitea' --exclude='.forgejo' \\
                        --exclude='.claude/settings.local.json' --exclude='.claude/*.lock' --exclude='.claude/backups' \\
                        --exclude='.claude/cache' --exclude='.claude/history.jsonl' --exclude='.cursor/settings.json' \\
                        --exclude='.windsurf/settings.json' --exclude='CLAUDE.local.md' --exclude='./volumes' \\
                        --exclude='binaries' --exclude='releases' --exclude='*.tar.gz' \\
                        -czf "${RELDIR}/${PROJECT_NAME}-${VERSION}-source.tar.gz" .
                '''
                sh '''
                    docker run --rm \\
                        --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \\n' | cut -c1-8)" \\
                        -v "${WORKSPACE}:/app" -v "${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR}" \\
                        -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \\
                        -v "${GO_BUILD}:/usr/local/share/go/cache" \\
                        -w /app -e GOFLAGS=-buildvcs=false casjaysdev/go:latest \\
                        cyclonedx-gomod mod -json -output "${RELDIR}/${PROJECT_NAME}-${VERSION}-sbom.cdx.json"
                '''
                sh '''
                    set -eu
                    cd "${RELDIR}"
                    find . -maxdepth 1 -type f ! -name 'sha256.txt' ! -name 'sha512.txt' -printf '%f\\n' | sort > files.txt
                    sha256sum $(cat files.txt) > sha256.txt
                    sha512sum $(cat files.txt) > sha512.txt
                    rm -- files.txt
                    mkdir -p "${WORKSPACE}/${ARCHIVE_DIR}"
                    cp -a . "${WORKSPACE}/${ARCHIVE_DIR}/"
                '''
                archiveArtifacts artifacts: 'binaries/*', fingerprint: true, onlyIfSuccessful: true
            }
            post {
                always { sh 'rm -r -- "${WORKSPACE}/${ARCHIVE_DIR}" 2>/dev/null || true' }
            }
        }

        stage('Release: Devel') {
            agent { label 'amd64' }
            when { expression { env.BUILD_TYPE == 'devel' } }
            steps {
                sh '''
                    set -eu
                    test -n "${VERSION}"
                    echo "${VERSION}" > "${RELDIR}/version.txt"
                    for file in "${BINDIR}"/dict-*; do
                        [ -f "$file" ] || continue
                        cp "$file" "${RELDIR}/"
                    done
                    tar --exclude='.git' --exclude='.github' --exclude='.gitea' --exclude='.forgejo' \\
                        --exclude='.claude/settings.local.json' --exclude='.claude/*.lock' --exclude='.claude/backups' \\
                        --exclude='.claude/cache' --exclude='.claude/history.jsonl' --exclude='.cursor/settings.json' \\
                        --exclude='.windsurf/settings.json' --exclude='CLAUDE.local.md' --exclude='./volumes' \\
                        --exclude='binaries' --exclude='releases' --exclude='*.tar.gz' \\
                        -czf "${RELDIR}/${PROJECT_NAME}-${VERSION}-source.tar.gz" .
                '''
                sh '''
                    docker run --rm \\
                        --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \\n' | cut -c1-8)" \\
                        -v "${WORKSPACE}:/app" -v "${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR}" \\
                        -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \\
                        -v "${GO_BUILD}:/usr/local/share/go/cache" \\
                        -w /app -e GOFLAGS=-buildvcs=false casjaysdev/go:latest \\
                        cyclonedx-gomod mod -json -output "${RELDIR}/${PROJECT_NAME}-${VERSION}-sbom.cdx.json"
                '''
                sh '''
                    set -eu
                    cd "${RELDIR}"
                    find . -maxdepth 1 -type f ! -name 'sha256.txt' ! -name 'sha512.txt' -printf '%f\\n' | sort > files.txt
                    sha256sum $(cat files.txt) > sha256.txt
                    sha512sum $(cat files.txt) > sha512.txt
                    rm -- files.txt
                    mkdir -p "${WORKSPACE}/${ARCHIVE_DIR}"
                    cp -a . "${WORKSPACE}/${ARCHIVE_DIR}/"
                '''
                archiveArtifacts artifacts: 'binaries/*', fingerprint: true, onlyIfSuccessful: true
            }
            post {
                always { sh 'rm -r -- "${WORKSPACE}/${ARCHIVE_DIR}" 2>/dev/null || true' }
            }
        }

        stage('Docker') {
            agent { label 'amd64' }
            when {
                expression {
                    env.BUILD_TYPE == 'release' || env.BUILD_TYPE == 'beta' ||
                        (env.BRANCH_NAME == 'main' &&
                         currentBuild.getBuildCauses('hudson.triggers.TimerTrigger$TimerTriggerCause').isEmpty())
                }
            }
            steps {
                script {
                    def tags = [env.COMMIT_ID]
                    if (env.BUILD_TYPE == 'release') {
                        tags.addAll([env.VERSION, 'latest', new Date().format('yyMM', TimeZone.getTimeZone('UTC'))])
                    } else if (env.BUILD_TYPE == 'beta') {
                        tags.add('beta')
                    }
                    def targetTags = tags.collect { "${env.REGISTRY}:${it}" }
                    def host = env.REGISTRY.tokenize('/')[0]
                    withCredentials([string(credentialsId: env.GIT_CREDENTIALS_ID, variable: 'REGISTRY_TOKEN')]) {
                        withEnv(["REGISTRY_HOST=${host}"]) {
                            sh 'set +x; printf \'%s\' "$REGISTRY_TOKEN" | docker login "$REGISTRY_HOST" -u "$PROJECT_ORG" --password-stdin'
                        }
                    }
                    withEnv(["REGISTRY_HOST=${host}", "IMAGE_TAG_ARGS=${targetTags.collect { "-t ${it}" }.join(' ')}", "PUBLISH_TAGS=${tags.join(' ')}"]) {
                        sh '''
                            set -eu
                            docker buildx create --name dict-multiarch --use 2>/dev/null || docker buildx use dict-multiarch
                            docker buildx build -f docker/Dockerfile --platform linux/amd64,linux/arm64 \\
                                --build-arg VERSION="${VERSION}" --build-arg COMMIT_ID="${COMMIT_ID}" \\
                                --build-arg OFFICIAL_SITE="${OFFICIAL_SITE}" --build-arg INTERNAL_NAME="${INTERNAL_NAME}" --build-arg INTERNAL_ORG="${PROJECT_ORG}" --build-arg BUILD_DATE="${BUILD_DATE}" \\
                                --build-arg BUILD_EPOCH="${BUILD_EPOCH}" \\
                                --label "org.opencontainers.image.vendor=${PROJECT_ORG}" \\
                                --label "org.opencontainers.image.authors=${PROJECT_ORG}" \\
                                --label "org.opencontainers.image.title=${PROJECT_NAME}" \\
                                --label "org.opencontainers.image.description=${PROJECT_NAME} - standard image (alpine)" \\
                                --label "org.opencontainers.image.version=${VERSION}" \\
                                --label "org.opencontainers.image.created=${BUILD_DATE}" \\
                                --label "org.opencontainers.image.revision=${COMMIT_ID}" \\
                                --label "org.opencontainers.image.url=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \\
                                --label "org.opencontainers.image.source=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \\
                                --label "org.opencontainers.image.documentation=${DOCS_URL}" \\
                                --label "org.opencontainers.image.licenses=${DISTRIBUTION_LICENSE}" \\
                                --label "maintainer=${MAINTAINER}" \\
                                --label "org.opencontainers.image.schema-version=${VERSION}" \\
                                --label "org.opencontainers.image.vcs-type=Git" \\
                                --label "com.github.containers.toolbox=false" \\
                                --annotation "manifest:org.opencontainers.image.vendor=${PROJECT_ORG}" \\
                                --annotation "manifest:org.opencontainers.image.authors=${MAINTAINER}" \\
                                --annotation "manifest:org.opencontainers.image.title=${PROJECT_NAME}" \\
                                --annotation "manifest:org.opencontainers.image.base.name=${PROJECT_NAME}" \\
                                --annotation "manifest:org.opencontainers.image.description=${PROJECT_NAME} - standard image (alpine)" \\
                                --annotation "manifest:org.opencontainers.image.version=${VERSION}" \\
                                --annotation "manifest:org.opencontainers.image.created=${BUILD_DATE}" \\
                                --annotation "manifest:org.opencontainers.image.revision=${COMMIT_ID}" \\
                                --annotation "manifest:org.opencontainers.image.url=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \\
                                --annotation "manifest:org.opencontainers.image.source=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \\
                                --annotation "manifest:org.opencontainers.image.documentation=${DOCS_URL}" \\
                                --annotation "manifest:org.opencontainers.image.licenses=${DISTRIBUTION_LICENSE}" \\
                                --annotation "manifest:maintainer=${MAINTAINER}" \\
                                --annotation "manifest:org.opencontainers.image.schema-version=${VERSION}" \\
                                --annotation "manifest:org.opencontainers.image.vcs-type=Git" \\
                                --annotation "manifest:com.github.containers.toolbox=false" \\
                                ${IMAGE_TAG_ARGS} --push .
                            docker pull "${REGISTRY}:${COMMIT_ID}"
                            ./tests/docker_image.sh "${REGISTRY}:${COMMIT_ID}"
                        '''
                    }
                    if (env.DOCKER_USERNAME) {
                        withCredentials([string(credentialsId: 'DOCKER_TOKEN', variable: 'DOCKER_TOKEN')]) {
                            withEnv(["PUBLISH_TAGS=${tags.join(' ')}"]) {
                                sh '''
                                    set -eu
                                    printf '%s' "$DOCKER_TOKEN" | docker login "${DOCKER_REGISTRY:-docker.io}" -u "$DOCKER_USERNAME" --password-stdin
                                    DEST="$(printf '%s' "${DOCKER_REGISTRY:-docker.io}/${DOCKER_ORG:-$DOCKER_USERNAME}/${INTERNAL_NAME}" | tr '[:upper:]' '[:lower:]')"
                                    for tag in $PUBLISH_TAGS; do docker buildx imagetools create -t "$DEST:$tag" "${REGISTRY}:$tag"; done
                                '''
                            }
                        }
                    }
                }
            }
        }

        stage('Docker: Devel') {
            agent { label 'amd64' }
            when { branch 'main' }
            steps {
                script {
                    def host = env.REGISTRY.tokenize('/')[0]
                    withCredentials([string(credentialsId: env.GIT_CREDENTIALS_ID, variable: 'REGISTRY_TOKEN')]) {
                        withEnv(["REGISTRY_HOST=${host}"]) {
                            sh 'set +x; printf \'%s\' "$REGISTRY_TOKEN" | docker login "$REGISTRY_HOST" -u "$PROJECT_ORG" --password-stdin'
                        }
                    }
                    withEnv(["REGISTRY_HOST=${host}"]) {
                        sh '''
                            set -eu
                            docker buildx create --name dict-multiarch --use 2>/dev/null || docker buildx use dict-multiarch
                            docker buildx build -f docker/Dockerfile.dev --platform linux/amd64,linux/arm64 \\
                                --build-arg COMMIT_ID="${COMMIT_ID}" --build-arg OFFICIAL_SITE="${OFFICIAL_SITE}" \\
                                --build-arg INTERNAL_NAME="${INTERNAL_NAME}" --build-arg INTERNAL_ORG="${PROJECT_ORG}" \\
                                --build-arg BUILD_DATE="${BUILD_DATE}" --build-arg BUILD_EPOCH="${BUILD_EPOCH}" \\
                                --label "org.opencontainers.image.vendor=${PROJECT_ORG}" \\
                                --label "org.opencontainers.image.title=${PROJECT_NAME}" \\
                                --label "org.opencontainers.image.created=${BUILD_DATE}" \\
                                --label "org.opencontainers.image.revision=${COMMIT_ID}" \\
                                --label "org.opencontainers.image.source=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \\
                                --label "org.opencontainers.image.documentation=${DOCS_URL}" \\
                                --label "org.opencontainers.image.licenses=${DISTRIBUTION_LICENSE}" \\
                                --label "maintainer=${MAINTAINER}" \\
                                --label "org.opencontainers.image.schema-version=${VERSION}" \\
                                --label "org.opencontainers.image.vcs-type=Git" \\
                                --label "com.github.containers.toolbox=false" \\
                                --annotation "manifest:org.opencontainers.image.vendor=${PROJECT_ORG}" \\
                                --annotation "manifest:org.opencontainers.image.authors=${MAINTAINER}" \\
                                --annotation "manifest:org.opencontainers.image.title=${PROJECT_NAME}" \\
                                --annotation "manifest:org.opencontainers.image.base.name=${PROJECT_NAME}" \\
                                --annotation "manifest:org.opencontainers.image.description=${PROJECT_NAME} - development image (alpine, debug mode)" \\
                                --annotation "manifest:org.opencontainers.image.created=${BUILD_DATE}" \\
                                --annotation "manifest:org.opencontainers.image.revision=${COMMIT_ID}" \\
                                --annotation "manifest:org.opencontainers.image.source=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \\
                                --annotation "manifest:org.opencontainers.image.documentation=${DOCS_URL}" \\
                                --annotation "manifest:org.opencontainers.image.licenses=${DISTRIBUTION_LICENSE}" \\
                                --annotation "manifest:maintainer=${MAINTAINER}" \\
                                --annotation "manifest:org.opencontainers.image.schema-version=${VERSION}" \\
                                --annotation "manifest:org.opencontainers.image.vcs-type=Git" \\
                                --annotation "manifest:com.github.containers.toolbox=false" \\
                                -t "${REGISTRY}:devel" --push .
                            docker pull "${REGISTRY}:devel"
                            ./tests/docker_image.sh "${REGISTRY}:devel"
                        '''
                    }
                    if (env.DOCKER_USERNAME) {
                        withCredentials([string(credentialsId: 'DOCKER_TOKEN', variable: 'DOCKER_TOKEN')]) {
                            sh '''
                                set -eu
                                printf '%s' "$DOCKER_TOKEN" | docker login "${DOCKER_REGISTRY:-docker.io}" -u "$DOCKER_USERNAME" --password-stdin
                                DEST="$(printf '%s' "${DOCKER_REGISTRY:-docker.io}/${DOCKER_ORG:-$DOCKER_USERNAME}/${INTERNAL_NAME}" | tr '[:upper:]' '[:lower:]')"
                                docker buildx imagetools create -t "$DEST:devel" "${REGISTRY}:devel"
                            '''
                        }
                    }
                }
            }
        }
    }

    post {
        always {
            cleanWs()
        }
    }
}
