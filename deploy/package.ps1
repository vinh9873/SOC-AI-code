param([switch]$SourceOnly)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    if (-not (Test-Path -LiteralPath '.env')) {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'deploy/init-env.ps1'
        if ($LASTEXITCODE -ne 0) { throw 'Could not initialize .env.' }
    }
    if (-not (Test-Path -LiteralPath 'deploy/thehive/config/secret.conf')) {
        throw 'TheHive secret.conf is missing. Back up the existing .env, then initialize the deployment.'
    }
    $dist = Join-Path $repoRoot 'dist'
    [IO.Directory]::CreateDirectory($dist) | Out-Null

    $bundleDirs = @('detections', 'eval', 'libs', 'pipeline', 'policy', 'prompts', 'services', 'soar', 'tests', 'deploy/cortex-analyzers')
    $bundleFiles = @(
        'deploy/Dockerfile',
        'deploy/Dockerfile.grouper',
        'deploy/Dockerfile.oncall',
        'deploy/Dockerfile.workflow',
        'deploy/docker-compose.lab.yml',
        'deploy/docker-compose.offline.yml',
        'deploy/docker-compose.cortex-analyzers.yml',
        'deploy/docker-compose.gmail-smtp.yml',
        'deploy/cortex-application.conf',
        'deploy/kafka-init.sh',
        'deploy/init-env.ps1',
        'deploy/init-env-linux.py',
        'deploy/install-docker-ubuntu.sh',
        'deploy/ensure-soc-bridge-linux.sh',
        'deploy/install-bridge-guard-linux.sh',
        'deploy/soc-ai-bridge-ensure.service',
        'deploy/soc-ai-bridge-ensure.timer',
        'deploy/package.ps1',
        'tools/soc_deploy_automation_20261112.sh',
        'deploy/system-up.ps1',
        'deploy/system-up-linux.sh',
        'deploy/system-down.ps1',
        'deploy/README.md',
        'deploy/wazuh/config/certs.yml',
        'deploy/wazuh/config/internal_users.yml',
        'deploy/wazuh/config/opensearch_dashboards.yml',
        'deploy/wazuh/config/wazuh_indexer.yml',
        'deploy/wazuh/ossec.conf',
        'deploy/ldap/certs/soc-lab-ldaps-ca.pem',
        'deploy/thehive/config/application.conf',
        'docs/architecture.md',
        'docs/integrations.md',
        'docs/soc-ldap-oncall-response-20261109.md',
        'docs/soc-cortex-analyzers-20261111.md',
        'docs/production-readiness-and-scenario-plan-20261111.md',
        'docs/soc-shuffle-workflows-deployment-test-20261111.md',
        'docs/soc-automation-next-step-20261112.md',
        'docs/soc-automation-unit-tests-20261112.log',
        'docs/soc-vm-failure-evidence-20261112.log',
        'docs/soc-vm-recovery-20261112.md',
        'docs/soc-workflow-final-audit-20261111.log',
        'docs/soc-verify-workflow-approval-expiry-20261111.log',
        'docs/soc-cortex-core-jobs-final-20261111.log',
        'docs/soc-cortex-reports-final-20261111.log',
        'docs/soc-cortex-ldap-job-20261111.log',
        'docs/soc-cortex-final-status-20261111.log',
        'docs/soc-final-operational-audit-20261111.log',
        'docs/soc-runtime-blockers-probe-20261111.log',
        'docs/soc-runtime-blockers-deep-20261111.log',
        'docs/soc-kafka-exit-capture-20261111.log',
        'docs/soc-kafka-storage-error-20261111.log',
        'docs/operations.md',
        '.env.example',
        '.gitignore',
        'Makefile',
        'README.md',
        'requirements.txt',
        'requirements-grouper.txt',
        'requirements-dev.txt'
    )
    $stage = Join-Path $dist ('source-staging-' + [guid]::NewGuid().ToString('N'))
    [IO.Directory]::CreateDirectory($stage) | Out-Null
    foreach ($relativeDir in $bundleDirs) {
        $destination = Join-Path $stage $relativeDir
        [IO.Directory]::CreateDirectory((Split-Path -Parent $destination)) | Out-Null
        Copy-Item -LiteralPath (Join-Path $repoRoot $relativeDir) -Destination $destination -Recurse -Force
    }
    foreach ($relativeFile in $bundleFiles) {
        $source = Join-Path $repoRoot $relativeFile
        $destination = Join-Path $stage $relativeFile
        [IO.Directory]::CreateDirectory((Split-Path -Parent $destination)) | Out-Null
        Copy-Item -LiteralPath $source -Destination $destination -Force
    }
    $sourceArchive = Join-Path $dist 'soc-ai-deployment-source.zip'
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archiveStream = [IO.File]::Open($sourceArchive, [IO.FileMode]::Create)
    try {
        $zip = [IO.Compression.ZipArchive]::new($archiveStream, [IO.Compression.ZipArchiveMode]::Create)
        try {
            $stagePrefix = [IO.Path]::GetFullPath($stage).TrimEnd('\') + '\'
            Get-ChildItem -LiteralPath $stage -File -Recurse -Force |
                Where-Object { $_.FullName -notmatch '([\\/])__pycache__([\\/])' -and $_.Extension -ne '.pyc' } |
                ForEach-Object {
                $entryName = $_.FullName.Substring($stagePrefix.Length).Replace('\', '/')
                [IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                    $zip,
                    $_.FullName,
                    $entryName,
                    [IO.Compression.CompressionLevel]::Optimal
                ) | Out-Null
            }
        } finally {
            $zip.Dispose()
        }
    } finally {
        $archiveStream.Dispose()
    }
    $resolvedDist = [IO.Path]::GetFullPath($dist).TrimEnd('\') + '\'
    $resolvedStage = [IO.Path]::GetFullPath($stage)
    if (-not $resolvedStage.StartsWith($resolvedDist, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Refusing to remove a staging path outside dist.'
    }
    Remove-Item -LiteralPath $resolvedStage -Recurse -Force

    Write-Host "Created source bundle (excludes .env and secret.conf): $sourceArchive"

    if ($SourceOnly) { return }

    & docker version | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Source bundle is ready, but Docker Engine is not running or this account cannot access it; image archive was not created.' }

    $compose = @('compose', '--env-file', '.env', '--profile', 'full', '--profile', 'workflow', '-f', 'deploy/docker-compose.lab.yml')
    & docker @compose pull --ignore-buildable
    if ($LASTEXITCODE -ne 0) { throw 'Source bundle is ready, but dependency images could not be pulled.' }
    & docker @compose build --pull soc-api grouper oncall-notifier workflow-bridge
    if ($LASTEXITCODE -ne 0) { throw 'Source bundle is ready, but a local application image could not be built.' }

    $images = @(& docker @compose config --images | Where-Object { $_ -and $_.Trim() } | Sort-Object -Unique)
    if ($LASTEXITCODE -ne 0 -or $images.Count -eq 0) { throw 'Source bundle is ready, but the Compose image list could not be read.' }

    # docker save of repo:tag@sha256 references can produce an archive whose
    # dependency entries have no RepoTags. docker load then restores only the
    # locally built API. Tag each resolved digest with its versioned name first.
    $saveTags = @()
    foreach ($image in $images) {
        $tag = ($image -split '@', 2)[0]
        # Docker stores digest-pulled images as repo@digest, often without a
        # repo:version tag. Compose config emits repo:version@digest, which
        # docker image inspect cannot resolve on all Docker Engine versions.
        $digestParts = $image -split '@', 2
        $inspectRef = $image
        if ($digestParts.Count -eq 2) {
            $repository = $tag -replace ':[^/:]+$', ''
            $inspectRef = $repository + '@' + $digestParts[1]
        }
        $imageId = & docker image inspect $inspectRef --format '{{.Id}}' 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $imageId) { throw "Cannot inspect pulled image: $image" }
        $existingId = $null
        try { $existingId = & docker image inspect $tag --format '{{.Id}}' 2>$null } catch { $existingId = $null }
        if ($existingId -and $existingId -ne $imageId) {
            throw "Version tag points to another image: $tag"
        }
        if (-not $existingId) {
            & docker tag $image $tag
            if ($LASTEXITCODE -ne 0) { throw "Could not tag image for offline save: $tag" }
        }
        $saveTags += $tag
    }
    $imageArchive = Join-Path $dist 'soc-ai-stack-images.tar'
    $candidateArchive = Join-Path $dist 'soc-ai-stack-images.new.tar'
    & docker save --output $candidateArchive @saveTags
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $candidateArchive -PathType Leaf) -or
        (Get-Item -LiteralPath $candidateArchive).Length -lt 1048576) {
        throw 'Source bundle is ready, but Docker images could not be exported to a complete tar archive.'
    }
    Move-Item -LiteralPath $candidateArchive -Destination $imageArchive -Force

    Write-Host "Created image archive: $imageArchive"
} finally {
    Pop-Location
}
