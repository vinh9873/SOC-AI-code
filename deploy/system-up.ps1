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
    & docker version | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Docker Engine is not running or this account cannot access it.' }
    $requiredWazuhCerts = @(
        'admin.pem', 'admin-key.pem', 'root-ca.pem', 'root-ca-manager.pem',
        'wazuh.indexer.pem', 'wazuh.indexer-key.pem',
        'wazuh.manager.pem', 'wazuh.manager-key.pem',
        'wazuh.dashboard.pem', 'wazuh.dashboard-key.pem'
    )
    $missingWazuhCerts = @($requiredWazuhCerts | Where-Object {
        -not (Test-Path -LiteralPath (Join-Path 'deploy/wazuh/certs' $_) -PathType Leaf)
    })
    if ($missingWazuhCerts.Count -gt 0) {
        & docker compose --env-file .env --profile full -f deploy/docker-compose.lab.yml run --rm wazuh-certs-generator
        if ($LASTEXITCODE -ne 0) { throw 'Wazuh certificate generation failed.' }
        $stillMissing = @($requiredWazuhCerts | Where-Object {
            -not (Test-Path -LiteralPath (Join-Path 'deploy/wazuh/certs' $_) -PathType Leaf)
        })
        if ($stillMissing.Count -gt 0) { throw "Wazuh certificate files were not created: $($stillMissing -join ', ')" }
    }
    $composeArgs = @('compose','--env-file','.env','--profile','full','-f','deploy/docker-compose.lab.yml')
    if ((Test-Path -LiteralPath 'deploy/cortex-analyzers/analyzers-lab.json') -and
        (Test-Path -LiteralPath 'deploy/docker-compose.cortex-analyzers.yml')) {
        $availableImages = @(& docker image ls --format '{{.Repository}}:{{.Tag}}')
        if ($LASTEXITCODE -ne 0) { throw 'Could not list Docker images.' }
        $requiredAnalyzers = @('soc-lab/ldap-query:3-ca', 'soc-lab/mispwarninglists:2-lab', 'soc-lab/yara:3-lab')
        if (@($requiredAnalyzers | Where-Object { $availableImages -notcontains $_ }).Count -eq 0) {
            $composeArgs += @('-f','deploy/docker-compose.cortex-analyzers.yml')
        }
    }
    & docker @composeArgs up -d --build
    if ($LASTEXITCODE -ne 0) { throw 'Docker Compose could not start the full stack.' }
    & docker @composeArgs ps
} finally {
    Pop-Location
}
