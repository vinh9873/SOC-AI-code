$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    & docker compose --env-file .env --profile full -f deploy/docker-compose.lab.yml down
    if ($LASTEXITCODE -ne 0) { throw 'Docker Compose could not stop the full stack.' }
} finally {
    Pop-Location
}
