param()

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$envPath = Join-Path $repoRoot '.env'
$templatePath = Join-Path $repoRoot '.env.example'
$theHiveConfig = Join-Path $PSScriptRoot 'thehive/config'
$cortexJobs = Join-Path $repoRoot 'state/cortex-jobs'
$wazuhCerts = Join-Path $PSScriptRoot 'wazuh/certs'
$theHiveSecretPath = Join-Path $theHiveConfig 'secret.conf'

if (Test-Path -LiteralPath $envPath) {
    throw "The .env file already exists. This script will not overwrite existing secrets: $envPath"
}
if (Test-Path -LiteralPath $theHiveSecretPath) {
    throw 'Generated service credentials exist without .env. Restore the matching .env backup instead of creating new credentials.'
}

function New-UrlSafeSecret {
    param([int]$ByteCount = 48)
    $bytes = [byte[]]::new($ByteCount)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function New-StrongPassword {
    $alphabet = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
    $bytes = [byte[]]::new(36)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $tail = -join ($bytes | ForEach-Object { $alphabet[[int]$_ % $alphabet.Length] })
    return "Aa9!$tail"
}

function New-WazuhApiPassword {
    $alphabet = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
    $bytes = [byte[]]::new(36)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $tail = -join ($bytes | ForEach-Object { $alphabet[[int]$_ % $alphabet.Length] })
    return "Aa9.$tail"
}

$serviceKey = New-UrlSafeSecret
$adminKey = New-UrlSafeSecret
$signingKey = New-UrlSafeSecret
$redactionSalt = New-UrlSafeSecret
$shuffleEncryption = New-UrlSafeSecret
$shufflePassword = New-StrongPassword
$workflowKey = New-UrlSafeSecret
$wazuhApiPassword = New-WazuhApiPassword
$cortexJobPath = [IO.Path]::GetFullPath($cortexJobs).Replace('\', '/')
$template = [IO.File]::ReadAllText($templatePath)
$template = $template.Replace('replace-with-long-random-service-key', $serviceKey)
$template = $template.Replace('replace-with-a-different-long-random-admin-key', $adminKey)
$template = $template.Replace('replace-with-at-least-32-random-bytes', $signingKey)
$template = $template.Replace('replace-with-a-different-long-random-salt', $redactionSalt)
$template = $template.Replace('replace-with-long-random-shuffle-encryption-secret', $shuffleEncryption)
$template = $template.Replace('replace-with-strong-shuffle-opensearch-password', (New-StrongPassword))
$template = $template.Replace('replace-with-strong-shuffle-admin-password', $shufflePassword)
$template = $template.Replace('replace-with-a-different-long-random-workflow-key', $workflowKey)
$template = $template.Replace('replace-with-absolute-windows-path-to-state-cortex-jobs', $cortexJobPath)
$template = $template.Replace('replace-with-wazuh-api-password', $wazuhApiPassword)

[IO.Directory]::CreateDirectory($theHiveConfig) | Out-Null
[IO.Directory]::CreateDirectory($cortexJobs) | Out-Null
[IO.Directory]::CreateDirectory($wazuhCerts) | Out-Null
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText($envPath, $template, $utf8NoBom)

$playSecret = New-UrlSafeSecret
[IO.File]::WriteAllText((Join-Path $theHiveConfig 'secret.conf'), "play.http.secret.key=`"$playSecret`"`n", $utf8NoBom)

Write-Host 'Created local .env and TheHive Play secret.'
Write-Host 'Keep both files out of Git and back them up with application data.'
Write-Host "Shuffle username: socadmin. Its generated password is stored in $envPath."
