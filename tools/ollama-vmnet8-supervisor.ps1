<#
.SYNOPSIS
    Hardened process supervisor and self-healing watchdog for Ollama on VMnet8.
.DESCRIPTION
    Ensures Ollama serve runs persistently on 192.168.100.1:11435, prevents duplicate
    instances via a named global mutex, checks model availability, and logs state transitions with rotation.
#>
param(
    [switch]$Loop = $true,
    [int]$IntervalSec = 15
)

$ErrorActionPreference = 'Continue'
$OllamaExe   = "C:\Users\Dino\AppData\Local\Programs\Ollama\ollama.exe"
$OllamaHost  = "192.168.100.1:11435"
$LogPath     = "C:\Users\Dino\AppData\Local\Programs\Ollama\ollama-vmnet8-supervisor.log"
$MaxLogBytes = 5MB

# 1. Singleton Enforcement via Named Mutex
$mutexName = "Global\OllamaVMnet8Supervisor_Mutex"
$createdNew = $false
$mutex = New-Object System.Threading.Mutex($true, $mutexName, [ref]$createdNew)
if (-not $createdNew) {
    Write-Output "Another supervisor instance is already active. Exiting."
    exit 0
}

function Write-SupervisorLog {
    param([string]$Message)
    $ts = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
    $line = "[$ts] $Message"
    
    # Simple log rotation
    if (Test-Path $LogPath) {
        $item = Get-Item $LogPath
        if ($item.Length -gt $MaxLogBytes) {
            Move-Item -Path $LogPath -Destination "$LogPath.old" -Force -ErrorAction SilentlyContinue
        }
    }
    Add-Content -Path $LogPath -Value $line -Encoding UTF8
    Write-Output $line
}

function Test-OllamaHealth {
    try {
        $conn = Get-NetTCPConnection -LocalAddress 192.168.100.1 -LocalPort 11435 -State Listen -ErrorAction SilentlyContinue
        if (-not $conn) { return $false }
        
        $resp = Invoke-RestMethod -Uri "http://${OllamaHost}/api/tags" -Method Get -TimeoutSec 5 -ErrorAction Stop
        $modelNames = $resp.models | ForEach-Object { $_.name }
        if ($modelNames -notcontains "qwen3:8b") {
            Write-SupervisorLog "WARNING: Ollama responded but qwen3:8b model is missing from tag list."
            return $false
        }
        return $true
    } catch {
        return $false
    }
}

function Ensure-OllamaRunning {
    if (Test-OllamaHealth) {
        return $true
    }

    Write-SupervisorLog "Ollama service on $OllamaHost is NOT healthy. Initiating self-healing recovery..."
    
    # Clean up stale processes on port 11435
    $staleConns = Get-NetTCPConnection -LocalAddress 192.168.100.1 -LocalPort 11435 -ErrorAction SilentlyContinue
    foreach ($sc in $staleConns) {
        if ($sc.OwningProcess -and $sc.OwningProcess -ne 0) {
            Write-SupervisorLog "Terminating stale process $($sc.OwningProcess) bound to $OllamaHost"
            Stop-Process -Id $sc.OwningProcess -Force -ErrorAction SilentlyContinue
        }
    }

    # Set hardened environment
    $env:OLLAMA_HOST       = $OllamaHost
    $env:OLLAMA_ORIGINS    = "*"
    $env:OLLAMA_KEEP_ALIVE = "24h"
    $env:OLLAMA_MODELS     = "C:\Users\Dino\.ollama\models"

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $OllamaExe
    $psi.Arguments = "serve"
    $psi.EnvironmentVariables["OLLAMA_HOST"]       = $OllamaHost
    $psi.EnvironmentVariables["OLLAMA_ORIGINS"]    = "*"
    $psi.EnvironmentVariables["OLLAMA_KEEP_ALIVE"] = "24h"
    $psi.EnvironmentVariables["OLLAMA_MODELS"]     = "C:\Users\Dino\.ollama\models"
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow  = $true
    $psi.WindowStyle     = [System.Diagnostics.ProcessWindowStyle]::Hidden

    $proc = [System.Diagnostics.Process]::Start($psi)
    Write-SupervisorLog "Respawned Ollama process with PID $($proc.Id) bound to $OllamaHost"

    # Wait up to 30 seconds for initialization
    $retries = 15
    while ($retries -gt 0) {
        Start-Sleep -Seconds 2
        if (Test-OllamaHealth) {
            Write-SupervisorLog "Ollama successfully initialized and verified on $OllamaHost (PID $($proc.Id))."
            return $true
        }
        $retries--
    }

    Write-SupervisorLog "ERROR: Ollama process started (PID $($proc.Id)) but failed health check within 30s."
    return $false
}

Write-SupervisorLog "Ollama VMnet8 Supervisor started (Loop=$Loop, Interval=${IntervalSec}s, Host=$OllamaHost)."
Ensure-OllamaRunning | Out-Null

if ($Loop) {
    $consecutiveFailures = 0
    $iteration = 0
    while ($true) {
        Start-Sleep -Seconds $IntervalSec
        $iteration++
        if (-not (Test-OllamaHealth)) {
            $consecutiveFailures++
            Write-SupervisorLog "Health check failed (consecutive failure #$consecutiveFailures)."
            if ($consecutiveFailures -ge 2) {
                Write-SupervisorLog "Threshold exceeded (2 failures). Triggering respawn..."
                Ensure-OllamaRunning | Out-Null
                $consecutiveFailures = 0
            }
        } else {
            $consecutiveFailures = 0
            if ($iteration % 20 -eq 0) { # Heartbeat every 5 minutes
                Write-SupervisorLog "Heartbeat: Ollama on $OllamaHost healthy, model qwen3:8b ready."
            }
        }
    }
}
