$ErrorActionPreference = 'Stop'
$log = 'C:\Users\Public\wazuh-agent-install.log'
try {
    & {
        'time_utc=' + (Get-Date).ToUniversalTime().ToString('s') + 'Z'
        'hostname=' + $env:COMPUTERNAME
        $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrator token required.' }
        $service = Get-Service WazuhSvc -ErrorAction SilentlyContinue
        if (-not $service) {
            $url = 'https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.9-1.msi'
            $msi = 'C:\Users\Public\wazuh-agent-4.14.9-1.msi'
            (New-Object Net.WebClient).DownloadFile($url,$msi)
            $signature = Get-AuthenticodeSignature -FilePath $msi
            'msi_signature=' + $signature.Status
            if ($signature.Status -ne 'Valid') { throw 'Wazuh MSI signature did not validate.' }
            $arguments = @('/i',"`"$msi`"",'/qn','/norestart',
                'WAZUH_MANAGER=10.10.40.20',
                'WAZUH_REGISTRATION_SERVER=10.10.40.20',
                "WAZUH_AGENT_NAME=$env:COMPUTERNAME")
            $process = Start-Process msiexec.exe -ArgumentList $arguments -Wait -PassThru
            'msi_exit=' + $process.ExitCode
            if ($process.ExitCode -notin @(0,3010)) { throw "MSI failed: $($process.ExitCode)" }
        } else { 'agent_package=already_installed' }
        Start-Service WazuhSvc -ErrorAction SilentlyContinue
        $service = Get-Service WazuhSvc -ErrorAction Stop
        'agent_service=' + $service.Status
        $exe = 'C:\Program Files (x86)\ossec-agent\wazuh-agent.exe'
        if (Test-Path $exe) { 'agent_version=' + (Get-Item $exe).VersionInfo.ProductVersion }
        $config = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
        if (Test-Path $config) {
            $text = Get-Content $config -Raw
            'manager_configured=' + $text.Contains('10.10.40.20')
        }
    } *>&1 | Out-File -FilePath $log -Encoding utf8
} catch {
    ('error=' + $_.Exception.Message) | Out-File -FilePath $log -Append -Encoding utf8
    exit 1
}
