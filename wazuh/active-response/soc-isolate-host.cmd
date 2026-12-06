@echo off
REM SOC-AI Layer-1 Endpoint Host Isolation for Windows (Wazuh 4.x Active Response)
REM Uses explicit Windows Firewall BLOCK rules (which override Allow rules such as RDP 3389)
REM while preserving the Wazuh Manager channel (default 10.10.40.20 TCP 1514,1515) and loopback.
setlocal EnableDelayedExpansion

set "AR_LOG=C:\Program Files (x86)\ossec-agent\active-response\active-responses.log"
set "STDIN_LINE="
set /p STDIN_LINE=

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$raw = $env:STDIN_LINE; $op = '%~1'; $mgr = '%~2'; " ^
  "if (-not $op -and $raw) { try { $j = $raw | ConvertFrom-Json; $ex = $j.parameters.extra_args; if ($ex.Count -ge 1) { $op = [string]$ex[0] }; if ($ex.Count -ge 2) { $mgr = [string]$ex[1] }; if ($j.command -eq 'delete') { $op = 'unisolate' } } catch {} }; " ^
  "if (-not $mgr) { $mgr = '10.10.40.20' }; " ^
  "if ($mgr -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { exit 1 }; " ^
  "foreach ($rn in @('SOC_ISOLATE_ALLOW_WAZUH_OUT','SOC_ISOLATE_ALLOW_WAZUH_IN','SOC_ISOLATE_BLOCK_IN','SOC_ISOLATE_BLOCK_OUT')) { netsh advfirewall firewall delete rule name=$rn | Out-Null }; " ^
  "if ($op -in @('isolate','add')) { " ^
  "  $b = [System.Net.IPAddress]::Parse($mgr).GetAddressBytes(); [Array]::Reverse($b); $n = [BitConverter]::ToUInt32($b, 0); " ^
  "  $pBytes = [BitConverter]::GetBytes([uint32]($n - 1)); [Array]::Reverse($pBytes); $prevIp = ([System.Net.IPAddress]::new($pBytes)).ToString(); " ^
  "  $nBytes = [BitConverter]::GetBytes([uint32]($n + 1)); [Array]::Reverse($nBytes); $nextIp = ([System.Net.IPAddress]::new($nBytes)).ToString(); " ^
  "  $blkRanges = ('0.0.0.0-' + $prevIp + ',' + $nextIp + '-126.255.255.255,128.0.0.0-255.255.255.255'); " ^
  "  netsh advfirewall set allprofiles state on | Out-Null; " ^
  "  netsh advfirewall firewall add rule name='SOC_ISOLATE_ALLOW_WAZUH_OUT' dir=out action=allow remoteip=$mgr protocol=TCP remoteport=1514,1515 | Out-Null; " ^
  "  netsh advfirewall firewall add rule name='SOC_ISOLATE_ALLOW_WAZUH_IN' dir=in action=allow remoteip=$mgr protocol=TCP localport=any | Out-Null; " ^
  "  netsh advfirewall firewall add rule name='SOC_ISOLATE_BLOCK_IN' dir=in action=block remoteip=$blkRanges | Out-Null; " ^
  "  netsh advfirewall firewall add rule name='SOC_ISOLATE_BLOCK_OUT' dir=out action=block remoteip=$blkRanges | Out-Null; " ^
  "  netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound | Out-Null; " ^
  "  Add-Content -Path $env:AR_LOG -Value ((Get-Date -Format o) + ' soc-isolate-host.cmd ISOLATED manager_ip=' + $mgr) " ^
  "} elseif ($op -in @('unisolate','delete','revert')) { " ^
  "  netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound | Out-Null; " ^
  "  Add-Content -Path $env:AR_LOG -Value ((Get-Date -Format o) + ' soc-isolate-host.cmd UNISOLATED') " ^
  "}"
exit /b %ERRORLEVEL%
