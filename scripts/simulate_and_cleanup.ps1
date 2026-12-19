<#
.SYNOPSIS
    Benign detection simulation and cleanup script for the osqueryd + Wazuh lab.
.DESCRIPTION
    Run ONLY inside an isolated lab VM (Windows Server) with Administrator privileges.

    Modes:
      -Mode Simulate : Creates the 4 benign triggers and keeps TCP listener 0.0.0.0:4444 open
                       until you press Enter (so osqueryd can poll all intervals).
      -Mode Check    : Searches osqueryd.results.log for the simulated events.
      -Mode Cleanup  : Stops Temp processes, deletes Temp binaries, Run key, and scheduled task.

.EXAMPLE
    .\simulate_and_cleanup.ps1 -Mode Simulate
    .\simulate_and_cleanup.ps1 -Mode Check
    .\simulate_and_cleanup.ps1 -Mode Cleanup
#>

param(
    [ValidateSet("Simulate", "Check", "Cleanup")]
    [string]$Mode = "Simulate"
)

$ResultsLog = "C:\Program Files\osquery\log\osqueryd.results.log"
$UpdaterPath = Join-Path $env:TEMP "updater.exe"
$FakeSvchostPath = Join-Path $env:TEMP "svchost.exe"
$RunKeyPath = "HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
$RunValueName = "LabTest"
$TaskName = "LabTestTask"
$ListenerPort = 4444

switch ($Mode) {
    "Simulate" {
        Write-Host "[*] Starting benign osqueryd detection simulations (LAB VM ONLY)..." -ForegroundColor Cyan

        # 1. Temp/AppData process (T1059 -> Rule 100101)
        # Uses notepad.exe so the process stays alive across the 60s osqueryd polling interval.
        Write-Host "[1/4] Launching Temp process: $UpdaterPath (T1059)"
        Copy-Item "C:\Windows\System32\notepad.exe" $UpdaterPath -Force
        Start-Process $UpdaterPath

        # 2. svchost.exe outside System32 (T1036.005 -> Rule 100105 + 100101)
        Write-Host "[2/4] Launching masqueraded svchost: $FakeSvchostPath (T1036.005)"
        Copy-Item "C:\Windows\System32\notepad.exe" $FakeSvchostPath -Force
        Start-Process $FakeSvchostPath

        # 3. Persistence: Run key + Scheduled Task (T1547.001 / T1053.005 -> Rules 100103, 100104)
        Write-Host "[3/4] Adding HKCU Run key '$RunValueName' and scheduled task '$TaskName' (T1547.001 / T1053.005)"
        reg add $RunKeyPath /v $RunValueName /t REG_SZ /d "C:\Windows\System32\calc.exe" /f
        schtasks /create /tn $TaskName /tr "C:\Windows\System32\calc.exe" /sc onlogon /f

        # 4. Non-standard listener on 0.0.0.0:4444 (T1571 -> Rule 100102)
        Write-Host "[4/4] Starting TcpListener on 0.0.0.0:$ListenerPort (T1571)..."
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Any, $ListenerPort)
        try {
            $listener.Start()
            Write-Host ""
            Write-Host "[+] All 4 triggers are active." -ForegroundColor Green
            Write-Host "    Wait 5-6 minutes (300s interval for startup_items & scheduled_tasks)."
            Write-Host "    Open another PowerShell window to run:"
            Write-Host "      .\simulate_and_cleanup.ps1 -Mode Check" -ForegroundColor Yellow
            Write-Host ""
            Read-Host "Press Enter AFTER capturing screenshots to stop the TCP listener"
        }
        finally {
            $listener.Stop()
            Write-Host "[*] Stopped TCP listener on port $ListenerPort." -ForegroundColor Cyan
        }
    }

    "Check" {
        if (-not (Test-Path $ResultsLog)) {
            Write-Warning "Results log not found at: $ResultsLog"
            exit 1
        }
        Write-Host "[*] Matching simulation events in $ResultsLog ..." -ForegroundColor Cyan
        Get-Content $ResultsLog | Select-String "updater\.exe|svchost\.exe|LabTest|$ListenerPort"
    }

    "Cleanup" {
        Write-Host "[*] Cleaning up lab simulation artifacts..." -ForegroundColor Cyan

        Get-Process updater, svchost -ErrorAction SilentlyContinue |
            Where-Object { $_.Path -like "*\Temp\*" } |
            Stop-Process -Force

        Remove-Item $UpdaterPath, $FakeSvchostPath -Force -ErrorAction SilentlyContinue
        reg delete $RunKeyPath /v $RunValueName /f 2>$null
        schtasks /delete /tn $TaskName /f 2>$null

        Write-Host "[+] Cleanup complete. (Stop any active TcpListener by pressing Enter in the Simulate window.)" -ForegroundColor Green
    }
}
