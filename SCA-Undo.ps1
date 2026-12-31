<#--
=====================================
Veeam Security & Compliance Analyzer
        Enforcement Script
=====================================

This script provides reporting on the current 
status and enforces recommended security settings 
on a backup server. It is designed to be executed 
locally on the backup server.

# PowerShell version 7.0+ is required.
# If script execution is blocked, run this command first in PowerShell:
# Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force

Version: 1.93 (Updated on 25/02/2026)

UNDO EXTENSION (not part of the original Veeam script)
- Before a recommendation is applied (menu option 2 or 3), the exact state
  that the remediation will touch is saved to $UndoStore\IDxx.json.
  The FIRST snapshot per ID is kept (it represents the original state);
  later applies of the same ID do not overwrite it.
- Menu option 4 restores selected IDs (or all) from those snapshots.
- Non-interactive restore without running the analyzer, e.g. from the local
  console after RDP/WinRM were disabled:
    pwsh -ExecutionPolicy Bypass -File ".\script.ps1" -Undo all
    pwsh -ExecutionPolicy Bypass -File ".\script.ps1" -Undo 1,3,10
    pwsh -ExecutionPolicy Bypass -File ".\script.ps1" -Undo list
- After a successful restore the snapshot is renamed to
  IDxx.restored-<timestamp>.json so a later apply takes a fresh snapshot.

DEFAULT EXTENSION (for systems changed before/after without this script)
- Audit: compares every setting the Veeam remediation touches with the
  Windows/Veeam default for this OS build and with the Veeam target:
    pwsh -File ".\script.ps1" -Audit                      (menu option 5)
- Reset to default: shows a preview (current -> default), asks, snapshots the
  current state into $UndoStore\reset-<timestamp>\ and resets:
    pwsh -File ".\script.ps1" -ResetToDefault 1,3,10      (menu option 6)
    pwsh -File ".\script.ps1" -ResetToDefault all -Force  (no prompt)
  The reset itself can be undone:
    pwsh -File ".\script.ps1" -Undo all -UndoStore "<...>\reset-<timestamp>"
- Built-in defaults are partly documented, partly assumed (marked [assumed]).
  For exact defaults export a baseline on a CLEAN reference system with the
  same Windows build (no Veeam needed there) and use it:
    pwsh -File ".\script.ps1" -ExportBaseline              (file name generated)
    pwsh -File ".\script.ps1" -ExportBaseline -OutFile ".\baseline-2022.json"
    pwsh -File ".\script.ps1" -Audit -Baseline ".\baseline-2022.json"
  A file SCA-Baseline_<OS>_build<nnnnn>_*.json next to the script is loaded
  automatically when OS and build match (the generated file name fits).
- Audit/Reset/Export/Undo run without the analyzer and without the Veeam
  service (IDs 19/21 are skipped if the Veeam module is not available).

--#>

param(
    [string[]]$Undo,
    [switch]$Audit,
    [string[]]$ResetToDefault,
    [switch]$ExportBaseline,
    [string]$OutFile,
    [string]$Baseline,
    [switch]$Force,
    [string]$UndoStore = (Join-Path $env:ProgramData "Veeam\SCA-Undo")
)

#Requires -RunAsAdministrator
#Requires -Version 7.0

#region ---------- Undo extension ----------

$SCAVeeamIds = 19, 21, 32

function ConvertTo-SCAData($Value, [string]$Kind) {
    switch ($Kind) {
        { $_ -in 'Binary', 'None' } { return [Convert]::ToBase64String([byte[]]$Value) }
        'MultiString' { return , [string[]]@($Value) }
        default { return $Value }
    }
}

function ConvertFrom-SCAData($Value, [string]$Kind) {
    switch ($Kind) {
        # Leading comma keeps arrays intact (PowerShell would otherwise unroll them on return)
        { $_ -in 'Binary', 'None' } { return , [Convert]::FromBase64String($Value) }
        'MultiString' { return , [string[]]@($Value) }
        'DWord' { return [int32]$Value }
        'QWord' { return [int64]$Value }
        default { return [string]$Value }
    }
}

# All paths are relative to HKEY_LOCAL_MACHINE (64-bit view)
function Get-SCARegValue([string]$SubKey, [string]$Name) {
    $item = [ordered]@{ Kind = 'RegValue'; Path = $SubKey; Name = $Name; KeyExists = $false; Exists = $false; Type = $null; Data = $null }
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($SubKey)
    if ($key) {
        $item.KeyExists = $true
        if ($key.GetValueNames() -contains $Name) {
            $item.Exists = $true
            $item.Type = $key.GetValueKind($Name).ToString()
            $item.Data = ConvertTo-SCAData $key.GetValue($Name, $null, 'DoNotExpandEnvironmentNames') $item.Type
        }
        $key.Close()
    }
    [pscustomobject]$item
}

function Get-SCARegTree([Microsoft.Win32.RegistryKey]$Key) {
    [pscustomobject]@{
        Values  = @(foreach ($n in $Key.GetValueNames()) {
                $t = $Key.GetValueKind($n).ToString()
                [pscustomobject]@{ Name = $n; Type = $t; Data = ConvertTo-SCAData $Key.GetValue($n, $null, 'DoNotExpandEnvironmentNames') $t }
            })
        SubKeys = @(foreach ($s in $Key.GetSubKeyNames()) {
                $sub = $Key.OpenSubKey($s)
                [pscustomobject]@{ Name = $s; Tree = Get-SCARegTree $sub }
                $sub.Close()
            })
    }
}

# Snapshot of a whole key incl. subkeys (needed where the original script uses New-Item -Force,
# which wipes all existing values and subkeys of an existing key)
function Get-SCARegKey([string]$SubKey) {
    $root = [Microsoft.Win32.Registry]::LocalMachine
    $missing = @()
    $parent = $SubKey
    while (($parent = Split-Path $parent -Parent) -and -not $root.OpenSubKey($parent)) { $missing += $parent }
    $key = $root.OpenSubKey($SubKey)
    if (-not $key) {
        return [pscustomobject]@{ Kind = 'RegKey'; Path = $SubKey; Exists = $false; MissingAncestors = $missing; Tree = $null }
    }
    $tree = Get-SCARegTree $key
    $key.Close()
    [pscustomobject]@{ Kind = 'RegKey'; Path = $SubKey; Exists = $true; MissingAncestors = $missing; Tree = $tree }
}

function Get-SCAServiceState([string]$Name) {
    $svc = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
    if (-not $svc) { return [pscustomobject]@{ Kind = 'Service'; Name = $Name; Exists = $false; StartType = $null; Status = $null } }
    $delayed = (Get-SCARegValue "SYSTEM\CurrentControlSet\Services\$Name" 'DelayedAutostart').Data -eq 1
    $startType = switch ($svc.StartMode) {
        'Auto'     { if ($delayed) { 'AutomaticDelayedStart' } else { 'Automatic' } }
        'Manual'   { 'Manual' }
        'Disabled' { 'Disabled' }
        default    { $svc.StartMode }
    }
    [pscustomobject]@{ Kind = 'Service'; Name = $Name; Exists = $true; StartType = $startType; Status = [string]$svc.State }
}

function Get-SCAPostgresDataDir {
    $svc = Get-CimInstance Win32_Service -Filter "Name LIKE 'postgresql%'" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($svc -and $svc.PathName -match '-D\s+"([^"]+)"|-D\s+(\S+)') { return ($Matches[1] ?? $Matches[2]) }
}

# Captures exactly the state that Set-VBRComplianceRecommendations touches for a given ID.
# -BackupDir: copy files (ID 32) for later restore; without it only hashes are recorded (used for verification).
function Get-SCAState([int]$Id, [string]$BackupDir) {
    switch ($Id) {
        1 { Get-SCAServiceState 'TermService' }
        2 { Get-SCAServiceState 'RemoteRegistry' }
        3 { Get-SCAServiceState 'WinRM' }
        4 { Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{ Kind = 'FirewallProfile'; Name = $_.Name; Enabled = [string]$_.Enabled } } }
        5 { Get-SCARegValue 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' }
        6 {
            Get-SCARegValue 'SYSTEM\CurrentControlSet\Services\WinHttpAutoProxySvc' 'Start'
            Get-SCARegValue 'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp' 'DisableWpad'
        }
        7 {
            foreach ($p in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1') {
                Get-SCARegKey "SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$p"
            }
        }
        8 { Get-SCARegValue 'SOFTWARE\Microsoft\Windows Script Host\Settings' 'Enabled' }
        9 {
            $f = Get-WindowsOptionalFeature -Online -FeatureName 'SMB1Protocol' -ErrorAction SilentlyContinue
            [pscustomobject]@{ Kind = 'WindowsFeature'; Name = 'SMB1Protocol'; State = [string]$f.State }
            $c = Get-SmbServerConfiguration
            [pscustomobject]@{ Kind = 'SmbServer'; Settings = [pscustomobject]@{ EnableSMB1Protocol = $c.EnableSMB1Protocol } }
        }
        10 { Get-SCARegKey 'SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' }
        11 {
            $c = Get-SmbServerConfiguration
            [pscustomobject]@{ Kind = 'SmbServer'; Settings = [pscustomobject]@{
                    EncryptData = $c.EncryptData; EnableSecuritySignature = $c.EnableSecuritySignature; RequireSecuritySignature = $c.RequireSecuritySignature } }
        }
        19 {
            $type = $null
            if (Get-Command Get-VBRLinuxTrustedHostPolicy -ErrorAction SilentlyContinue) {
                $policy = Get-VBRLinuxTrustedHostPolicy
                # Take whichever property holds the policy type (All / KnownHosts)
                $type = $policy.PSObject.Properties | Where-Object { [string]$_.Value -in 'All', 'KnownHosts' } | Select-Object -First 1 -ExpandProperty Value
            }
            [pscustomobject]@{ Kind = 'VbrLinuxTrustPolicy'; Type = [string]$type }
        }
        21 {
            [pscustomobject]@{ Kind = 'VbrViProxyEncryption'; ProxiesWithoutEncryption = @(Get-VBRViProxy | Where-Object { $_.UseSSL -ne $True } | ForEach-Object { [pscustomobject]@{ Id = [string]$_.Id; Name = $_.Name } }) }
        }
        32 {
            $dataDir = Get-SCAPostgresDataDir
            if (-not $dataDir) { [pscustomobject]@{ Kind = 'Note'; Text = 'No local PostgreSQL service found - nothing to back up' } }
            else {
                foreach ($f in 'postgresql.auto.conf', 'postgresql.conf') {
                    $path = Join-Path $dataDir $f
                    $exists = Test-Path -LiteralPath $path
                    $backup = $null
                    if ($exists -and $BackupDir) {
                        $backup = "ID32-$f"
                        Copy-Item -LiteralPath $path -Destination (Join-Path $BackupDir $backup) -Force
                    }
                    [pscustomobject]@{ Kind = 'File'; Path = $path; Exists = $exists; Hash = $(if ($exists) { (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash }); Backup = $backup }
                }
            }
        }
        34 { Get-SCARegValue 'SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL' }
        35 {
            $base = 'SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces'
            foreach ($i in [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($base).GetSubKeyNames()) { Get-SCARegValue "$base\$i" 'NetbiosOptions' }
        }
    }
}

function Write-SCARegTree([string]$SubKey, $Tree) {
    $key = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($SubKey, $true)
    foreach ($v in $Tree.Values) { $key.SetValue($v.Name, (ConvertFrom-SCAData $v.Data $v.Type), [Microsoft.Win32.RegistryValueKind]$v.Type) }
    $key.Close()
    foreach ($s in $Tree.SubKeys) { Write-SCARegTree "$SubKey\$($s.Name)" $s.Tree }
}

function Restore-SCAItem($Item, [string]$BackupDir) {
    $root = [Microsoft.Win32.Registry]::LocalMachine
    switch ($Item.Kind) {
        'Service' {
            if (-not $Item.Exists) { return }
            Set-Service -Name $Item.Name -StartupType $Item.StartType -ErrorAction Stop
            if ($Item.Status -eq 'Running') { Start-Service -Name $Item.Name -ErrorAction Stop }
        }
        'FirewallProfile' { Set-NetFirewallProfile -Name $Item.Name -Enabled $Item.Enabled -ErrorAction Stop }
        'RegValue' {
            if ($Item.Exists) {
                $key = $root.CreateSubKey($Item.Path, $true)
                $key.SetValue($Item.Name, (ConvertFrom-SCAData $Item.Data $Item.Type), [Microsoft.Win32.RegistryValueKind]$Item.Type)
                $key.Close()
            }
            else {
                $key = $root.OpenSubKey($Item.Path, $true)
                if ($key) {
                    $key.DeleteValue($Item.Name, $false)
                    $empty = $key.ValueCount -eq 0 -and $key.SubKeyCount -eq 0
                    $key.Close()
                    if (-not $Item.KeyExists -and $empty) { $root.DeleteSubKey($Item.Path, $false) }
                }
            }
        }
        'RegKey' {
            if ($root.OpenSubKey($Item.Path)) { $root.DeleteSubKeyTree($Item.Path, $false) }
            if ($Item.Exists) { Write-SCARegTree $Item.Path $Item.Tree }
            else {
                foreach ($a in $Item.MissingAncestors) {
                    $key = $root.OpenSubKey($a)
                    if (-not $key) { continue }
                    $empty = $key.ValueCount -eq 0 -and $key.SubKeyCount -eq 0
                    $key.Close()
                    if ($empty) { $root.DeleteSubKey($a, $false) }
                }
            }
        }
        'WindowsFeature' {
            $current = [string](Get-WindowsOptionalFeature -Online -FeatureName $Item.Name).State
            if ($Item.State -eq 'Enabled' -and $current -ne 'Enabled') { Enable-WindowsOptionalFeature -Online -FeatureName $Item.Name -All -NoRestart -ErrorAction Stop | Out-Null }
            elseif ($Item.State -ne 'Enabled' -and $current -eq 'Enabled') { Disable-WindowsOptionalFeature -Online -FeatureName $Item.Name -NoRestart -ErrorAction Stop | Out-Null }
        }
        'SmbServer' {
            $params = @{}
            foreach ($p in $Item.Settings.PSObject.Properties) { $params[$p.Name] = [bool]$p.Value }
            Set-SmbServerConfiguration @params -Force -Confirm:$false -ErrorAction Stop
        }
        'VbrLinuxTrustPolicy' {
            if (-not $Item.Type) { throw "Original Linux trust policy could not be read at snapshot time - restore manually (Main menu > Network Traffic Rules / Linux host trust settings)" }
            Set-VBRLinuxTrustedHostPolicy -Type $Item.Type -ErrorAction Stop
        }
        'VbrViProxyEncryption' {
            foreach ($p in $Item.ProxiesWithoutEncryption) {
                $proxy = Get-VBRViProxy | Where-Object { [string]$_.Id -eq $p.Id }
                if ($proxy) { Set-VBRViProxy -Proxy $proxy -EnableHostToProxyEncryption:$false -ErrorAction Stop | Out-Null }
            }
        }
        'File' {
            if ($Item.Exists) { Copy-Item -LiteralPath (Join-Path $BackupDir $Item.Backup) -Destination $Item.Path -Force -ErrorAction Stop }
            elseif (Test-Path -LiteralPath $Item.Path) { Remove-Item -LiteralPath $Item.Path -Force -ErrorAction Stop }
        }
        'RegKeyRemoveIfEmpty' {
            $key = $root.OpenSubKey($Item.Path)
            if ($key) {
                $empty = $key.ValueCount -eq 0 -and $key.SubKeyCount -eq 0
                $key.Close()
                if ($empty) { $root.DeleteSubKey($Item.Path, $false) }
            }
        }
    }
}

# Normalizes an item list through a JSON round trip so live state and stored snapshot compare equally
function ConvertTo-SCACompareJson($Items) {
    $normalized = @($Items) | ConvertTo-Json -Depth 30 | ConvertFrom-Json
    # A re-enabled/disabled Windows feature reports *Pending until the next reboot
    @($normalized | ForEach-Object { ($_ | Select-Object * -ExcludeProperty Backup | ConvertTo-Json -Depth 30 -Compress) -replace '"State":"(Enable|Disable)Pending"', '"State":"$1d"' })
}

function Get-SCASnapshotFiles {
    if (-not (Test-Path -LiteralPath $UndoStore)) { return @() }
    Get-ChildItem -LiteralPath $UndoStore -Filter 'ID??.json' | Sort-Object Name
}

function Save-SCAUndoSnapshot($Id, [string]$Name, [string]$Store = $UndoStore) {
    $Id = [int]$Id
    if (-not (Test-Path -LiteralPath $Store)) { New-Item -ItemType Directory -Path $Store -Force | Out-Null }
    $file = Join-Path $Store ('ID{0:D2}.json' -f $Id)
    if (Test-Path -LiteralPath $file) {
        $existing = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json
        Write-Host "  Undo snapshot for ID $Id already exists (original state from $($existing.Created)) - kept" -ForegroundColor DarkGray
        return $true
    }
    try {
        $items = @(Get-SCAState $Id -BackupDir $Store)
        $snapshot = [pscustomobject]@{
            Id = $Id; Name = $Name; Created = (Get-Date).ToString('s'); Computer = $env:COMPUTERNAME
            FirmwareType = $env:firmware_type; Items = $items
        }
        $snapshot | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $file -Encoding UTF8
        Write-Host "  Undo snapshot saved: $file" -ForegroundColor DarkGray
        return $true
    }
    catch {
        Write-Host "  Could not create undo snapshot for ID ${Id}: $($_.Exception.Message)" -ForegroundColor Red
        return $false
    }
}

function Invoke-SCAUndo([string[]]$Selection) {
    $files = Get-SCASnapshotFiles
    if (-not $files) { Write-Host "No undo snapshots found in $UndoStore" -ForegroundColor Yellow; return }

    $snapshots = foreach ($f in $files) { $s = Get-Content -LiteralPath $f.FullName -Raw | ConvertFrom-Json; $s | Add-Member -NotePropertyName File -NotePropertyValue $f.FullName -PassThru }
    $Selection = @($Selection | ForEach-Object { $_ -split '[,\s]+' } | Where-Object { $_ })

    if ($Selection -contains 'list' -or -not $Selection) {
        Write-Host "Undo snapshots in ${UndoStore}:" -ForegroundColor Green
        foreach ($s in $snapshots) { Write-Host ('{0:D2} - {1}  (captured {2})' -f $s.Id, $s.Name, $s.Created) }
        return
    }

    $targets = if ($Selection -contains 'all') { $snapshots } else {
        foreach ($sel in $Selection) {
            if ($sel -notmatch '^\d+$') { Write-Host "Invalid ID '$sel'" -ForegroundColor Yellow; continue }
            $match = $snapshots | Where-Object { $_.Id -eq [int]$sel }
            if ($match) { $match } else { Write-Host "No undo snapshot for ID $sel" -ForegroundColor Yellow }
        }
    }

    foreach ($s in $targets) {
        Write-Host ('Restoring ID {0:D2} - {1}...' -f $s.Id, $s.Name) -NoNewline
        $errors = @()
        foreach ($item in $s.Items) {
            try { Restore-SCAItem $item $UndoStore }
            catch { $errors += "$($item.Kind) $($item.Path ?? $item.Name): $($_.Exception.Message)" }
        }

        # Verify: read live state again and compare against the snapshot
        $diff = @()
        try {
            $expected = ConvertTo-SCACompareJson $s.Items
            $actual = ConvertTo-SCACompareJson @(Get-SCAState $s.Id)
            for ($i = 0; $i -lt [Math]::Max($expected.Count, $actual.Count); $i++) {
                if ($expected[$i] -ne $actual[$i]) { $diff += "expected: $($expected[$i])`n      actual:   $($actual[$i])" }
            }
        }
        catch { $diff += "Verification failed: $($_.Exception.Message)" }

        if (-not $errors -and -not $diff) {
            Write-Host "OK" -ForegroundColor Green
            Move-Item -LiteralPath $s.File -Destination ($s.File -replace '\.json$', ".restored-$(Get-Date -Format 'yyyyMMdd-HHmmss').json")
        }
        else {
            Write-Host "INCOMPLETE (snapshot kept)" -ForegroundColor Red
            $errors | ForEach-Object { Write-Host "    Error: $_" -ForegroundColor Red }
            $diff | ForEach-Object { Write-Host "    Mismatch: $_" -ForegroundColor Yellow }
        }

        Write-SCAPostNotes $s.Id
    }
}

function Write-SCAPostNotes([int]$Id) {
    switch ($Id) {
        { $_ -in 1, 3, 5, 6, 7, 9, 10, 32, 34 } { Write-Host "    Reboot required for the restored setting to take full effect" -ForegroundColor Cyan }
        34 {
            # RunAsPPL=1 on UEFI is mirrored into a UEFI variable at the next boot; the registry alone cannot turn it off then
            if ($env:firmware_type -eq 'UEFI') {
                Write-Host "    If RunAsPPL was 1 on this UEFI system and the server was rebooted since, removing the registry value" -ForegroundColor Yellow
                Write-Host "    is NOT enough - use Microsoft's LSA Protected Process Opt-out tool (LSAPPLConfig.efi)," -ForegroundColor Yellow
                Write-Host "    see learn.microsoft.com 'Configure added LSA protection'." -ForegroundColor Yellow
            }
        }
    }
}

function Show-SCAUndoMenu {
    Invoke-SCAUndo 'list'
    if (-not (Get-SCASnapshotFiles)) { return }
    Write-Host ""
    $sel = Read-Host "Enter ID(s) to restore (e.g. 1,3,10), 'all', or press Enter to cancel"
    if (-not $sel) { return }
    $confirm = Read-Host "Restore original state for '$sel'? (y/N)"
    if ($confirm -match '^(y|j)') { Invoke-SCAUndo $sel }
}

#endregion ---------- Undo extension ----------

#region ---------- Default extension ----------

# IDs with a scripted remediation in Set-VBRComplianceRecommendations
$SCAScriptIds = 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 19, 21, 32, 34, 35
# IDs whose default can be taken from a reference system (35/19/21 are system specific, 32 has no default)
$SCABaselineIds = 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 34
$SCANames = @{
    1 = 'Remote Desktop Services (TermService)'; 2 = 'Remote Registry service'; 3 = 'Windows Remote Management (WinRM)'
    4 = 'Windows Firewall'; 5 = 'WDigest credentials caching'; 6 = 'Web Proxy Auto-Discovery (WinHttpAutoProxySvc / WPAD)'
    7 = 'Deprecated SSL/TLS (SSL 2.0/3.0, TLS 1.0/1.1)'; 8 = 'Windows Script Host'; 9 = 'SMBv1 protocol'; 10 = 'LLMNR'
    11 = 'SMB signing and encryption'; 19 = 'Linux host trust policy'; 21 = 'Host to proxy traffic encryption (NBD)'
    32 = 'PostgreSQL settings'; 34 = 'LSASS protected process (RunAsPPL)'; 35 = 'NetBIOS over TCP/IP'
}
# Built-in defaults that are not documented by Microsoft/Veeam for every build
# Verified on clean installs: Server 2025 (build 26100) IDs 1-11 and 34 via baseline;
# Server 2019/2022: RemoteRegistry Automatic, WinRM Automatic, SMB server nothing required, no SCHANNEL protocol keys (same as 2025)
# Veeam (clean VBR install): Linux trust policy not restricted (All), host to proxy encryption disabled
# Still unverified: RunAsPPL on Server 2019/2022 (assumed not set) and all defaults on Windows client OS.
# Add an entry (Id = 'note') to flag a built-in default as [assumed] in the audit.
$SCAAssumed = @{}
$script:SCABaseline = $null
$script:SCABaselineFile = $null

function Get-SCAOsInfo {
    if (-not $script:SCAOs) {
        $os = Get-CimInstance Win32_OperatingSystem
        $build = [int]$os.BuildNumber
        $isServer = $os.ProductType -ne 1
        $label = if (-not $isServer) { 'Windows client' }
        elseif ($build -ge 26100) { 'Windows Server 2025' }
        elseif ($build -ge 20348) { 'Windows Server 2022' }
        elseif ($build -ge 17763) { 'Windows Server 2019' }
        elseif ($build -ge 14393) { 'Windows Server 2016' }
        else { "Windows Server (build $build)" }
        $script:SCAOs = [pscustomobject]@{ Build = $build; IsServer = $isServer; IsDC = $os.ProductType -eq 2; Label = $label }
    }
    $script:SCAOs
}

function New-SCARegSpec([string]$Path, [string]$Name, $Data, [string]$Type = 'DWord', [switch]$Optional, [switch]$KeyMayBeRemoved, $AcceptData) {
    [pscustomobject]@{
        Kind = 'RegValue'; Path = $Path; Name = $Name; KeyExists = -not $KeyMayBeRemoved; Exists = $null -ne $Data
        Type = $(if ($null -ne $Data) { $Type }); Data = $Data; Optional = [bool]$Optional; AcceptData = $AcceptData
    }
}

function New-SCASvcSpec([string]$Name, [string]$StartType, [switch]$Running, [string[]]$Accept) {
    [pscustomobject]@{
        Kind = 'Service'; Name = $Name; Exists = $true; StartType = $StartType
        Status = $(if ($Running) { 'Running' }); AcceptStartTypes = $(if ($Accept) { $Accept } else { @($StartType) })
    }
}

# Expected state of an ID, in the item format used by Restore-SCAItem.
#   Default: out-of-box default for this OS build (or the loaded reference baseline)
#   Target : what the original Veeam remediation sets (taken from Set-VBRComplianceRecommendations)
function Get-SCASpec([int]$Id, [ValidateSet('Default', 'Target')][string]$Kind, [switch]$BuiltIn) {
    $os = Get-SCAOsInfo
    $d = $Kind -eq 'Default'
    if ($d -and -not $BuiltIn -and $script:SCABaseline -and $script:SCABaseline.ContainsKey($Id)) { return $script:SCABaseline[$Id] }
    $schannel = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
    switch ($Id) {
        1 {
            if (-not $d) { New-SCASvcSpec 'TermService' 'Disabled' }
            else {
                # Running again only if Remote Desktop connections are allowed
                $rdp = (Get-SCARegValue 'SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections').Data -eq 0
                New-SCASvcSpec 'TermService' 'Manual' -Running:$rdp
            }
        }
        2 {
            if (-not $d) { New-SCASvcSpec 'RemoteRegistry' 'Disabled' }
            elseif ($os.IsServer) { New-SCASvcSpec 'RemoteRegistry' 'Automatic' }
            else { New-SCASvcSpec 'RemoteRegistry' 'Disabled' }
        }
        3 {
            if (-not $d) { New-SCASvcSpec 'WinRM' 'Disabled' }
            elseif ($os.IsServer) { New-SCASvcSpec 'WinRM' 'Automatic' -Running -Accept 'Automatic', 'AutomaticDelayedStart' }
            else { New-SCASvcSpec 'WinRM' 'Manual' }
        }
        4 { foreach ($p in 'Domain', 'Private', 'Public') { [pscustomobject]@{ Kind = 'FirewallProfile'; Name = $p; Enabled = 'True' } } }
        5 { New-SCARegSpec 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' $null }
        6 {
            New-SCARegSpec 'SYSTEM\CurrentControlSet\Services\WinHttpAutoProxySvc' 'Start' $(if ($d) { 3 } else { 4 })
            New-SCARegSpec 'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp' 'DisableWpad' $(if ($d) { $null } else { 1 })
        }
        7 {
            # Default: none of these protocol keys exist (verified on clean Server 2019/2022/2025)
            foreach ($p in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1') {
                foreach ($side in 'Server', 'Client') {
                    $path = "$schannel\$p\$side"
                    if (-not $d) { New-SCARegSpec $path 'Enabled' 0; New-SCARegSpec $path 'DisabledByDefault' 1 }
                    else { New-SCARegSpec $path 'Enabled' $null -KeyMayBeRemoved; New-SCARegSpec $path 'DisabledByDefault' $null -KeyMayBeRemoved }
                }
                if ($d) { [pscustomobject]@{ Kind = 'RegKeyRemoveIfEmpty'; Path = "$schannel\$p" } }
            }
        }
        8 { New-SCARegSpec 'SOFTWARE\Microsoft\Windows Script Host\Settings' 'Enabled' $(if ($d) { $null } else { 0 }) }
        9 {
            # SMB1 is installed by default only up to Server 2016 / Windows 10 1703
            $smb1 = $d -and $os.Build -lt $(if ($os.IsServer) { 17763 } else { 16299 })
            [pscustomobject]@{ Kind = 'WindowsFeature'; Name = 'SMB1Protocol'; State = $(if ($smb1) { 'Enabled' } else { 'Disabled' }) }
            [pscustomobject]@{ Kind = 'SmbServer'; Settings = [pscustomobject]@{ EnableSMB1Protocol = $smb1 } }
        }
        10 { New-SCARegSpec 'SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMultiCast' $(if ($d) { $null } else { 0 }) -KeyMayBeRemoved:$d }
        11 {
            # Signing required by default on DCs and (inbound + outbound) on Windows 11 24H2+; Server 2025 only requires it outbound
            $sig = -not $d -or $os.IsDC -or (-not $os.IsServer -and $os.Build -ge 26100)
            [pscustomobject]@{ Kind = 'SmbServer'; Settings = [pscustomobject]@{ EncryptData = -not $d; EnableSecuritySignature = $sig; RequireSecuritySignature = $sig } }
        }
        19 { [pscustomobject]@{ Kind = 'VbrLinuxTrustPolicy'; Type = $(if ($d) { 'All' } else { 'KnownHosts' }) } }
        21 {
            $all = @(Get-VBRViProxy | ForEach-Object { [pscustomobject]@{ Id = [string]$_.Id; Name = $_.Name } })
            [pscustomobject]@{ Kind = 'VbrViProxyEncryption'; ProxiesWithoutEncryption = $(if ($d) { $all } else { @() }) }
        }
        32 {
            if ($d) { [pscustomobject]@{ Kind = 'Unsupported'; Text = 'PostgreSQL tuning has no default to return to - use the snapshot undo (-Undo 32)' } }
            else { [pscustomobject]@{ Kind = 'Unsupported'; Text = 'Set-VBRPSQLDatabaseServerLimits' } }
        }
        34 {
            $lsa = 'SYSTEM\CurrentControlSet\Control\Lsa'
            if (-not $d) { New-SCARegSpec $lsa 'RunAsPPL' 2 -AcceptData 1, 2 }
            elseif (($os.IsServer -and $os.Build -lt 26100) -or (-not $os.IsServer -and $os.Build -lt 22621)) { New-SCARegSpec $lsa 'RunAsPPL' $null }
            # Measured on a clean Server 2025 (build 26100, VMware VM with Secure Boot): RunAsPPL=0 (absent is equivalent and accepted)
            elseif ($os.IsServer -and $os.Build -eq 26100) { New-SCARegSpec $lsa 'RunAsPPL' 0 -Optional }
            else { [pscustomobject]@{ Kind = 'Unsupported'; Text = "Default for $($os.Label) build $($os.Build) not verified - use -Baseline from a clean reference system" } }
        }
        35 {
            $base = 'SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces'
            foreach ($i in [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($base).GetSubKeyNames()) {
                New-SCARegSpec "$base\$i" 'NetbiosOptions' $(if ($d) { 0 } else { 2 })
            }
        }
    }
}

function Get-SCAFeatureState([string]$State) { if ($State -like 'Enable*') { 'Enabled' } else { 'Disabled' } }

# Reads the live state for exactly the address of a spec item
function Get-SCALiveItem($Spec) {
    switch ($Spec.Kind) {
        'RegValue' { Get-SCARegValue $Spec.Path $Spec.Name }
        'Service' { Get-SCAServiceState $Spec.Name }
        'FirewallProfile' { [pscustomobject]@{ Kind = 'FirewallProfile'; Name = $Spec.Name; Enabled = [string](Get-NetFirewallProfile -Name $Spec.Name).Enabled } }
        'WindowsFeature' {
            $f = Get-WindowsOptionalFeature -Online -FeatureName $Spec.Name -ErrorAction SilentlyContinue
            [pscustomobject]@{ Kind = 'WindowsFeature'; Name = $Spec.Name; State = $(if ($f) { [string]$f.State } else { 'NotPresent' }) }
        }
        'SmbServer' {
            $c = Get-SmbServerConfiguration
            $s = [ordered]@{}
            foreach ($n in $Spec.Settings.PSObject.Properties.Name) { $s[$n] = [bool]$c.$n }
            [pscustomobject]@{ Kind = 'SmbServer'; Settings = [pscustomobject]$s }
        }
        'VbrLinuxTrustPolicy' { Get-SCAState 19 }
        'VbrViProxyEncryption' { Get-SCAState 21 }
        default { $Spec }
    }
}

function Test-SCAMatch($Spec, $Live) {
    switch ($Spec.Kind) {
        'RegValue' {
            if (-not $Spec.Exists) { return -not $Live.Exists }
            if (-not $Live.Exists) { return [bool]$Spec.Optional }
            $accept = @(if ($Spec.AcceptData) { $Spec.AcceptData } else { $Spec.Data }) | ForEach-Object { [string]$_ }
            return [string]$Live.Data -in $accept
        }
        'Service' { return [bool]$Live.Exists -and $Live.StartType -in @($Spec.AcceptStartTypes ?? $Spec.StartType) }
        'FirewallProfile' { return $Live.Enabled -eq $Spec.Enabled }
        'WindowsFeature' { return (Get-SCAFeatureState $Live.State) -eq (Get-SCAFeatureState $Spec.State) }
        'SmbServer' {
            foreach ($p in $Spec.Settings.PSObject.Properties) { if ([bool]$Live.Settings.($p.Name) -ne [bool]$p.Value) { return $false } }
            return $true
        }
        'VbrLinuxTrustPolicy' { return $Live.Type -eq $Spec.Type }
        'VbrViProxyEncryption' {
            return ((@($Live.ProxiesWithoutEncryption | ForEach-Object Id) | Sort-Object) -join ',') -eq ((@($Spec.ProxiesWithoutEncryption | ForEach-Object Id) | Sort-Object) -join ',')
        }
        default { return $true }
    }
}

function Get-SCAItemLabel($Item) {
    switch ($Item.Kind) {
        'RegValue' { (($Item.Path -split '\\')[-2..-1] -join '\') + "\$($Item.Name)" }
        'Service' { "Service $($Item.Name)" }
        'FirewallProfile' { "Firewall $($Item.Name)" }
        'WindowsFeature' { "Feature $($Item.Name)" }
        'SmbServer' { 'SMB server' }
        'VbrLinuxTrustPolicy' { 'Linux trust policy' }
        'VbrViProxyEncryption' { 'VMware proxies without encryption' }
        default { $Item.Kind }
    }
}

function Format-SCAValue($Item) {
    switch ($Item.Kind) {
        'RegValue' { if ($Item.Exists) { [string]$Item.Data } else { '(not set)' } }
        'Service' { if ($Item.Exists) { $Item.StartType } else { '(not installed)' } }
        'FirewallProfile' { $Item.Enabled }
        'WindowsFeature' { Get-SCAFeatureState $Item.State }
        'SmbServer' { ($Item.Settings.PSObject.Properties | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ' ' }
        'VbrLinuxTrustPolicy' { $Item.Type }
        'VbrViProxyEncryption' { $n = @($Item.ProxiesWithoutEncryption | ForEach-Object Name); if ($n) { $n -join ', ' } else { '(none)' } }
        default { '' }
    }
}

# Compares live state with default and Veeam target for one ID
function Get-SCAAuditResult([int]$Id) {
    $r = [ordered]@{ Id = $Id; Name = $SCANames[$Id]; Status = $null; Note = $null; Diff = @(); Default = @() }
    if ($Id -in $SCAVeeamIds -and -not (Get-Command Get-VBRViProxy -ErrorAction SilentlyContinue)) {
        $r.Status = 'NoDefault'; $r.Note = 'Veeam PowerShell module not available on this system'
        return [pscustomobject]$r
    }
    try {
        $default = @(Get-SCASpec $Id Default)
        $unsupported = $default | Where-Object Kind -eq 'Unsupported'
        if ($unsupported) { $r.Status = 'NoDefault'; $r.Note = $unsupported.Text }
        else {
            $r.Default = $default
            $isDefault = $true
            foreach ($s in $default) {
                $live = Get-SCALiveItem $s
                if (-not (Test-SCAMatch $s $live)) {
                    $isDefault = $false
                    $r.Diff += [pscustomobject]@{ Label = Get-SCAItemLabel $s; Current = Format-SCAValue $live; Default = Format-SCAValue $s }
                }
            }
            $isTarget = $true
            foreach ($s in @(Get-SCASpec $Id Target)) {
                if ($s.Kind -eq 'Unsupported') { $isTarget = $false; continue }
                if (-not (Test-SCAMatch $s (Get-SCALiveItem $s))) { $isTarget = $false }
            }
            $r.Status = if ($isDefault -and $isTarget) { 'DefaultIsTarget' } elseif ($isDefault) { 'Default' } elseif ($isTarget) { 'Hardened' } else { 'Modified' }
            if (-not ($script:SCABaseline -and $script:SCABaseline.ContainsKey($Id)) -and $SCAAssumed.ContainsKey($Id)) { $r.Note = "[assumed] $($SCAAssumed[$Id])" }
        }
    }
    catch { $r.Status = 'Error'; $r.Note = $_.Exception.Message }
    [pscustomobject]$r
}

function Invoke-SCAAudit([int[]]$Ids = $SCAScriptIds) {
    $os = Get-SCAOsInfo
    Write-Host "Audit against defaults - $($os.Label) (build $($os.Build))" -ForegroundColor Green
    if ($script:SCABaselineFile) { Write-Host "Defaults for IDs $(($script:SCABaseline.Keys | Sort-Object) -join ',') taken from baseline $($script:SCABaselineFile)" -ForegroundColor Green }
    Write-Host ""
    $text = @{
        DefaultIsTarget = @('Default (= Veeam target)', 'Green'); Default = @('Windows default', 'Green')
        Hardened = @('Hardened (Veeam target)', 'Yellow'); Modified = @('MODIFIED (neither default nor Veeam target)', 'Magenta')
        NoDefault = @('no default available', 'DarkGray'); Error = @('could not be checked', 'Red')
    }
    foreach ($id in $Ids) {
        $r = Get-SCAAuditResult $id
        Write-Host ('{0:D2} - {1}: ' -f $r.Id, $r.Name) -NoNewline
        Write-Host $text[$r.Status][0] -ForegroundColor $text[$r.Status][1]
        foreach ($d in $r.Diff) { Write-Host "     $($d.Label): $($d.Current)  (default: $($d.Default))" -ForegroundColor DarkGray }
        if ($r.Note) { Write-Host "     $($r.Note)" -ForegroundColor DarkGray }
    }
}

function Resolve-SCAIdSelection([string[]]$Selection) {
    $Selection = @($Selection | ForEach-Object { $_ -split '[,\s]+' } | Where-Object { $_ })
    if ($Selection -contains 'all') { return $SCAScriptIds | Where-Object { $_ -ne 32 } }
    foreach ($sel in $Selection) {
        if ($sel -match '^\d+$' -and [int]$sel -in $SCAScriptIds) { [int]$sel }
        else { Write-Host "Invalid or non-scripted ID '$sel'" -ForegroundColor Yellow }
    }
}

function Invoke-SCAResetToDefault([string[]]$Selection, [switch]$NoPrompt) {
    $plan = foreach ($id in (Resolve-SCAIdSelection $Selection)) {
        $r = Get-SCAAuditResult $id
        if ($r.Status -in 'Default', 'DefaultIsTarget') { continue }
        if ($r.Status -in 'NoDefault', 'Error') { Write-Host ('{0:D2} - {1}: skipped - {2}' -f $r.Id, $r.Name, $r.Note) -ForegroundColor DarkGray; continue }
        $r
    }
    if (-not $plan) { Write-Host "Nothing to reset - all selected IDs are at their default." -ForegroundColor Green; return }

    # Preview: current -> default
    Write-Host ""
    Write-Host "Planned changes (current -> default):" -ForegroundColor Green
    foreach ($r in $plan) {
        Write-Host ('{0:D2} - {1}' -f $r.Id, $r.Name)
        foreach ($d in $r.Diff) { Write-Host "     $($d.Label): $($d.Current) -> $($d.Default)" }
        if ($r.Note) { Write-Host "     $($r.Note)" -ForegroundColor DarkGray }
        if ($r.Id -eq 9 -and ($r.Default | Where-Object { $_.Kind -eq 'WindowsFeature' -and $_.State -eq 'Enabled' })) {
            Write-Host "     WARNING: the default of this OS build re-enables SMBv1" -ForegroundColor Red
        }
    }
    Write-Host ""
    if (-not $NoPrompt) {
        $confirm = Read-Host "Reset these settings to default? (y/N)"
        if ($confirm -notmatch '^(y|j)') { return }
    }

    # Snapshot of the current state, so the reset itself can be undone
    $store = Join-Path $UndoStore ('reset-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
    foreach ($r in $plan) {
        if (-not (Save-SCAUndoSnapshot $r.Id $r.Name -Store $store)) { Write-Host ('Skipped ID {0:D2} - no undo snapshot' -f $r.Id) -ForegroundColor Red; continue }
        Write-Host ('Resetting ID {0:D2} - {1}...' -f $r.Id, $r.Name) -NoNewline
        $errors = @()
        foreach ($s in $r.Default) {
            try { Restore-SCAItem $s $null }
            catch { $errors += "$(Get-SCAItemLabel $s): $($_.Exception.Message)" }
        }
        $check = Get-SCAAuditResult $r.Id
        if (-not $errors -and $check.Status -in 'Default', 'DefaultIsTarget') { Write-Host "OK" -ForegroundColor Green }
        else {
            Write-Host "INCOMPLETE" -ForegroundColor Red
            $errors | ForEach-Object { Write-Host "    Error: $_" -ForegroundColor Red }
            $check.Diff | ForEach-Object { Write-Host "    Still different: $($_.Label): $($_.Current) (default: $($_.Default))" -ForegroundColor Yellow }
        }
        if ($r.Id -in 7, 10) { Write-Host "    Note: values that New-Item -Force wiped in this key earlier cannot be derived from defaults" -ForegroundColor DarkGray }
        Write-SCAPostNotes $r.Id
    }
    Write-Host ""
    Write-Host "To undo this reset:" -ForegroundColor Cyan
    Write-Host "  pwsh -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Undo all -UndoStore `"$store`"" -ForegroundColor Cyan
}

function Show-SCAResetMenu {
    Invoke-SCAAudit
    Write-Host ""
    $sel = Read-Host "Enter ID(s) to reset to default (e.g. 1,3,10), 'all', or press Enter to cancel"
    if ($sel) { Invoke-SCAResetToDefault $sel }
}

# Reads the live state of all baseline IDs on a clean reference system
function Export-SCABaseline([string]$Path) {
    $os = Get-SCAOsInfo
    $items = [ordered]@{}
    foreach ($id in $SCABaselineIds) {
        # Address template: the built-in default spec, or the Veeam target where no default is known (ID 34 on new builds)
        $template = @(Get-SCASpec $id Default -BuiltIn)
        if ($template | Where-Object Kind -eq 'Unsupported') { $template = @(Get-SCASpec $id Target) }
        # KeyExists of the live items marks keys missing on the reference system -> reset removes them again if empty
        try { $items["$id"] = @(foreach ($t in $template) { Get-SCALiveItem $t }) }
        catch { Write-Host ('ID {0:D2} not exported: {1}' -f $id, $_.Exception.Message) -ForegroundColor Yellow }
    }
    [pscustomobject]@{ Created = (Get-Date).ToString('s'); Computer = $env:COMPUTERNAME; Os = $os; Items = $items } |
        ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $Path -Encoding UTF8
    Write-Host "Baseline of $($os.Label) (build $($os.Build)) written to $Path" -ForegroundColor Green
    Write-Host "Make sure this system is a CLEAN install - every value is used as 'default' later." -ForegroundColor Yellow
}

function Import-SCABaseline([string]$Path) {
    $b = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    $os = Get-SCAOsInfo
    if ([int]$b.Os.Build -ne $os.Build -or [bool]$b.Os.IsServer -ne $os.IsServer) {
        Write-Host "WARNING: baseline is from $($b.Os.Label) (build $($b.Os.Build)), this system is $($os.Label) (build $($os.Build))" -ForegroundColor Yellow
    }
    $script:SCABaseline = @{}
    foreach ($p in $b.Items.PSObject.Properties) { $script:SCABaseline[[int]$p.Name] = @($p.Value) }
    $script:SCABaselineFile = $Path
}

function Import-SCAVeeamModule {
    if (Get-Module Veeam.Backup.PowerShell) { return }
    if (-not (Get-Service VeeamBackupSvc -ErrorAction SilentlyContinue)) {
        Write-Host "Veeam Backup Service not found - IDs 19/21/32 are skipped" -ForegroundColor DarkGray
        return
    }
    try {
        $env:PSModulePath += "$([System.IO.Path]::PathSeparator)$([Environment]::GetEnvironmentVariable('PSModulePath', 'Machine'))"
        Import-Module Veeam.Backup.PowerShell -DisableNameChecking -ErrorAction Stop
    }
    catch { Write-Host "Veeam PowerShell module not loaded - IDs 19/21/32 are skipped" -ForegroundColor Yellow }
}

if ($Baseline) { Import-SCABaseline $Baseline }
elseif (-not $ExportBaseline -and $PSScriptRoot) {
    # Auto-load a baseline of the same OS and build lying next to the script
    $os = Get-SCAOsInfo
    $auto = Get-ChildItem -LiteralPath $PSScriptRoot -Filter ('SCA-Baseline_{0}_build{1}_*.json' -f ($os.Label -replace '\s', ''), $os.Build) -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($auto) {
        Write-Host "Using baseline $($auto.Name) (found next to the script)" -ForegroundColor DarkGray
        Import-SCABaseline $auto.FullName
    }
}

# Standalone modes: no analyzer run, Veeam service optional
if ($ExportBaseline) {
    if (-not $OutFile) {
        $os = Get-SCAOsInfo
        $OutFile = Join-Path (Get-Location) ('SCA-Baseline_{0}_build{1}_{2}.json' -f ($os.Label -replace '\s', ''), $os.Build, $env:COMPUTERNAME)
    }
    Export-SCABaseline $OutFile
    exit
}
if ($Audit -or $ResetToDefault -or $Undo) {
    if (-not ($Undo -and $Undo -contains 'list')) { Import-SCAVeeamModule }
    if ($Audit) { Invoke-SCAAudit }
    if ($ResetToDefault) { Invoke-SCAResetToDefault $ResetToDefault -NoPrompt:$Force }
    if ($Undo) { Invoke-SCAUndo $Undo }
    exit
}

#endregion ---------- Default extension ----------

# Validate environment before proceeding
Write-Host "Validating environment..." -ForegroundColor Cyan

# Check for Veeam Backup Service presence
$backupService = Get-Service VeeamBackupSvc -ErrorAction SilentlyContinue
if (-not $backupService) {
    Write-Host "ERROR: Veeam Backup Service not detected on this machine." -ForegroundColor Red
    Write-Host "Ensure you are running this script on the Veeam Backup Server itself." -ForegroundColor Red
    exit 1
}

# Check if service is running
if ($backupService.Status -ne "Running") {
    Write-Host "ERROR: Veeam Backup Service is not running (Status: $($backupService.Status))." -ForegroundColor Red
    Write-Host "Start the VeeamBackupSvc service and try again." -ForegroundColor Red
    exit 1
}

# Import Veeam PowerShell module
Write-Host "Importing Veeam PowerShell module..." -ForegroundColor Cyan
$path = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
$env:PSModulePath += "$([System.IO.Path]::PathSeparator)$path"
$veeamPSModule = Get-Module -ListAvailable | Where-Object { $_.Name -match "Veeam.Backup.PowerShell" }

if (-not $veeamPSModule) {
    Write-Host "ERROR: Veeam PowerShell module not found. Is Veeam B&R installed correctly?" -ForegroundColor Red
    exit 1
}

try {
    Import-Module $veeamPSModule.Path -DisableNameChecking -ErrorAction Stop
    Write-Host "Veeam PowerShell module imported successfully" -ForegroundColor Green
}
catch {
    Write-Host "ERROR: Failed to import Veeam PowerShell module" -ForegroundColor Red
    Write-Host "Error details: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

# This function collects current status and prints out a compliance report
function Get-VBRComplianceReport
{
    Write-host "Initiating Analyzer and collecting compliance status..." -ForegroundColor Cyan

    # Trigger S&CA session
    $analyzerJob = Start-VBRSecurityComplianceAnalyzer
    
    # Note: Results retrieved via retry loop instead
    # Wait for analyzer job to complete (max 60 seconds) - normally takes about ~10 seconds
    $timeout = 60
    $elapsed = 0
    Write-Host "Waiting for analyzer to complete..." -NoNewline
    
    while ($analyzerJob.IsCompleted -eq $false -and $elapsed -lt $timeout) {
        Start-Sleep -Seconds 2
        $elapsed += 2
        Write-Host "." -NoNewline
        
        # Re-query the job status
        $analyzerJob = Get-VBRSession | Where-Object { $_.Id -eq $analyzerJob.Id } | Select-Object -First 1
    }
    
    if ($analyzerJob.IsCompleted) {
        Write-Host " Done" -ForegroundColor Green
    } else {
        Write-Host ""
    }
    
    # Retrieve analyzer results with retry logic (up to 5 attempts with 15-second delays)
    Write-Host "Retrieving compliance results..." -ForegroundColor Cyan
    $AnalyzerResult = Get-VBRSecurityComplianceAnalyzerResults
    $resultCount = ($AnalyzerResult | Measure-Object).Count
    
    if ($resultCount -eq 0) {
        for ($retryCount = 1; $retryCount -le 5; $retryCount++) {
            Write-Host "  Waiting for results (attempt $retryCount/5)..." -ForegroundColor Cyan
            Start-Sleep -Seconds 15
            
            $AnalyzerResult = Get-VBRSecurityComplianceAnalyzerResults
            $resultCount = ($AnalyzerResult | Measure-Object).Count
            
            if ($resultCount -gt 0) {
                Write-Host "  Results retrieved successfully ($resultCount items)" -ForegroundColor Green
                break
            }
        }
        
        if ($resultCount -eq 0) {
            Write-Host "ERROR: Unable to retrieve analyzer results after multiple attempts." -ForegroundColor Red
            Write-Host "Try running the script again or check Veeam Backup service logs." -ForegroundColor Red
        }
    } else {
        Write-Host "Results retrieved successfully ($resultCount items)" -ForegroundColor Green
    }

    $Recommendations = @(
        [Ordered]@{ 
            Id = 1
            Name = "Remote Desktop Services (TermService) should be disabled"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "RemoteDesktopServiceDisabled"}).Status
            Remediation = "Script"
        }
        [Ordered]@{ 
            Id = 2
            Name = "Remote Registry service (RemoteRegistry) should be disabled"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "RemoteRegistryDisabled"}).Status
            Remediation = "Script"
        }
        [Ordered]@{ 
            Id = 3
            Name = "Windows Remote Management (WinRM) service should be disabled"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "WinRmServiceDisabled"}).Status
            Remediation = "Script"
        }
        [Ordered]@{ 
            Id = 4
            Name = "Windows Firewall should be enabled"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "FirewallEnabled"}).Status
            Remediation = "Script"
        }
        [Ordered]@{ 
            Id = 5
            Name = "WDigest credentials caching should be disabled"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "WDigestNotStorePasswordsInMemory"}).Status
            Remediation = "Script"
        }
        [Ordered]@{ 
            Id = 6
            Name = "Web Proxy Auto-Discovery service (WinHttpAutoProxySvc) should be disabled"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "WebProxyAutoDiscoveryDisabled"}).Status
            Remediation = "Script"
        }
        [Ordered]@{ 
            Id = 7
            Name = "Deprecated versions of SSL and TLS should be disabled"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "OutdatedSslAndTlsDisabled"}).Status
            Remediation = "Script"
        }
        [Ordered]@{ 
            Id = 8
            Name = "Windows Script Host should be disabled"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "WindowsScriptHostDisabled"}).Status
            Remediation = "Script"
        }
        [Ordered]@{
            Id = 9
            Name = "SMBv1 protocol should be disabled"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "SMB1ProtocolDisabled"}).Status
            Remediation = "Script"
        }
        [Ordered]@{ 
            Id = 10
            Name = "Link-Local Multicast Name Resolution (LLMNR) should be disabled"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "LLMNRDisabled"}).Status
            Remediation = "Script"
        }
        [Ordered]@{ 
            Id = 11
            Name = "SMBv3 signing and encryption should be enabled"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "CSmbSigningAndEncryptionEnabled"}).Status
            Remediation = "Script"
        }
        [Ordered]@{ 
            Id = 12
            Name = "MFA for the backup console should be enabled"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "MfaEnabledInBackupConsole"}).Status
            Remediation = "Manual"
        }
        [Ordered]@{ 
            Id = 13
            Name = "Immutable or offline (air gapped) media should be used"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "ImmutableOrOfflineMediaPresence"}).Status
            Remediation = "Manual"
        }
        [Ordered]@{ 
            Id = 14
            Name = "Password loss protection should be enabled"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "LossProtectionEnabled"}).Status
            Remediation = "Manual"
        }
        [Ordered]@{ 
            Id = 15
            Name = "Backup server should not be a part of the production domain"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "BackupServerInProductionDomain"}).Status
            Remediation = "Manual"
        }
        [Ordered]@{ 
            Id = 16
            Name = "Email notifications should be enabled"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "EmailNotificationsEnabled"}).Status
            Remediation = "Manual"
        }
        [Ordered]@{ 
            Id = 17
            Name = "All backups should have at least one copy (the 3-2-1 backup rule)"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "ContainBackupCopies"}).Status
            Remediation = "Manual"
        }
        [Ordered]@{ 
            Id = 18
            Name = "Reverse incremental backup mode is deprecated and should be avoided"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "ReverseIncrementalInUse"}).Status
            Remediation = "Manual"
        }
        [Ordered]@{ 
            Id = 19
            Name = "Unknown Linux servers should not be trusted automatically"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "ManualLinuxHostAuthentication"}).Status
            Remediation = "Script"
        }
        [Ordered]@{ 
            Id = 20
            Name = "The configuration backup must not be stored on the backup server"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "ConfigurationBackupRepositoryNotLocal"}).Status
            Remediation = "Manual"
        }
        [Ordered]@{ 
            Id = 21
            Name = "Host to proxy traffic encryption should be enabled for the Network transport mode"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "ViProxyTrafficEncrypted"}).Status
            Remediation = "Script"
        }
        [Ordered]@{ 
            Id = 22
            Name = "Hardened repositories should not be hosted in virtual machines"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "HardenedRepositoryNotVirtual"}).Status
            Remediation = "Manual"
        }
        [Ordered]@{ 
            Id = 23
            Name = "Network traffic encryption should be enabled in the backup network"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "TrafficEncryptionEnabled"}).Status
            Remediation = "Manual"
        }
        [Ordered]@{ 
            Id = 24
            Name = "Linux servers should have password-based authentication disabled"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "LinuxServersUsingSSHKeys"}).Status
            Remediation = "Manual"
        }
        [Ordered]@{ 
            Id = 25
            Name = "Backup services should be running under the LocalSystem account"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "BackupServicesUnderLocalSystem"}).Status
            Remediation = "Manual"
        }
        [Ordered]@{ 
            Id = 26
            Name = "Configuration backup should be enabled and use encryption"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "ConfigurationBackupEnabledAndEncrypted"}).Status
            Remediation = "Manual"
        }
        [Ordered]@{ 
            Id = 27
            Name = "Credentials and encryption passwords should be rotated at least annually"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "PasswordsRotation"}).Status
            Remediation = "Manual"
        }
        [Ordered]@{ 
            Id = 28
            Name = "Hardened repositories should have the SSH Server disabled"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "HardenedRepositorySshDisabled"}).Status
            Remediation = "Manual"
        }
        [Ordered]@{ 
            Id = 29
            Name = "S3 Object Lock in the Governance mode does not provide true immutability"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "OsBucketsInComplianceMode"}).Status
            Remediation = "Manual"
        }
        [Ordered]@{ 
            Id = 30
            Name = "Backup jobs to cloud repositories should use encryption"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "JobsTargetingCloudRepositoriesEncrypted"}).Status
            Remediation = "Manual"
        }
        [Ordered]@{ 
            Id = 31
            Name = "Latest product updates should be installed"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "BackupServerUpToDate"}).Status
            Remediation = "Manual"
        }
        [Ordered]@{ 
            Id = 32
            Name = "PostgreSQL server should be configured with recommended settings"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "PostgreSqlUseRecommendedSettings"}).Status
            Remediation = "Script"
        }
        [Ordered]@{ 
            Id = 33
            Name = "Hardened repositories should not be used as backup proxy servers"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "HardenedRepositoryNotContainsNBDProxies"}).Status
            Remediation = "Manual"
        }
        [Ordered]@{ 
            Id = 34
            Name = "Local Security Authority Server Service (LSASS) should be set to run as a protected process"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "LsassProtectedProcess"}).Status
            Remediation = "Script"
        }
        [Ordered]@{ 
            Id = 35
            Name = "NetBIOS protocol should be disabled on all network interfaces"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "NetBiosDisabled"}).Status
            Remediation = "Script"
        }
        [Ordered]@{ 
            Id = 36
            Name = "Credential Guard should be enabled"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "CredentialsGuardConfigured"}).Status
            Remediation = "Manual"
        }
        [Ordered]@{ 
            Id = 37
            Name = "Backup encryption passwords should follow length and complexity recommendations"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "EncryptionPasswordsComplexityRules"}).Status
            Remediation = "Manual"
        }
        [Ordered]@{ 
            Id = 38
            Name = "Saved credentials should follow password length and complexity recommendations"
            Status = ($AnalyzerResult | Where-Object {$_.Type -eq "CredentialsPasswordsComplexityRules"}).Status
            Remediation = "Manual"
        }

    ) 

    # Formatting and better structure for future updates
    $Summary = $Recommendations | ForEach-Object {
        if ($_.Id -lt 10) { $CleanID = "0"+$_.Id } else { $CleanID = $_.Id }
        [PSCustomObject]@{
            Id = $CleanID
            Name = $_.Name
            Status = $_.Status
            Remediation = $_.Remediation
        } 
    }

    # Print out current status report
    Clear-Host
    Write-Host "Report:" -ForegroundColor Green
    Write-Host ""
    foreach ($Recommendation in $Summary)
    {
        switch ($Recommendation.Status)
        {
            "UnableToCheck"
                { Write-Host $Recommendation.Id "-" $Recommendation.Name ": " -NoNewline; Write-Host "Unable to detect" -ForegroundColor Yellow }
            {$Recommendation.Status -eq "Ok"}
                { Write-Host $Recommendation.Id "-" $Recommendation.Name ": " -NoNewline; Write-Host "Passed" -ForegroundColor Green }
            "Suppressed"
                { Write-Host $Recommendation.Id "-" $Recommendation.Name ": " -NoNewline; Write-Host "Suppressed" -ForegroundColor DarkGray }
            default
                { Write-Host $Recommendation.Id "-" $Recommendation.Name ": " -NoNewline; if($Recommendation.Remediation -eq "Script") {Write-Host "Not implemented" -ForegroundColor Red -NoNewline; Write-Host " (Use 'Apply configurations' option to fix)" -ForegroundColor Yellow} else {Write-Host "Not implemented" -ForegroundColor Red;} }
        }
    }
    return $Summary
}

# This function sets defined practice ID configuration on a server into a recommended state
function Set-VBRComplianceRecommendations($id)
{
    switch ([int]$id){
        1 {
            Write-host "Disabling Remote Desktop Services (TermService)..." -NoNewline
            Try {
                Set-Service "TermService" -StartupType "Disabled" -ErrorAction SilentlyContinue    
                Write-host "OK (Reboot required)" -ForegroundColor Green
            } 
            Catch {Write-host "Failed" -ForegroundColor Red}
        }
        2 {
            Write-host "Disabling Remote Registry service (RemoteRegistry)..." -NoNewline
            Try {
                Stop-Service "RemoteRegistry" -Force -ErrorAction SilentlyContinue
                Set-Service "RemoteRegistry" -StartupType "Disabled" -ErrorAction SilentlyContinue
                Write-host "OK" -ForegroundColor Green
            } 
            Catch {Write-host "Failed" -ForegroundColor Red}
        }
        3 {
            Write-host "Disabling Windows Remote Management (WinRM) service..." -NoNewline
            Try {
                Set-Service "WinRM" -StartupType "Disabled" -ErrorAction SilentlyContinue
                Write-host "OK (Reboot required)" -ForegroundColor Green
            } 
            Catch {Write-host "Failed" -ForegroundColor Red}
        }
        4 {
            Write-host "Enabling Windows Firewall..." -NoNewline
            Try {
                Set-NetFirewallProfile -All -Enabled "True" -ErrorAction SilentlyContinue
                Write-host "OK" -ForegroundColor Green
            } 
            Catch {Write-host "Failed" -ForegroundColor Red}
        }
        5 {
            Write-host "Disabling WDigest credentials caching..." -NoNewline
            Try {
                Remove-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential" -ErrorAction Ignore
                Write-host "OK (Reboot required)" -ForegroundColor Green
            } 
            Catch {Write-host "Failed" -ForegroundColor Red}
        }
        6 {
            Write-host "Disabling Web Proxy Auto-Discovery service (WinHttpAutoProxySvc)..." -NoNewline
            Try {
                Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\WinHttpAutoProxySvc" -Name "Start" -Value 4
                
                $winhttpPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp"
                if (-not (Test-Path $winhttpPath)) {
                    New-Item -Path $winhttpPath -Force | Out-Null
                }
                Set-ItemProperty -Path $winhttpPath -Name "DisableWpad" -Value 1 -Type DWord -Force
                
                Write-host "OK (Reboot required)" -ForegroundColor Green
            } 
            Catch {Write-host "Failed" -ForegroundColor Red}
        }
        7 {
            Write-host "Disabling deprecated versions of SSL and TLS..." -NoNewline
            Try {
                New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 2.0\Server' -Force -ErrorAction SilentlyContinue | Out-Null
                New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 2.0\Server' -name 'Enabled' -value '0' -PropertyType 'DWORD' -Force -ErrorAction SilentlyContinue | Out-Null
                New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 2.0\Server' -name 'DisabledByDefault' -value 1 -PropertyType 'DWORD' -Force -ErrorAction SilentlyContinue | Out-Null
                New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 2.0\Client' -Force | Out-Null
                New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 2.0\Client' -name 'Enabled' -value '0' -PropertyType 'DWORD' -Force -ErrorAction SilentlyContinue | Out-Null
                New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 2.0\Client' -name 'DisabledByDefault' -value 1 -PropertyType 'DWORD' -Force -ErrorAction SilentlyContinue | Out-Null
            
                New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Server' -Force -ErrorAction SilentlyContinue | Out-Null
                New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Server' -name 'Enabled' -value '0' -PropertyType 'DWORD' -Force -ErrorAction SilentlyContinue | Out-Null
                New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Server' -name 'DisabledByDefault' -value 1 -PropertyType 'DWORD' -Force -ErrorAction SilentlyContinue| Out-Null
                New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Client' -Force -ErrorAction SilentlyContinue | Out-Null
                New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Client' -name 'Enabled' -value '0' -PropertyType 'DWORD' -Force -ErrorAction SilentlyContinue | Out-Null
                New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Client' -name 'DisabledByDefault' -value 1 -PropertyType 'DWORD' -Force -ErrorAction SilentlyContinue | Out-Null
            
                New-Item -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server' -Force -ErrorAction SilentlyContinue | Out-Null
                New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server' -Force -ErrorAction SilentlyContinue | Out-Null
                New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server' -name 'Enabled' -value '0' -PropertyType 'DWORD' -Force -ErrorAction SilentlyContinue | Out-Null
                New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server' -name 'DisabledByDefault' -value 1 -PropertyType 'DWORD' -Force -ErrorAction SilentlyContinue | Out-Null
                New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Client' -Force -ErrorAction SilentlyContinue | Out-Null
                New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Client' -name 'Enabled' -value '0' -PropertyType 'DWORD' -Force -ErrorAction SilentlyContinue | Out-Null
                New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Client' -name 'DisabledByDefault' -value 1 -PropertyType 'DWORD' -Force -ErrorAction SilentlyContinue | Out-Null
            
                New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server' -Force -ErrorAction SilentlyContinue | Out-Null
                New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server' -name 'Enabled' -value '0' -PropertyType 'DWORD' -Force -ErrorAction SilentlyContinue | Out-Null
                New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server' -name 'DisabledByDefault' -value 1 -PropertyType 'DWORD' -Force -ErrorAction SilentlyContinue | Out-Null
                New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Client' -Force -ErrorAction SilentlyContinue | Out-Null
                New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Client' -name 'Enabled' -value '0' -PropertyType 'DWORD' -Force -ErrorAction SilentlyContinue | Out-Null
                New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Client' -name 'DisabledByDefault' -value 1 -PropertyType 'DWORD' -Force -ErrorAction SilentlyContinue | Out-Null
                
                Write-host "OK (Reboot required)" -ForegroundColor Green
            } 
            Catch {Write-host "Failed" -ForegroundColor Red}
        }
        8 {
            Write-host "Disabling Windows Script Host..." -NoNewline
            Try {
                New-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings" -Name "Enabled" -PropertyType "DWORD" -Value "0" -Force -ErrorAction SilentlyContinue | Out-Null
                Write-host "OK" -ForegroundColor Green
            } 
            Catch {Write-host "Failed" -ForegroundColor Red}
        }
        9 {
            Write-host "Disabling SMBv1 protocol..." -NoNewline
            Try {
                Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction SilentlyContinue | Out-Null
                Disable-WindowsOptionalFeature -Online -FeatureName "SMB1Protocol" -NoRestart -ErrorAction SilentlyContinue | Out-Null 
                Write-host "OK (Reboot required)" -ForegroundColor Green
            } 
            Catch {Write-host "Failed" -ForegroundColor Red}
        }
        10 {
            Write-host "Disabling Link-Local Multicast Name Resolution (LLMNR)..." -NoNewline
            Try {
                New-Item "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT" -Name "DNSClient" -Force -ErrorAction SilentlyContinue | Out-Null
                New-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name "EnableMultiCast" -Value "0" -PropertyType "DWORD" -Force -ErrorAction SilentlyContinue | Out-Null
                Write-host "OK (Reboot required)" -ForegroundColor Green
            } 
            Catch {Write-host "Failed" -ForegroundColor Red}
        }
        11 {
            Write-host "Enabling SMBv3 signing and encryption..." -NoNewline
            Try {
                Set-SmbServerConfiguration -EncryptData $true -Force -ErrorAction SilentlyContinue
                Set-SmbServerConfiguration -EnableSecuritySignature $true -Force -ErrorAction SilentlyContinue
                Set-SmbServerConfiguration -RequireSecuritySignature $true -Force -ErrorAction SilentlyContinue
                Write-host "OK" -ForegroundColor Green
            } 
            Catch {Write-host "Failed" -ForegroundColor Red}
        }
        19 {
            Write-host "Setting unknown Linux servers trust settings..." -NoNewline
            Try {
                Set-VBRLinuxTrustedHostPolicy -Type "KnownHosts"
                Write-host "OK" -ForegroundColor Green
            } 
            Catch {Write-host "Failed" -ForegroundColor Red}
        }
        21 {
            Write-host "Setting host to proxy traffic encryption in Network transport mode..." -NoNewline
            Try {
                Get-VBRViProxy | Where-Object {$_.UseSSL -ne $True} | Set-VBRViProxy -EnableHostToProxyEncryption -ErrorAction SilentlyContinue
                Write-host "OK" -ForegroundColor Green
            } 
            Catch {Write-host "Failed" -ForegroundColor Red}
        }
        32 {
            Write-host "Setting recommended PostgreSQL settings (applies to local instances only)..." -NoNewline
            Try {
                Set-VBRPSQLDatabaseServerLimits -WA 0
                Write-host "OK (Reboot required)" -ForegroundColor Green
            } 
            Catch {Write-host "Failed" -ForegroundColor Red}
        }
        34 {
            Write-host "Making LSASS to run as a protected process..." -NoNewline
            Try {
                if ($env:firmware_type -eq "UEFI") { Set-ItemProperty -Path "HKLM:SYSTEM\CurrentControlSet\Control\Lsa" -Name "RunAsPPL" -Value 1 }
                else { Set-ItemProperty -Path "HKLM:SYSTEM\CurrentControlSet\Control\Lsa" -Name "RunAsPPL" -Value 2 }
                Write-host "OK" -ForegroundColor Green
            } 
            Catch {Write-host "Failed" -ForegroundColor Red}
        }
        35 {
            Write-host "Disabling NETBIOS on all network interfaces..." -NoNewline
            Try {
                $interfaces = Get-ChildItem "HKLM:SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces" | Select -ExpandProperty PSChildName
                Foreach($interface in $interfaces) { Set-ItemProperty -Path "HKLM:SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\$interface" -Name "NetbiosOptions" -Value 2 }
                Write-host "OK" -ForegroundColor Green
            } 
            Catch {Write-host "Failed" -ForegroundColor Red}
        }
        36 {
            Write-host "For Credential Guard, please perform manual changes as per Security & Compliance Analyzer User's Guide." -ForegroundColor Cyan
            Write-host "Reference: https://helpcenter.veeam.com/docs/vbr/userguide/best_practices_analyzer.html?ver=13" -ForegroundColor Cyan
        }

        default {Write-host "Unknown recommendation ID"}
    }
}

# This function draws main menu
function Get-VeeamMenu
{
    Write-host ""
    Write-host "Available actions:" -ForegroundColor Green
    Write-host ""
    Write-host "1  : Refresh compliance report"
    if ($RemediationCount -gt 0) {Write-host "2  : Apply ALL recommended configurations " -NoNewline; Write-host "(total:$RemediationCount)" -ForegroundColor Yellow } else {Write-host "2  : Apply all recommended security & compliance configurations"}
    Write-host "3  : Apply selected configuration only..."
    Write-host "4  : Undo applied configurations... " -NoNewline; Write-host "(snapshots: $(@(Get-SCASnapshotFiles).Count))" -ForegroundColor DarkGray
    Write-host "5  : Audit settings against Windows defaults"
    Write-host "6  : Reset selected settings to Windows default..."
    Write-host "0  : Exit"
    Write-host ""
}

# Trigger execution
Write-Host "Validating user permissions..."
try {
    Start-VBRSecurityComplianceAnalyzer
} 
catch {
    if ($Error[0].Exception.Message -match "MFA-enabled") {
        Write-Host "Unable to connect to the server with MFA-enabled user account. Consider KB4535 (https://www.veeam.com/kb4535)." -ForegroundColor Red
        Exit
    }
    else {
        Write-Host "Failed to start Security & Compliance Analyzer" -ForegroundColor Red
        Exit
    }
}

$Report = Get-VBRComplianceReport
do 
{
    $RemediationActions = $Report | Where-Object {$_.Remediation -eq "Script" -and $_.Status -eq "Violation"}
    $RemediationCount = ($RemediationActions | Measure-Object).count

    Get-VeeamMenu
    $choice = Read-host "Select action to perform"
    Write-host ""

    switch ($choice)
    {
        0 { break }
        1 { $Report = Get-VBRComplianceReport }
        2 {
            foreach ($Action in $RemediationActions) {
                if (Save-SCAUndoSnapshot $Action.ID $Action.Name) { Set-VBRComplianceRecommendations $Action.ID }
                else { Write-host "Skipped ID $($Action.ID) - no undo snapshot" -ForegroundColor Red }
            }
        }
        3 {
            $ActionID = Read-Host "Enter recommendation ID"
            if ($Remediationactions.id -contains $ActionID) {
                $ActionName = ($Remediationactions | Where-Object { $_.Id -eq $ActionID }).Name
                if (Save-SCAUndoSnapshot $ActionID $ActionName) { Set-VBRComplianceRecommendations $ActionID }
                else { Write-host "Skipped ID $ActionID - no undo snapshot" -ForegroundColor Red }
            } else {
                $matchedReport = $Report | Where-Object { $_.Id -eq $ActionID -or $_.Id -eq ([int]$ActionID).ToString("00") }
                if ($matchedReport -and $matchedReport.Status -eq "UnableToCheck") {
                    Write-host "Selected configuration ID does not need to be applied." -ForegroundColor Yellow
                    Write-host "  This setting may already be applied at a system level by default." -ForegroundColor Cyan
                } elseif ($matchedReport -and $matchedReport.Status -eq "Ok") {
                    Write-host "Selected configuration ID is already compliant (Passed)." -ForegroundColor Green
                } else {
                    Write-host "Selected configuration ID does not need to be applied or manual only" -ForegroundColor Red
                    Write-host "Refer to https://helpcenter.veeam.com/docs/vbr/userguide/best_practices_analyzer.html?ver=13" -ForegroundColor Red
                }
            }
        }
        4 { Show-SCAUndoMenu }
        5 { Invoke-SCAAudit }
        6 { Show-SCAResetMenu }
        default { Write-host "Error: select correct action." -ForegroundColor Red}
    }
} until ($choice -eq 0)
