![You played KB4525. I play Reverse. Because even hardening deserves an Undo button.](docs/images/banner.jpg)

# Playing the Reverse Card on KB4525

*Because even hardening deserves an Undo button.*

Undo, audit and reset for the **Veeam Security & Compliance Analyzer** hardening script from [KB4525](https://www.veeam.com/kb4525) (version 1.93, Veeam Backup & Replication 13).

> [!WARNING]
> **Test in a lab first, keep console access to the server and create a VBR configuration backup before you apply or undo anything.**
> An undo also removes protection. Only bring back what you need.

## Why

The KB4525 script applies hardening settings to a Windows-based backup server and changes services, protocols and registry values. It has no undo option, so you have to revert changes by hand and need to know the previous values.

We have seen this with customers: all recommendations were applied at once, and afterwards things started to behave strangely, for example the WinHTTP proxy (ID 6 disables the `WinHttpAutoProxySvc` service). Without the previous values, it is hard to tell which setting is responsible and to get back to a working state. A service provider describes a similar case in the [Veeam R&D Forums](https://forums.veeam.com/veeam-backup-replication-f2/security-and-compliance-analyser-breaks-networking-t102309.html): after running the script, a server lost its network connection, and ID 6 was the cause.

This version saves the affected settings before each change and can restore them. Veeam's remediation commands are unchanged.

## Features

- **Undo:** restores the state before hardening from a snapshot and verifies the result
- **Audit:** compares the current settings with the default and the Veeam target, read-only
- **Reset to default:** preview, confirmation and its own snapshot, so the reset can be undone too
- **Baseline export:** reads the defaults from a clean reference system
- If a snapshot fails, the recommendation is skipped
- The first snapshot per recommendation is kept, so the original state is not overwritten

16 of the 38 recommendations in the script can be applied automatically. These 16 are covered by the snapshot. The other 22 are manual.

## Requirements

- Veeam Backup & Replication 13 on Windows, run locally on the backup server
- PowerShell 7.0 or newer, started as administrator
- For the interactive menu: an account without MFA, see [KB4535](https://www.veeam.com/kb4535)

Undo, audit, reset and baseline export also run without the Veeam service. IDs 19 and 21 need the Veeam PowerShell module.

## First run

Windows blocks scripts downloaded from the internet, and the script does not run in Windows PowerShell 5.1. If you see `is not digitally signed. You cannot run this script on the current system`, open a console as administrator in the script folder, unblock the file and start it with PowerShell 7 (`pwsh`):

```powershell
Unblock-File .\SCA-Undo.ps1
pwsh -File .\SCA-Undo.ps1
```

Instead of `Unblock-File`, you can also right-click the file, open **Properties**, tick **Unblock** and confirm with **OK**:

![Unblock checkbox in the file properties](docs/images/03-unblock.png)

If your execution policy only allows signed scripts, use `pwsh -ExecutionPolicy Bypass -File .\SCA-Undo.ps1`. This applies to that single run only. A policy set by GPO still takes precedence.

## Usage

Run these commands in a PowerShell 7 console started as administrator.

```powershell
# Interactive menu
.\SCA-Undo.ps1

# Undo: list snapshots, restore selected IDs, restore everything
.\SCA-Undo.ps1 -Undo list
.\SCA-Undo.ps1 -Undo 6,8
.\SCA-Undo.ps1 -Undo all

# Audit against defaults (read-only)
.\SCA-Undo.ps1 -Audit

# Reset selected IDs to default (preview + confirmation)
.\SCA-Undo.ps1 -ResetToDefault 6,8,10

# Export a baseline on a clean Windows system
.\SCA-Undo.ps1 -ExportBaseline
```

If you can no longer reach the server remotely, run the undo from the local or VM console.

### Parameters

| Parameter | Description |
|---|---|
| `-Undo` | `list`, `all` or a list of IDs |
| `-Audit` | Compare settings with default and Veeam target |
| `-ResetToDefault` | `all` (without ID 32) or a list of IDs |
| `-Force` | Skip the confirmation of `-ResetToDefault` |
| `-ExportBaseline` | Export the current settings as baseline |
| `-OutFile` | File name for `-ExportBaseline` |
| `-Baseline` | Use a specific baseline file |
| `-UndoStore` | Snapshot folder (default `C:\ProgramData\Veeam\SCA-Undo`) |

A file named `SCA-Baseline_<OS>_build<nnnnn>_*.json` next to the script is loaded automatically if OS and build match. The repository contains one for Windows Server 2025 (build 26100), taken from a clean installation.

## Screenshots

Taken on Windows Server 2022. The user name is masked.

**Menu** with undo, audit and reset:

![Menu](docs/images/01-menu.png)

**Hardening** a single recommendation, snapshot saved first:

![Hardening with snapshot](docs/images/02-apply-with-snapshots.png)

**Undo** from the snapshot, the snapshot counter goes back to 0:

![Undo](docs/images/06-undo.png)

**Audit** on a server that is already hardened (excerpt):

![Audit](docs/images/04-audit.png)

**Reset** with preview, confirmation, snapshot and the command to undo it:

![Reset to default](docs/images/05-reset.png)

## Test status

Tested on Windows Server 2022 and 2025 with Veeam Backup & Replication 13.2.0.193.

The included baseline comes from Windows Server 2025 (build 26100).

Try it on a test server first and take a VM snapshot.

## Limitations

- **ID 34 (LSASS):** if `RunAsPPL=1` was active on a UEFI system and the server has been rebooted since, removing the registry value is not enough. Microsoft's opt-out tool is required.
- **ID 32 (PostgreSQL):** no default available, only the snapshot can restore it.
- **IDs 7 and 10 (SSL/TLS, LLMNR):** the original script recreates these registry keys and wipes existing values. The snapshot saves them completely, a reset to default cannot restore them.
- **RunAsPPL on Windows Server 2019/2022** and **all defaults on Windows client OS** are assumed, not verified on a clean installation.
- Some settings need a reboot to take effect.

## Disclaimer

Not an official Veeam tool and not supported by Veeam. Use at your own risk.

`SCA-Undo.ps1` is based on Veeam's script from KB4525 and contains its code. All rights to the original script remain with Veeam. The undo, audit, reset and baseline functions were added by Markus Hartmann with Claude (Anthropic) as coding partner.
