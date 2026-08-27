
# PowerSyncPro Migration Agent

PowerSyncPro specialises in Windows 10 and Windows 11 workstation migrations, including:

- Hybrid to cloud-native migrations
    
- Active Directory (AD) to AD migrations
    
- Microsoft Entra ID to Entra ID migrations


PowerSyncPro also provides enterprise-grade directory synchronisation, with features such as the **WhatIf Report**, which allows you to review attribute changes before committing a configuration change.

For more information, visit the [PowerSyncPro website](https://powersyncpro.com/).


## PowerSyncPro sidHistory Prerequisite Checker

Validates the configuration required for migrating sidHistory with PowerSyncPro.

Run the script from all three locations:

1. PowerSyncPro Server or Target Remote Agent
2. Target PDC Emulator
3. Source PDC Emulator

> Requires Windows PowerShell 4.0 or later. Run with appropriate Active Directory permissions.

for more information, see [SID History Migration: Prerequisite Checker](https://kb.powersyncpro.com/sid-history-migration-prerequisite-checker).
## CheckPSPServerPrerequisites.ps1

Script to check if all the requirements are installed on the PowerSyncPro server.

This script has the capability to perform checks for both Directory Synchronisation and Migration Agent 

High level checks

- Basic system information: CPUs, RAM, available storage
- Domain join state
- Windows Server version
- SQL Server installed on the local machine (**)
- SQL Server Management Studio (PowerSyncPro will operate without this, but it is common place to have installed)
- .NET 8 ASP.NET Hosting Bundle
- Microsoft Visual C++ Redistributable
- IIS (*)
- URL Rewrite (*)
- Microsoft Application Request Routing (*)
- Checks firewall ports 443 and optionally 5001 are open (***)
- Active Directory connectivity (ports 389/636, you need to enter FQDN(s)) (***)
- Connectivity to M365 tenants' generic entry points (***)

For more information, see [Requirements Validation on the PowerSyncPro Server](https://kb.powersyncpro.com/requirements-validation-on-the-powersyncpro-server).

## CompletionCleanup.ps1

Cleans up remnants of a migration.

Clears:
- deny logon rights (preserves Guest in local deny)
- resets lock screen policy (CSP + Policy paths)
- clears legal notice.

To be used in a situation where the PowerSyncPro Migration Agent doesn't clear out the lock screen, legal notice, or local GPO preventing user login.

Login as a local administrator on the affected system and run this script.

## CreatePSPEntraIDApp.ps1

Creates the Microsoft Entra enterprise application required by PowerSyncPro.

Before running the script ensure you have:

- PowerShell 5.1 or later (PowerShell 7 recommended)
    
- Install Microsoft Graph PowerShell.
    
- Ensure you have Global Administrator access to the tenant so that admin consent can be granted.


When you run the script, it prompts for the tenant ID and then outputs the application ID and client secret required for the PowerSyncPro directory configuration.

For the latest instructions, see [Create the PowerSyncPro Entra ID Application](https://kb.powersyncpro.com/en_US/create-powersyncpro-entraid-application).

## Generate-TranslationTable-From-Entra.ps1
Creates a `TranslationTable.json` file for demonstration and testing of PowerSyncPro workstation migrations.

The script:

- Connects to Microsoft Graph.
- Retrieves Entra ID users with an on-premises security identifier.
- Converts each Entra object ID into its corresponding workstation SID.
- Maps each on-premises SID to the matching Entra SID.
- Exports the mapping to `TranslationTable.json`.

 Requirements:

- Microsoft Graph PowerShell SDK
- `User.Read.All` permission


## Workgroup-Migrate.ps1

This script prepares a workgroup Windows device for migration using the PowerSyncPro Migration Agent.

- Stops the Migration Agent service.
- Sets the original domain and computer name in the registry.
- Copies the SID translation table into each specified runbook folder.
- Restarts the Migration Agent service.

Run the script as Administrator and provide the domain name, computer name, translation table path, and applicable runbook GUIDs.

For more information, see [Workgroup Workstation Migration Process](https://kb.powersyncpro.com/workgroup-workstation-migration-process).

## Manage-PSPSCP.ps1

This script manages the Active Directory Service Connection Point (SCP) used to publish PowerSyncPro Proxy Agent URLs.

Run the script with an account that has permission to modify the Active Directory Configuration partition.

### List the current SCP

Run the script without parameters:

```
.\Manage-PSPSCP.ps1
```

### Add a URL to a new or existing SCP

```
.\Manage-PSPSCP.ps1 -ProxyURL "https://pspproxy1.contoso.com:5001"
.\Manage-PSPSCP.ps1 -ProxyURL "https://pspproxy2.contoso.com:5001"
```

### Remove a URL from the SCP

```
.\Manage-PSPSCP.ps1 -ProxyURL "http://something:5000/agent" -Remove
```

### Remove the SCP entirely

```
.\Manage-PSPSCP.ps1 -Remove
```

## PSP-Replace-WebConfig.ps1

Replaces and standardises the IIS `web.config` file with rewrite rules that prevent `/agent/` from being accessible through the public endpoint.

This script is intended for a standalone IIS configuration dedicated to the PowerSyncPro Migration Agent when the server is installed with the default settings.

> [!WARNING]  
> Do not use this script if you are introducing a Remote Proxy Agent or Remote Password Agent. The script replaces the existing IIS configuration and may revert configuration required by those agents.

All existing configuration in the IIS `web.config` file is replaced with a basic configuration intended for the Migration Agent endpoint.

You must provide the domain associated with the SSL certificate and the DNS record pointing to the server:

```
.\PSP-Replace-WebConfig.ps1 -Domain "psptraining.migsource.net"
```

For a custom installation, you can also specify the local endpoint:

```
.\PSP-Replace-WebConfig.ps1 -Domain "psptraining.migsource.net" -LocalEndpoint "localhost:5000"
```

For more information, see [Restrict Access to the Logon Page from the Internet](https://kb.powersyncpro.com/en_US/restrict-access-to-logon-page-from-the-internet).

## PSPMADiagnostics.ps1
Collects PowerSyncPro Migration Agent workstation diagnostics and zips the results.

his script gathers a broad set of workstation diagnostics useful for PowerSyncPro support analysis.
It writes the results to a timestamped folder under C:\Users\Public\Documents\PowerSyncPro and then creates a ZIP archive.

Collected items include:
- Hostname / FQDN
- Hosts file entries matching the PSP URL host from registry
- Domain / workgroup status
- Entra join / Workplace join / MDM status via dsregcmd
- PowerSyncPro Migration Agent service status
- IP configuration
- WinHTTP / proxy information
- Windows OS version
- Firewall state
- Free disk space
- PSP Migration Agent EXE file version
- Folder listing of C:\ProgramData\Declaration Software
- Full copy of C:\ProgramData\Declaration Software into the diagnostics output so it is included in the ZIP
- Recursive registry dumps for:
  - HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CDJ
  - HKLM:\SOFTWARE\Microsoft\Enrollments
  - HKLM:\SOFTWARE\Declaration Software\Migration Agent
- Ping / nslookup / Test-NetConnection of the PSP MA URL host from registry
- Network adapter / profile / WLAN info
- Heuristic detection of endpoint protection tools
- Microsoft Defender state
- gpresult /r
- Local machine certificates (My / Root / CA)
- Application event log export
- Last 10 Application log entries from source "PowerSyncPro Migration Agent"
- MDM event log exports for:
  - Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin
  - Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Operational
- Local user profile names / SIDs / paths
- 
## PopulatePSPTX.ps1

Copies a `TranslationTable.json` file into the PowerSyncPro Migration Agent folder for a specified runbook.

The script:

- Creates the runbook folder
- Backs up any existing translation table.
- Copies the new translation table into the runbook folder.
- Records the operation in a transcript under `%TEMP%`.

Update `$RunbookGUID` with the required runbook ID.
## Simulate-UserExperience.ps1

After a machine has successfully received its runbooks, you can run this script to view the the following pop-ups before the migration begins:

- Cache Credentials
- Migration Available
- Migration Starting
- Migration In Progress
- Migration Complete


For more information, see [Simulate User Experience Dialogues](https://kb.powersyncpro.com/en_US/migration-agent/simulate-user-experience-dialogues).

## Update Entra Device Owner with Intune Device Owner

When devices are joined to Microsoft Entra ID using a Bulk Primary Refresh Token (BPRT), the bulk-enrolment account becomes the registered device owner in Entra ID.

If users are also enrolled in Microsoft Intune, `Update-EntraDeviceOwner-with-IntuneDeviceOwner.ps1` can retrieve the Intune primary user and assign that user as the owner of the corresponding Entra device.

Before running the script, customise it with the UPN of your BPRT account. You may also configure the script to run automatically on a schedule.

```
.\Update-EntraDeviceOwner-with-IntuneDeviceOwner.ps1
```

For more information, see [BPRT Is the Owner of the Workstation in Entra](https://kb.powersyncpro.com/migration-agent/bprt-is-the-owner-workstation-in-entra).

## PowerSyncPro Automated Installation Script

Location: `/AutoInstall_Script/`

The PowerSyncPro Automated Installation Script enables rapid deployment of a fully functional PowerSyncPro instance that is ready to synchronise directories and migrate workstations.

For usage instructions, see [PowerSyncPro Automated Installation Script](https://kb.powersyncpro.com/en_US/install-and-configure/powersyncpro-automated-installation-script).

## PSP-CreateMST.ps1

Creates an MST transform file for an MSI by injecting a pre-shared key (PSK) and target URL into the MSI `Property` table without modifying the original MSI.

The script:

- Creates a temporary copy of the MSI.
- Adds the `PSK` and `URL` properties.
- Generates an `<MSIName>-AutoInject.mst` file.
- Leaves the original MSI unchanged.
- Removes the temporary MSI after completion.
- 
The MST is created in the same directory as the source MSI.

