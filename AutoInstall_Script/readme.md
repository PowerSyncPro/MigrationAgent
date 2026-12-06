# PowerSyncPro Automated Installation Script

## Description

This script automates the end-to-end installation of PowerSyncPro on a Windows Server, including all prerequisites. It downloads required components from Microsoft, PowerSyncPro, and the PowerSyncPro GitHub, installs and configures IIS as a reverse proxy, sets up SSL, and hardens the server's TLS configuration.

> **Full documentation:** [PowerSyncPro Knowledge Base — Automated Installation Script](https://kb.powersyncpro.com/powersyncpro-automated-installation-script)

---

## Repository Contents

| File | Description |
|------|-------------|
| `PSP_AutoInstall.ps1` | Main installation script — run as Administrator on the target server |
| `Cert-Puller_PoshACME.ps1` | Requests and renews Let's Encrypt certificates via Posh-ACME. Deployed to `C:\Scripts` during installation. |
| `Cert-Renewer.ps1` | Replaces an existing BYOC certificate on a running PSP install. Deployed to `C:\Scripts` during installation. |
| `WebConfig_Editor.ps1` | Manages the IIS reverse proxy allowed IP list and rewrite FQDN. Deployed to `C:\Scripts` during installation. |

---

## What's New in v1.3

Changes since v1.1 (3 September 2026).

**PowerSyncPro 3.4 support**

- Installs the ASP.NET Core Hosting Bundle the PowerSyncPro release needs: .NET 10 for 3.4 and later, .NET 8 for 3.3 and earlier, read from the MSI being installed. `-DotNetMajor` overrides the choice.
- Offline bundles carry the matching runtime. An offline install stops before installing anything if the MSI needs a runtime the bundle does not include.
- With PowerSyncPro installers from 3.4.26296 onwards, a full installation gives the `admin` account a random password during installation. It is shown on screen once and never written to disk; type `COPIED` to confirm you have saved it.

**Certificates and renewal**

- Running `-ReverseProxyOnly` on a server this script already configured is treated as a renewal. The hostname (and the Let's Encrypt e-mail) is reused and PowerSyncPro is left unchanged. New `-Hostname` sets the name explicitly.
- Switching from Let's Encrypt to another certificate type offers to remove the Let's Encrypt renewal task.
- Re-running the script keeps the client addresses already allowed in `web.config` and backs up the previous file to `C:\Temp`.
- A Let's Encrypt request that does not produce a certificate is now reported as a certificate failure, with troubleshooting steps and the command to retry.
- Fixed: Let's Encrypt and the Existing certificate list stopped with "The property 'Unicode' cannot be found" on servers holding a certificate with no DNS names, such as Azure virtual machines.

**Prerequisite check**

- New `-CheckPreReq` checks a server against the PowerSyncPro prerequisites without installing anything, for example before installing PowerSyncPro by hand. It replaces `CheckPSPServerPrerequisites.ps1`. With `-SqlServer` it checks a SQL Server on another server. See [Checking a Server Before a Manual Installation](#checking-a-server-before-a-manual-installation).

**General**

- Started from PowerShell 7, the script re-runs itself in Windows PowerShell 5.1 with the same parameters. This fixes specific issues with the script running incorrectly in PS7.
- On a server where IIS was already installed without Static Content, HTTP Errors, Default Document or HTTP Logging, the script now adds them. Without Static Content, the Let's Encrypt challenge failed with HTTP error 500.21.
- PowerSyncPro installed in a folder other than `C:\Program Files\PowerSyncPro` is now found automatically, by `-ReverseProxyOnly`, `-CheckPreReq`, `Cert-Puller_PoshACME.ps1` and `Cert-Renewer.ps1`.
- A misspelt or unrecognised parameter now stops the script before it changes anything, and names the parameter.
- If the .NET Hosting Bundle cannot be installed, the script stops and shows the exit code and the log, `C:\Temp\DotNetHosting-Install.log`. If another installation is in progress, it waits and retries.

---

## Use Case

This script is intended for new PowerSyncPro installations on a dedicated Windows Server. It handles the full installation lifecycle interactively, including:

- **Standard installations** — downloads and installs all prerequisites, SQL Express, PowerSyncPro, and SSL in a single run.
- **Prerequisite checks** — use `-CheckPreReq` to confirm a server is ready for a manual PowerSyncPro installation, without changing anything.
- **Advanced split installations** — use `-PreReqOnly` to install prerequisites first, then manually install the PSP MSI, then use `-ReverseProxyOnly` to finish the reverse proxy, SSL setup, and hardening.
- **Reverse-proxy-only deployments** — use `-ReverseProxyOnly` to configure just the IIS reverse-proxy layer: against a PowerSyncPro already installed on the same server (the Kestrel port is discovered from `appsettings.json`), or with `-PSPBackendUrl` as a standalone proxy in front of PowerSyncPro on another server.
- **Offline / air-gapped installations** — build a bundle with `-PrepareOffline` on an internet-connected machine, copy it across, and install with `-InstallOffline` with no internet access.
- **Service account deployments** — pass `-PSPServiceUser` and `-PSPServicePassword` to install PowerSyncPro running under a specific domain or local account instead of LocalSystem.

---

## Requirements

- **Windows Server 2019 or newer** (workstation OS is not supported)
- **Run as Administrator** (only `-PrepareOffline` may run unelevated)
- Internet access to download components from Microsoft and PowerSyncPro — or a prepared offline bundle (see Offline Installation)
- **Ports 80 and 443 open** to the Internet (80 required for Let's Encrypt HTTP-01 challenge; 443 for PSP agent and UI access)
- **PowerShell execution policy must allow unsigned scripts** — run `Set-ExecutionPolicy RemoteSigned` or `Bypass` if needed
- **Windows PowerShell 5.1** (built into Windows Server). If you start the script from PowerShell 7, it re-runs itself in Windows PowerShell 5.1 automatically with the same parameters.
- For **Let's Encrypt certificates**: a public DNS A record must point to the server's public IP, and a contact email address is required

---

## High-Level Process

### Standard Installation (Recommended)

1. **Run the script** as Administrator on the target Windows Server.
2. **Select a SQL target** — choose an existing local instance, install a new SQL Express instance, or specify an external SQL server.
3. **Configure a certificate** — choose Let's Encrypt (ACME), bring your own PFX, generate a self-signed certificate, or use a certificate already installed on the server.
4. **Script installs automatically** — ASP.NET Core Hosting Bundle (.NET 8 for PowerSyncPro 3.3 and earlier, .NET 10 for 3.4 and later, chosen from the MSI being installed), VC++ Redistributables, SQL Express (if needed), SSMS, IIS with URL Rewrite and ARR, PowerSyncPro MSI, reverse proxy web.config, TLS hardening, and the selected certificate.
5. **Save the admin password** shown on screen, then create the Migration Agent certificate and Pre-Shared Key in the PowerSyncPro portal. See [Admin Password and Migration Agent Setup](#admin-password-and-migration-agent-setup).
6. **Reboot** to apply TLS hardening changes.

### Advanced Split Installation (PreReq + ReverseProxyOnly)

Use this approach when you need to manually install the PowerSyncPro MSI (e.g. for a specific version, external SQL server, or Group Managed Service Account (gMSA)):

1. **Run prerequisites only:**
   ```powershell
   .\PSP_AutoInstall.ps1 -PreReqOnly
   ```
2. **Optionally confirm the server is ready** (see [Checking a Server Before a Manual Installation](#checking-a-server-before-a-manual-installation)):
   ```powershell
   .\PSP_AutoInstall.ps1 -CheckPreReq
   ```
3. **Manually install the PowerSyncPro MSI** on the server.
4. **Complete the installation** (reverse proxy, SSL, hardening):
   ```powershell
   .\PSP_AutoInstall.ps1 -ReverseProxyOnly
   ```
   The Kestrel backend port is read from the installed `appsettings.json`, so a non-default port chosen during the MSI install is picked up automatically. (`-CompletionOnly` from earlier versions still works as a deprecated alias.)

### Standalone Reverse Proxy (Separate Server)

To place an internet-facing IIS reverse proxy on its own server in front of a PowerSyncPro running elsewhere:

```powershell
.\PSP_AutoInstall.ps1 -ReverseProxyOnly -PSPBackendUrl https://psp.corp.local:5001
```

The PSP admin site is locked down by default on a standalone proxy (403 for every source; only `/Agent` and `/.well-known` published). Pass `-NoLockAdmin` to keep the localhost allow instead.

### Offline / Air-Gapped Installation

1. **Build the bundle** on any internet-connected machine (a workstation is fine; no elevation needed):
   ```powershell
   .\PSP_AutoInstall.ps1 -PrepareOffline -OfflinePath C:\PSP_Offline -IncludeSSMS
   ```
2. **Copy the bundle folder** to the air-gapped server.
3. **Install from the bundle** (integrity-verified against its SHA256 manifest first):
   ```powershell
   .\PSP_AutoInstall.ps1 -InstallOffline -OfflinePath C:\PSP_Offline
   ```

Let's Encrypt is unavailable offline — the certificate menu offers BYOC (PFX), self-signed, and existing certificates.

---

## Quick Start

### Standard Installation

```powershell
.\PSP_AutoInstall.ps1
```

### With a Service Account

```powershell
.\PSP_AutoInstall.ps1 -PSPServiceUser "DOMAIN\pspsvc" -PSPServicePassword "P@ssword123"
```

### Using a Local MSI Instead of Downloading

```powershell
.\PSP_AutoInstall.ps1 -PSPUrl "C:\Temp\PowerSyncProInstaller.msi"
```

### Checking a Server Before a Manual Installation

```powershell
.\PSP_AutoInstall.ps1 -CheckPreReq
```

Checks the server against the PowerSyncPro prerequisites and changes nothing:

- **System:** processors, memory, disks, domain membership, pending restarts, and Windows Server 2019 or newer.
- **Runtimes:** the ASP.NET Core runtime the PowerSyncPro version needs, and the Visual C++ Redistributable. The version is taken from an installed PowerSyncPro, `-PSPUrl` pointing at a local MSI, the MSI `-PreReqOnly` leaves in `C:\Temp`, or `-DotNetMajor`. If none of these is available, the current release is assumed and .NET 10 is checked for. For PowerSyncPro 3.3 or earlier, add `-DotNetMajor 8` or `-PSPUrl`.
- **SQL Server:** each local instance, or a SQL Server on another server. The check confirms it can be reached, reads its version, and checks whether the current account can create databases. SSMS is reported but optional.
- **IIS:** IIS with the features the reverse proxy needs, URL Rewrite, and Application Request Routing.
- **Ports and firewall:** that the PowerSyncPro backend ports are free (or used by PowerSyncPro; on a server where PowerSyncPro is already installed, the ports are read from its appsettings.json unless `-KestrelHttpPort` / `-KestrelHttpsPort` are given), what uses ports 80 and 443, and Windows Firewall inbound rules.
- **Connectivity:** LDAP (389) and LDAPS (636) to domain controllers, and HTTPS to Microsoft 365.

When no SQL Server is found on the server, the check asks whether one on another server will be used. It asks whether to test Active Directory. If you answer yes, it tests a domain controller of the server's own domain, plus any others you enter.

The report ends with a line per area and a single result:

- **READY:** every check passed.
- **READY, WITH WARNINGS:** the required prerequisites are in place, with items worth reviewing.
- **NOT READY:** the problems listed must be fixed before installing PowerSyncPro. The script also exits with code 1.

To install what is missing, run `-PreReqOnly`.

If the PowerSyncPro database will be on another SQL Server, name it:

```powershell
.\PSP_AutoInstall.ps1 -CheckPreReq -SqlServer sql01.corp.local\PSP
```

### Renewing or Replacing the Certificate

```powershell
.\PSP_AutoInstall.ps1 -ReverseProxyOnly
```

On a server this script already set up, only the certificate type (and, for a PFX, the file and password) is asked for. See [Certificate Renewal](#certificate-renewal).

---

## Parameters

| Parameter | Description |
|-----------|-------------|
| `-PSPUrl` | URL or local file path for the PowerSyncPro MSI. Defaults to the current release download. |
| `-DotNetMajor` | ASP.NET Core Hosting Bundle major to install (8 or 10). Normally omitted: the script reads the MSI's ProductVersion and picks the runtime that release needs (3.4+ = .NET 10, earlier = .NET 8). Use it to force a runtime when the MSI cannot be inspected or a new release is ahead of the script's mapping. |
| `-PSPServiceUser` | Optional service account to run PowerSyncPro under (e.g. `DOMAIN\User` or `.\LocalUser`). Defaults to LocalSystem. |
| `-PSPServicePassword` | Password for the service account (required if `-PSPServiceUser` is set). |
| `-CheckPreReq` | Check this server against the PowerSyncPro prerequisites and report; installs nothing. Can be combined only with `-PSPUrl`, `-DotNetMajor`, `-KestrelHttpPort`, `-KestrelHttpsPort` and `-SqlServer`. |
| `-SqlServer` | With `-CheckPreReq`: the SQL Server PowerSyncPro will use on another server, as `host`, `host\instance` or `host,port`. |
| `-PreReqOnly` | Install prerequisites only — skips PSP MSI install, certificate setup, and hardening. |
| `-ReverseProxyOnly` | Configure only the IIS reverse-proxy layer, certificate, and hardening. Local backend by default (Kestrel port read from `appsettings.json`); remote backend with `-PSPBackendUrl`. |
| `-PSPBackendUrl` | Full URL of a remote PowerSyncPro backend (e.g. `https://psp.corp.local:5001`). Makes `-ReverseProxyOnly` a standalone proxy. |
| `-NoLockAdmin` | Opts out of the standalone-proxy admin lockdown (remote backend only). |
| `-Hostname` | Public FQDN this server answers on (e.g. `psp.company.com`). The certificate steps use it instead of asking. Normally not needed on a re-run: `-ReverseProxyOnly` reuses the hostname of a server this script already configured. Use it to change the name. |
| `-CompletionOnly` | Deprecated alias for `-ReverseProxyOnly`. |
| `-KestrelHttpPort` | Kestrel HTTP backend port (default 5000). |
| `-KestrelHttpsPort` | Kestrel HTTPS backend port (default 5001). |
| `-PrepareOffline` | Build an offline bundle at `-OfflinePath`, then exit. Installs nothing; may run unelevated. |
| `-InstallOffline` | Install from a prepared offline bundle. No internet access used. |
| `-OfflinePath` | Bundle directory — output for `-PrepareOffline`, source for `-InstallOffline`. Default `.\PSP_Offline`. |
| `-IncludeSSMS` | With `-PrepareOffline`, also bundle the (multi-GB) SSMS offline layout. |

---

## What Gets Installed

| Component | Notes |
|-----------|-------|
| ASP.NET Core Hosting Bundle | .NET 8 for PowerSyncPro 3.3 and earlier, .NET 10 for 3.4 and later (decided from the MSI's ProductVersion; `-DotNetMajor` overrides). Latest stable patch, downloaded dynamically. The .NET host does not roll forward across majors, so the runtime must match the release. |
| VC++ Redistributable 2022 (x64) | Minimum version 14.44.35211 |
| SQL Server Express 2025 | Only installed if no existing SQL instance is selected |
| SQL Server Management Studio (SSMS) | Skipped if already installed or using an external SQL server |
| IIS (Web-Server + Web-IP-Security) | Installed if not already present, with Static Content, HTTP Errors, Default Document and HTTP Logging (added to an existing IIS that lacks them) |
| IIS URL Rewrite | Required for reverse proxy |
| IIS Application Request Routing (ARR) | Required for reverse proxy |
| PowerSyncPro MSI | Installed with IIS reverse proxy enabled |
| SSL Certificate | Let's Encrypt, custom PFX, self-signed, or a certificate already installed on the server |
| TLS Hardening | Disables SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1, and weak ciphers |

---

## Certificate Options

### Let's Encrypt (Recommended for Internet-Facing Servers)

- Port 80 must be open externally for the HTTP-01 ACME challenge.
- A public DNS A record must point to this server.
- Certificates are valid for 90 days; a weekly scheduled task (`LetsEncrypt-CertRenewal`) is created automatically to handle renewal.
- If Let's Encrypt does not issue a certificate (for example, port 80 is not reachable from the Internet), the completion notice says the certificate installation failed and lists troubleshooting steps and the command to retry. The renewal task is still created, so it retries weekly once the cause is fixed.

### Bring Your Own Certificate (BYOC)

- Provide a PFX file with the private key included.
- Wildcard certificates are supported — you will be prompted to specify the exact FQDN for this host.

### Self-Signed

- Not recommended for production. Endpoints may need the certificate added to their Trusted Root store for full PSP functionality.

### Existing Certificate

- Uses a certificate already installed in the server's `LocalMachine\My` store — no PFX file needed.
- The certificate currently bound to port 443 is offered as the default; certificates that are expired, have no private key, or are not valid for server authentication are filtered out.
- Wildcard certificates prompt for the exact FQDN; multi-SAN certificates present a picker.
- Never deletes other certificates, including ones with the same subject.
- Renewal is managed outside the script — see Certificate Renewal below.

---

## Post-Installation

### Admin Password and Migration Agent Setup

The script installs PowerSyncPro but does not sign in to it. After the installation:

- **Admin password (installers 3.4.26296 and later):** a full installation gives the `admin` account a random password during installation. At the end of the run it is **shown on screen once and is not saved anywhere**: not in the installation log, not in any file. The prompt flashes until you type `COPIED` to confirm you have saved it, and then the screen is cleared. **Save it in a password manager before typing `COPIED`**; if it is lost, contact PowerSyncPro support. Please change it after you first log in.
- **Earlier installers (including PowerSyncPro 3.3):** the `admin` account has the default password `123qwe`, shown in the completion notice. Please change it after you first log in.
- **Migration Agent certificate and Pre-Shared Key:** create them in the PowerSyncPro portal before deploying Migration Agents. The completion notice reminds you.

`-ReverseProxyOnly` never changes the admin password, so it does not need it.

### Admin Access

By default, the IIS reverse proxy restricts access to **localhost only**. Use `WebConfig_Editor.ps1` to manage the allowlist and proxy configuration:

```powershell
# View current allowed IPs and rewrite FQDN
C:\Scripts\WebConfig_Editor.ps1 -GetConfig

# Add one or more IPs or CIDR ranges
C:\Scripts\WebConfig_Editor.ps1 -AddAllowedAddresses "10.0.0.0/8", "192.168.1.50"

# Remove an IP or CIDR range
C:\Scripts\WebConfig_Editor.ps1 -RemoveAllowedAddresses "192.168.1.50"

# Update the reverse proxy rewrite domain (e.g. after a hostname change)
C:\Scripts\WebConfig_Editor.ps1 -SetFQDN "psp.newdomain.com"

# Preview changes without writing to disk
C:\Scripts\WebConfig_Editor.ps1 -AddAllowedAddresses "10.0.0.0/8" -DryRun
```

> After making changes, restart IIS for them to take effect: `iisreset /noforce`
>
> A timestamped backup of `web.config` is saved automatically before each change.
>
> Addresses added here are kept when the installation script is run again, for example to renew the certificate.

### Certificate Renewal

**Let's Encrypt:** A scheduled task (`LetsEncrypt-CertRenewal`) is created automatically and runs weekly. Renewal is skipped if the certificate has more than 30 days remaining. No manual action is normally required.

To force re-application of PSP and IIS configuration without renewing (e.g. after a reinstall):
```powershell
C:\Scripts\Cert-Puller_PoshACME.ps1 -Domain "psp.company.com" -ContactEmail "admin@company.com" -ForcePostInstall
```

**BYOC and Existing certificates:** When your certificate is due for renewal, run the installation script with `-ReverseProxyOnly` and select your certificate type from the menu. The script updates the PowerSyncPro configuration, the private-key permissions, and the IIS port 443 binding in one pass.

- **BYOC:** copy the renewed PFX file to the server, run `.\PSP_AutoInstall.ps1 -ReverseProxyOnly`, choose **BYOC**, and supply the new PFX and password. The renewed certificate replaces the old one automatically.
- **Existing:** install the renewed certificate into the server's certificate store, run `.\PSP_AutoInstall.ps1 -ReverseProxyOnly`, choose **Existing**, and select the renewed certificate from the list. **Note:** the default selection is the certificate currently serving HTTPS — during a renewal that is the *old* certificate, so choose the new one by checking the Expires date shown for each entry.

#### What a renewal keeps

On a server this script has already configured, a `-ReverseProxyOnly` run recognises the existing setup and keeps it:

- **Hostname:** reused without asking (shown at the top of the certificate menu). If the chosen certificate does not cover that name, the script says so and asks which name to use. To change the name deliberately, add `-Hostname psp.newname.com`.
- **PowerSyncPro itself:** left unchanged. The script does not sign in to PowerSyncPro, so the admin password is not needed.
- **Allowed client addresses:** addresses added with `WebConfig_Editor.ps1` are kept. The previous `web.config` is backed up to `C:\Temp` first.
- **Moving off Let's Encrypt:** if the `LetsEncrypt-CertRenewal` task is present and another certificate type is chosen, the script offers to remove the task, so it does not later replace the new certificate. The task is removed only after the new certificate is in place.

---

## Logs

| Script | Log Location |
|--------|-------------|
| `PSP_AutoInstall.ps1` | `C:\Temp\PSP_AutoInstall.txt` |
| `Cert-Puller_PoshACME.ps1` | `C:\Logs\LetsEncryptRenewal_<date>.txt` |
| `Cert-Renewer.ps1` | `C:\Logs\BYOCImport_<timestamp>.txt` |

---

## Limitations

- **Windows Server 2019 or newer is required.** The script will exit if run on a workstation OS or a Server version older than 2019 (SQL Server 2025 Express does not support them). Older servers require a manual PowerSyncPro installation.
- **Existing IIS configurations may be modified.** The script writes a custom `web.config` to `C:\inetpub\wwwroot` (keeping any allowed client addresses already in it, and backing up the previous file to `C:\Temp`). If IIS is already in use for another purpose on this server, do not use this script.
- **A reboot is required after installation** for TLS hardening registry changes to take effect.
- **`-PreReqOnly` and `-ReverseProxyOnly` cannot be used together** (this includes the `-CompletionOnly` alias).
- **`-ReverseProxyOnly` requires an interactive session** — the certificate menu prompts.
- **Let's Encrypt is unavailable offline.** `-InstallOffline` offers BYOC, self-signed, and existing certificates only.
- **`-PrepareOffline` cannot be combined with any install-mode flag** — it only builds the bundle, then exits.
- **Service account credentials are passed as plain text** to the MSI installer. Ensure the process is run in a secure context.
