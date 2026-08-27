<#
.DESCRIPTION
    The script detects the proper configuration of prerequisites required to migrate sidHistory with PowerSyncPro.

.NOTES
    Disclaimer:     This script is provided 'AS IS'. No warranty is provided either expressed or implied. Declaration Software Ltd cannot be held responsible for any misuse of the script.
    Version: v3.4
    Date:  12 August 2026

Overview:
    This version enhances reliability, evidence collection, and operational clarity for sidHistory migration prerequisite validation using PowerSyncPro.

.SYNOPSIS
    Retrieves and displays the current state of advanced audit policy settings for sidHistory migration prerequisites.

.RELEASE NOTES

#>

# ----------------------
# PowerShell Version Check
# ----------------------
# This must be the first executable code in the script. It uses only syntax
# that is compatible with PowerShell 2.0 and later so that the check itself
# is guaranteed to run on any host that can parse the script header.
if ($PSVersionTable.PSVersion -lt [Version]"4.0") {
    Write-Host ""
    Write-Host "ERROR: This script requires Windows PowerShell 4.0 or later." -ForegroundColor Red
    Write-Host ("       Detected PowerShell version: {0}" -f $PSVersionTable.PSVersion) -ForegroundColor Red
    Write-Host ""
    Write-Host "Please upgrade Windows PowerShell to 4.0 or later before re-running this script." -ForegroundColor Yellow
    Write-Host "Windows Management Framework 5.1 (which includes Windows PowerShell 5.1, and" -ForegroundColor Yellow
    Write-Host "satisfies the 4.0 minimum) is available from Microsoft:" -ForegroundColor Yellow
    Write-Host "  https://www.microsoft.com/download/details.aspx?id=54616" -ForegroundColor Cyan
    Write-Host ""
    exit 1
}

# ----------------------
# Banner
# ----------------------

$asciiLogo=@"
 ____                        ____                   ____
|  _ \ _____      _____ _ __/ ___| _   _ _ __   ___|  _ \ _ __ ___
| |_) / _ \ \ /\ / / _ \ '__\___ \| | | | '_ \ / __| |_) | '__/ _ \
|  __/ (_) \ V  V /  __/ |   ___) | |_| | | | | (__|  __/| | | (_) |
|_|   \___/ \_/\_/ \___|_|  |____/ \__, |_| |_|\___|_|   |_|  \___/
                                   |___/
"@
Write-Host $asciiLogo -ForegroundColor Yellow
Write-Host "This script only reads current configuration to identify that the prerequisites for sidHistory migration have been met." -ForegroundColor Cyan
Write-Host "This script does not make any changes to the environment." -ForegroundColor Cyan
Write-Host ""

# ----------------------
# Evidence Pack helpers
# ----------------------
function Get-EvidenceDir {
    $root = $PSScriptRoot
    if (-not $root) { $root = (Get-Location).Path }
    $dir = Join-Path $root "sidHistoryEvidence"
    New-Item -Path $dir -ItemType Directory -Force | Out-Null
    return $dir
}

function Get-ComputerFqdn {
    try { return ([System.Net.Dns]::GetHostEntry($env:COMPUTERNAME)).HostName } catch { return $env:COMPUTERNAME }
}

function Get-LocalDomainServer {
    <#
    .SYNOPSIS
        Returns a DC in the LOCAL COMPUTER'S domain, regardless of which
        domain the logged-on user belongs to.

    .DESCRIPTION
        Fixes the cross-domain-logon failure mode where Get-AD* cmdlets that
        omit -Server default their ADWS connection to a DC in the logged-on
        USER'S domain. When that domain's ADWS (TCP 9389) is unreachable from
        this host, every such query fails with "Unable to contact the
        server... Active Directory Web Services running." - even though the
        LOCAL domain (the one this script needs to check) is perfectly
        reachable.

        Strategy:
          1. Read the computer's own domain from Win32_ComputerSystem (not
             the logged-on user's domain/token).
          2. Use DC Locator (Get-ADDomainController -Discover), which relies
             on DNS/LDAP - not ADWS - to find a live DC for that domain.
          3. If this host is itself a DC, fall back to querying itself.
    #>
    $sysDomain = $null
    try { $sysDomain = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).Domain } catch {}

    if ($sysDomain) {
        try {
            $dc = Get-ADDomainController -DomainName $sysDomain -Discover -NextClosestSite -ErrorAction Stop
            $name = ($dc.HostName | Select-Object -First 1)
            if ($name) { return [string]$name }
        } catch {}
    }
    # Fallback: the local machine (works when this host is a DC running ADWS).
    return $env:COMPUTERNAME
}

function Export-EnvironmentSnapshot {
    param(
        [Parameter(Mandatory=$true)][string]$Path,
        [Parameter(Mandatory=$false)][string]$Context = "Unknown"
    )

    try {
        $computer = Get-ComputerFqdn
        $now      = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")

        # Bind to the LOCAL domain's DC (not the logged-on user's) so a
        # cross-domain logon does not cause these lookups to fail.
        $localServer = Get-LocalDomainServer

        $domain = $null
        $forest = $null
        try { $domain = Get-ADDomain -Server $localServer -ErrorAction Stop } catch {}
        try { $forest = Get-ADForest -Server $localServer -ErrorAction Stop } catch {}

        $lastBoot = $null
        try { $lastBoot = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime } catch {}

        $tcpip = $null
        $tcpipStr = ""
        try {
            $v = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\LSA" -Name "TcpipClientSupport" -ErrorAction Stop
            $tcpip = $v.TcpipClientSupport
            $tcpipStr = [string]$tcpip
        } catch {
            $tcpipStr = "NotFound"
        }

        $obj = [PSCustomObject]@{
            CapturedAt             = $now
            Context                = $Context
            ComputerName           = $computer
            DomainDnsRoot          = $(if ($domain) { $domain.DNSRoot } else { "" })
            DomainNetBIOS          = $(if ($domain) { $domain.NetBIOSName } else { "" })
            DomainDN               = $(if ($domain) { $domain.DistinguishedName } else { "" })
            PDCEmulator            = $(if ($domain) { $domain.PDCEmulator } else { "" })
            RIDMaster              = $(if ($domain) { $domain.RIDMaster } else { "" })
            InfrastructureMaster    = $(if ($domain) { $domain.InfrastructureMaster } else { "" })
            ForestName             = $(if ($forest) { $forest.Name } else { "" })
            ForestRootDomain       = $(if ($forest) { $forest.RootDomain } else { "" })
            ForestDomains          = $(if ($forest) { ($forest.Domains -join ";") } else { "" })
            ForestGlobalCatalogs    = $(if ($forest) { ($forest.GlobalCatalogs -join ";") } else { "" })
            LastBootUpTime         = $(if ($lastBoot) { $lastBoot } else { "" })
            TcpipClientSupport     = $tcpipStr
        }

        $obj | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8
        Write-Host "Environment snapshot export: PASSED -> $Path" -ForegroundColor Green
        return $true
    }
    catch {
        Write-Host "Environment snapshot export: FAILED ($($_.Exception.Message))" -ForegroundColor Red
        return $false
    }
}

function Export-AuditPolicySnapshot {
    param(
        [Parameter(Mandatory=$true)][string]$Path
    )

    try {
        $raw = auditpol /get /category:* /r 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $raw) {
            Write-Host "Audit snapshot export: FAILED (no output from auditpol)" -ForegroundColor Red
            return $false
        }

        $rows = $raw | ConvertFrom-Csv -ErrorAction SilentlyContinue
        if (-not $rows) {
            $txtPath = [System.IO.Path]::ChangeExtension($Path, ".txt")
            (auditpol /get /category:* 2>$null) | Out-File -FilePath $txtPath -Encoding UTF8
            Write-Host "Audit snapshot export: PARTIAL (CSV parse failed). Saved TXT instead: $txtPath" -ForegroundColor Yellow
            return $true
        }

        $computer  = Get-ComputerFqdn
        $timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")

        $rows | ForEach-Object {
            $_ | Add-Member -NotePropertyName ComputerName -NotePropertyValue $computer -Force
            $_ | Add-Member -NotePropertyName CapturedAt   -NotePropertyValue $timestamp -Force
            $_
        } | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8

        Write-Host "Audit snapshot export: PASSED -> $Path" -ForegroundColor Green
        return $true
    }
    catch {
        Write-Host "Audit snapshot export: FAILED ($($_.Exception.Message))" -ForegroundColor Red
        return $false
    }
}

# ----------------------
# Optional evidence export prompt
# ----------------------
function Save-EvidenceIfRequested {
    param(
        [Parameter(Mandatory=$true)][string]$Context,         # filename token: SourcePDCe / TargetPDCe / PSP
        [Parameter(Mandatory=$true)][string]$ContextDisplay,  # label used inside Export-EnvironmentSnapshot
        [bool]$IncludeAuditSnapshot = $false
    )

    $resp = Read-Host "Save test results to log files? Results will be saved to a 'sidHistoryEvidence' folder in the script directory. (Y/N, default: N)"
    if ($resp -notmatch '^(?i)y(es)?$') {
        Write-Host "Test results were not saved." -ForegroundColor Yellow
        return
    }

    $evidenceDir = Get-EvidenceDir
    $stamp       = Get-Date -Format "yyyyMMdd_HHmmss"

    if ($IncludeAuditSnapshot) {
        $auditCsvPath = Join-Path $evidenceDir ("AuditPolicySnapshot_{0}_{1}_{2}.csv" -f $Context, $env:COMPUTERNAME, $stamp)
        Export-AuditPolicySnapshot -Path $auditCsvPath | Out-Null
    }

    $envCsvPath = Join-Path $evidenceDir ("EnvironmentSnapshot_{0}_{1}_{2}.csv" -f $Context, $env:COMPUTERNAME, $stamp)
    Export-EnvironmentSnapshot -Path $envCsvPath -Context $ContextDisplay | Out-Null
}

function Show-RpcDynamicPortGuidance {
    param(
        [Parameter(Mandatory=$true)][string]$TargetFqdn
    )

    Write-Host "RPC Dynamic Port Guidance (Informational)" -ForegroundColor Yellow
    Write-Host "----------------------------------------" -ForegroundColor Yellow
    Write-Host "You tested TCP 135 (RPC Endpoint Mapper). Many RPC operations also require dynamic high ports." -ForegroundColor Yellow
    Write-Host "Typical Windows dynamic RPC range is TCP 49152-65535 (unless restricted by policy)." -ForegroundColor Yellow
    Write-Host "If firewalls exist between PSP and $TargetFqdn, ensure this range (or your restricted range) is allowed." -ForegroundColor Yellow
}

# ----------------------
# Core Helpers
# ----------------------

function Resolve-DomainServer {
    <#
      Attempts to turn a user-supplied "DOMAIN" portion from DOMAIN\Username into a suitable -Server value.
      Best effort:
        - If it looks like DNS already (contains a dot), use as-is.
        - Else use DC Locator (Get-ADDomainController -Discover) to find that
          domain's DC directly. (DC Locator uses DNS/LDAP, not ADWS, so this
          no longer depends on an ADWS connection to the logged-on user's
          domain succeeding first - see Get-LocalDomainServer.)
        - Else fall back to a Get-ADDomain -Identity lookup bound explicitly
          to the LOCAL domain's DC.
        - Else fall back to the original value (may still work in some environments).
    #>
    param(
        [Parameter(Mandatory=$true)]
        [string]$DomainToken
    )

    if ($DomainToken -match '\.') { return $DomainToken }

    try {
        $dc = Get-ADDomainController -DomainName $DomainToken -Discover -NextClosestSite -ErrorAction Stop
        $dcHost = ($dc.HostName | Select-Object -First 1)
        if ($dcHost) {
            try {
                $d = Get-ADDomain -Server $dcHost -ErrorAction Stop
                if ($d.DNSRoot) { return $d.DNSRoot }
            } catch {}
            return [string]$dcHost
        }
    }
    catch {}

    try {
        $localServer = Get-LocalDomainServer
        $d = Get-ADDomain -Identity $DomainToken -Server $localServer -ErrorAction Stop
        return $d.DNSRoot
    }
    catch {
        Write-Host "Warning: Could not resolve NetBIOS domain '$DomainToken' to a DNS domain. Will try using '$DomainToken' as -Server." -ForegroundColor Yellow
        return $DomainToken
    }
}

function Resolve-AccountSid {
    <#
    .SYNOPSIS
        Resolves DOMAIN\Username or user@domain.com to a SID string.

    .DESCRIPTION
        Two-stage, ADWS-free strategy so foreign/cross-forest accounts can be
        validated even when Active Directory Web Services (TCP 9389) to their
        home domain is unreachable:

          1. LSA translation (NTAccount.Translate) - fast, works for most trusts.
          2. LDAP fallback (TCP 389) - binds to a DC in the account's OWN domain
             (located via DC Locator) and reads objectSid directly. LDAP is
             normally open across a trust even when ADWS and LSA down-level
             name translation are not.
    #>
    param(
        [Parameter(Mandatory=$true)][string]$Account
    )

    # Stage 1: LSA translation over the trust.
    try {
        $nt = New-Object System.Security.Principal.NTAccount($Account)
        return $nt.Translate([System.Security.Principal.SecurityIdentifier]).Value
    }
    catch { }

    # Stage 2: LDAP lookup in the account's home domain.
    $domainToken = $null
    $filter      = $null
    if ($Account -match '\\') {
        $parts       = $Account -split '\\', 2
        $domainToken = $parts[0]
        $sam         = ($parts[1] -replace '[()\\*]', '')
        $filter      = "(&(objectClass=user)(sAMAccountName=$sam))"
    }
    elseif ($Account -match '@') {
        $parts       = $Account -split '@', 2
        $domainToken = $parts[1]
        $safeUpn     = ($Account -replace '[()\\*]', '')
        $filter      = "(&(objectClass=user)(userPrincipalName=$safeUpn))"
    }
    else {
        throw "Could not resolve account '$Account'. Expected DOMAIN\Username or user@domain.com."
    }

    $dcHost = $null
    try {
        $dc     = Get-ADDomainController -DomainName $domainToken -Discover -NextClosestSite -ErrorAction Stop
        $dcHost = ($dc.HostName | Select-Object -First 1)
    }
    catch {
        throw "Could not locate a domain controller for domain '$domainToken'. Check the domain name spelling and that the domain is reachable. $($_.Exception.Message)"
    }

    try {
        $root     = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dcHost")
        $searcher = New-Object System.DirectoryServices.DirectorySearcher($root)
        $searcher.Filter   = $filter
        $searcher.PageSize = 1
        [void]$searcher.PropertiesToLoad.Add("objectSid")
        $result = $searcher.FindOne()
        if (-not $result) {
            throw "No account matched '$Account' in domain '$domainToken' (searched DC '$dcHost')."
        }
        $sidBytes = $result.Properties["objectsid"][0]
        return (New-Object System.Security.Principal.SecurityIdentifier($sidBytes, 0)).Value
    }
    catch {
        throw "Could not resolve account '$Account' to a SID via LDAP on '$dcHost'. $($_.Exception.Message)"
    }
}

function Test-ProtectedUsersGroup {
    <#
    .SYNOPSIS
        Checks whether the given SID is a member of the Protected Users
        group in the specified domain.

    .DESCRIPTION
        Resolves the actual Protected Users group SID by querying Get-ADDomain
        on the target server and appending RID 525 to the returned DomainSID.
        Group membership is then tested with strict SID equality - no name
        match and no regex. This prevents false positives from same-named
        local groups and avoids tripping on any SID that happens to end in
        "-525".

        Takes the account's SID directly (resolved via Resolve-AccountSid)
        rather than a full AD user object, so this does not depend on a
        prior Get-ADUser call to the account's own domain succeeding -
        Get-ADPrincipalGroupMembership -Identity accepts a SID string just
        as well as a user object.

        Tri-state return (string):
          "Passed"  - confirmed NOT a member of Protected Users
          "Failed"  - confirmed member of Protected Users
          "Unknown" - AD query failed (domain SID or group membership could
                      not be retrieved). Reported separately so callers do
                      not silently treat a query failure as a pass.
    #>
    param(
        [Parameter(Mandatory=$true)][string]$Sid,
        [Parameter(Mandatory=$true)][string]$Server
    )

    # Resolve the actual Protected Users SID in the user's home domain.
    # If this fails we cannot determine membership with confidence - return Unknown.
    try {
        $domainSid         = (Get-ADDomain -Server $Server -ErrorAction Stop).DomainSID.Value
        $protectedUsersSid = "$domainSid-525"
    }
    catch {
        Write-Host "Protected Users Check: UNKNOWN - could not resolve domain SID ($($_.Exception.Message))" -ForegroundColor Yellow
        return "Unknown"
    }

    try {
        $groups = Get-ADPrincipalGroupMembership -Identity $Sid -Server $Server -ErrorAction Stop
    }
    catch {
        Write-Host "Protected Users Check: UNKNOWN - group membership query failed ($($_.Exception.Message))" -ForegroundColor Yellow
        return "Unknown"
    }

    $inProtectedUsers = $false
    foreach ($g in $groups) {
        if ($g.SID.Value -eq $protectedUsersSid) {
            $inProtectedUsers = $true
            break
        }
    }

    if ($inProtectedUsers) {
        Write-Host "Protected Users Check: FAILED" -ForegroundColor Red
        Write-Host "Service account is a member of Protected Users." -ForegroundColor Red
        Write-Host "NTLM authentication is blocked for Protected Users members." -ForegroundColor Red
        Write-Host "DsAddSidHistory will fail. Remove the account from Protected Users before migration." -ForegroundColor Red
        return "Failed"
    }
    else {
        Write-Host "Protected Users Check: PASSED (not a member)" -ForegroundColor Green
        return "Passed"
    }
}

function Get-UserTransitiveSids {
    <#
    .SYNOPSIS
        Returns a hashtable with the user's own SID plus every transitive group
        SID, using the tokenGroups constructed attribute when available.

    .DESCRIPTION
        tokenGroups is the constructed attribute AD itself uses for its access
        check. It is only readable when binding directly to a specific user
        object (not via -Filter), so this helper uses Get-ADUser -Identity
        exactly. If tokenGroups is not returned (locked-down delegated env,
        or the account's home domain ADWS is unreachable), the function falls
        back to Get-ADPrincipalGroupMembership -Recursive for a best-effort
        transitive set. If both paths fail, the function returns a hashtable
        with Status="Unknown" so callers can preserve tri-state semantics.

        Takes the account's SID directly (resolved via Resolve-AccountSid)
        rather than a full AD user object.

        tokenGroups specifically requires a base-scope search bound to the
        object's OWN DistinguishedName - Get-ADUser -Identity <SID> resolves
        via a filtered search internally rather than a direct DN bind, and
        AD refuses to compute tokenGroups over anything but a base search
        ("The requested search operation is only supported for base
        searches."). So the DN is resolved first via a plain (non-tokenGroups)
        SID-based lookup, then re-queried by DN for the tokenGroups read.

        Get-ADPrincipalGroupMembership -Identity DOES accept a SID string
        directly (used in the fallback below), and already returns
        transitive/nested group membership by design - it has no -Recursive
        parameter (unlike Get-ADGroupMember, which needs one to expand
        nested groups).

        Returns a hashtable:
          Status = "Ok" | "Unknown"
          Sids   = [string[]] (user SID + group SIDs) or $null on Unknown
          Source = "tokenGroups" | "Recursive" | "None"
    #>
    param(
        [Parameter(Mandatory=$true)][string]$Sid,
        [Parameter(Mandatory=$true)][string]$Server
    )

    # Primary: tokenGroups (constructed attribute; requires a base-scope
    # bind to the object's own DN, so resolve the DN first).
    try {
        $dn = (Get-ADUser -Identity $Sid -Server $Server -ErrorAction Stop).DistinguishedName
        $userObj = Get-ADUser -Identity $dn -Server $Server -Properties tokenGroups -ErrorAction Stop
        $tg = @()
        if ($userObj.tokenGroups) {
            foreach ($entry in $userObj.tokenGroups) {
                if ($entry -and $entry.Value) { $tg += $entry.Value }
            }
        }
        if ($tg.Count -gt 0) {
            $sids = @($Sid) + $tg
            return @{ Status = "Ok"; Sids = $sids; Source = "tokenGroups" }
        }
        # tokenGroups returned empty -> treat as a soft failure and fall through.
    }
    catch {
        Write-Host "tokenGroups read failed on $Server ($($_.Exception.Message)); trying recursive group membership fallback." -ForegroundColor Yellow
    }

    # Fallback: Get-ADPrincipalGroupMembership already returns transitive
    # group membership by design - no -Recursive parameter exists on it.
    try {
        $groups = Get-ADPrincipalGroupMembership -Identity $Sid -Server $Server -ErrorAction Stop
        $groupSids = @()
        foreach ($g in $groups) {
            if ($g.SID -and $g.SID.Value) { $groupSids += $g.SID.Value }
        }
        $sids = @($Sid) + $groupSids
        return @{ Status = "Ok"; Sids = $sids; Source = "Recursive" }
    }
    catch {
        Write-Host "Recursive group membership fallback failed on $Server ($($_.Exception.Message))." -ForegroundColor Yellow
    }

    return @{ Status = "Unknown"; Sids = $null; Source = "None" }
}

function Test-PrivilegedGroupMembershipBySid {
    <#
    .SYNOPSIS
        SID-based FACT check for membership in Domain Admins (RID 512),
        Enterprise Admins (RID 519, forest root domain only), and the
        BUILTIN Administrators group (well-known SID S-1-5-32-544).

    .DESCRIPTION
        Name-based lookups break on localized AD installs (e.g. the group
        is called "Administradores del dominio" in es-ES forests) and on
        cross-forest queries where the parent-domain group names differ.
        Resolving by SID is canonical and locale-independent.

        Enterprise Admins exists only in the forest root domain. If the
        current server is a child-domain DC and Get-ADForest fails, or the
        forest root domain lookup fails, the EA branch is marked Unknown
        but DA and Administrators are still evaluated.

        This function reports the FACT of membership only. The caller
        decides what that means for the overall Permissions verdict (ADMT /
        Quest ODM require privileged membership as the PASS condition on
        source, and as one of two PASS paths on target alongside the
        delegated Migrate-SID-History extended right).

        Returns a tri-state string:
          "Yes"     = account IS a transitive member of at least one of
                      Domain Admins / Enterprise Admins / Administrators.
          "No"      = at least one branch resolved successfully and no
                      privileged SID intersected the user's token.
          "Unknown" = neither Domain Admins nor Enterprise Admins SIDs
                      could be resolved (BUILTIN\Administrators alone is
                      too weak to declare a definitive "No").
    #>
    param(
        [Parameter(Mandatory=$true)][hashtable]$UserSidSet,
        [Parameter(Mandatory=$true)][string]$Server,
        [Parameter(Mandatory=$false)][string]$RoleLabel = ""
    )

    $prefix = if ($RoleLabel) { "$RoleLabel privileged-group check" } else { "Privileged-group check" }

    if ($UserSidSet.Status -ne "Ok" -or -not $UserSidSet.Sids) {
        Write-Host "$prefix UNKNOWN - could not enumerate user's transitive group SIDs" -ForegroundColor Yellow
        return "Unknown"
    }

    $userSids = $UserSidSet.Sids

    # Resolve Domain Admins (RID 512) via the source/target domain SID.
    $domainAdminsSid = $null
    try {
        $domainSid = (Get-ADDomain -Server $Server -ErrorAction Stop).DomainSID.Value
        $domainAdminsSid = "$domainSid-512"
    }
    catch {
        Write-Host "$prefix - Domain Admins SID lookup failed on $Server ($($_.Exception.Message))" -ForegroundColor Yellow
    }

    # Resolve Enterprise Admins (RID 519) via the forest root domain.
    $enterpriseAdminsSid = $null
    $eaBranchUnknown = $false
    try {
        $forestRootFqdn = (Get-ADForest -Server $Server -ErrorAction Stop).RootDomain
        if ($forestRootFqdn) {
            try {
                $forestRootDomainSid = (Get-ADDomain -Identity $forestRootFqdn -Server $forestRootFqdn -ErrorAction Stop).DomainSID.Value
                $enterpriseAdminsSid = "$forestRootDomainSid-519"
            }
            catch {
                Write-Host "$prefix - Enterprise Admins forest-root lookup failed ($forestRootFqdn): $($_.Exception.Message)" -ForegroundColor Yellow
                $eaBranchUnknown = $true
            }
        }
        else {
            $eaBranchUnknown = $true
        }
    }
    catch {
        Write-Host "$prefix - Get-ADForest failed on $Server ($($_.Exception.Message)); Enterprise Admins branch will be UNKNOWN" -ForegroundColor Yellow
        $eaBranchUnknown = $true
    }

    # BUILTIN\Administrators - well-known SID, no lookup required.
    $builtinAdminsSid = "S-1-5-32-544"

    # Intersect.
    $daBranchResolved = $domainAdminsSid -ne $null
    $eaBranchResolved = $enterpriseAdminsSid -ne $null
    $builtinBranchResolved = $true

    $isPrivileged = $false
    if ($daBranchResolved -and ($userSids -contains $domainAdminsSid)) { $isPrivileged = $true }
    if ($eaBranchResolved -and ($userSids -contains $enterpriseAdminsSid)) { $isPrivileged = $true }
    if ($builtinBranchResolved -and ($userSids -contains $builtinAdminsSid)) { $isPrivileged = $true }

    if ($isPrivileged) {
        Write-Host "${prefix}: account IS a member of a privileged group (Domain Admins / Enterprise Admins / Administrators)" -ForegroundColor Green
        return "Yes"
    }

    # Not privileged by any resolved branch. If DA and EA both failed, we
    # cannot declare a definitive "No" (BUILTIN\Administrators alone does
    # not cover the domain/forest admin paths).
    if (-not $daBranchResolved -and -not $eaBranchResolved) {
        Write-Host "$prefix UNKNOWN - neither Domain Admins nor Enterprise Admins SIDs could be resolved" -ForegroundColor Yellow
        return "Unknown"
    }

    if ($eaBranchUnknown) {
        Write-Host "${prefix}: account is NOT a member of any resolved privileged group (Enterprise Admins branch was UNKNOWN; DA and BUILTIN cleared)" -ForegroundColor Cyan
    }
    else {
        Write-Host "${prefix}: account is NOT a member of any privileged group" -ForegroundColor Cyan
    }
    return "No"
}

function Test-MigrateSidHistoryAcl {
    <#
    .SYNOPSIS
        Verifies the user (or any of its transitive groups) holds either the
        Migrate-SID-History ExtendedRight or GenericAll on the domain root.

    .DESCRIPTION
        Uses the already-expanded tokenGroups SID set from Get-UserTransitiveSids
        so nested-group delegations are detected.

        Reads the ACL via an explicit LDAP bind to $Server rather than the
        "AD:" PSDrive. The AD: PSDrive connects using the logged-on USER'S
        default domain context regardless of the DN path given to it, so
        under a cross-domain logon it can fail with "Unable to contact...
        Active Directory Web Services" even when $Server itself is
        reachable. Matching ACEs by raw SID (the rules are requested typed
        as SecurityIdentifier) also removes the per-ACE
        IdentityReference.Translate() call, which itself could depend on
        reaching a foreign domain.

        Returns a tri-state string:
          "Passed"  = delegated right confirmed on domain root ACL.
          "Failed"  = no matching ACE found.
          "Unknown" = SID set could not be built OR the ACL could not be read.
    #>
    param(
        [Parameter(Mandatory=$true)][hashtable]$UserSidSet,
        [Parameter(Mandatory=$true)][string]$Server
    )

    if ($UserSidSet.Status -ne "Ok" -or -not $UserSidSet.Sids) {
        Write-Host "Migrate-SID-History ACL check: UNKNOWN (transitive SID set unavailable; fallback source=$($UserSidSet.Source))" -ForegroundColor Yellow
        return "Unknown"
    }

    $allSids = $UserSidSet.Sids

    try {
        $domainDN = (Get-ADDomain -Server $Server -ErrorAction Stop).DistinguishedName
    }
    catch {
        Write-Host "Migrate-SID-History ACL check: UNKNOWN (could not resolve domain DN on ${Server}: $($_.Exception.Message))" -ForegroundColor Yellow
        return "Unknown"
    }

    $rules = $null
    try {
        $de    = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$Server/$domainDN")
        $rules = $de.ObjectSecurity.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    }
    catch {
        Write-Host "Migrate-SID-History ACL check: UNKNOWN (LDAP://$Server/$domainDN ACL read failed: $($_.Exception.Message))" -ForegroundColor Yellow
        return "Unknown"
    }

    $sidHistoryGuid = [Guid]"ba33815a-4f93-4c76-87f3-57574bff8109"
    $hasPermission = $false

    foreach ($ace in $rules) {
        if ($ace.AccessControlType -ne 'Allow') { continue }
        if (-not ($allSids -contains $ace.IdentityReference.Value)) { continue }

        $hasRight =
            (
                (($ace.ActiveDirectoryRights -band [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight) -ne 0) -and
                ($ace.ObjectType -eq $sidHistoryGuid)
            ) -or
            (
                (($ace.ActiveDirectoryRights -band [System.DirectoryServices.ActiveDirectoryRights]::GenericAll) -ne 0)
            )

        if ($hasRight) { $hasPermission = $true; break }
    }

    if ($hasPermission) {
        Write-Host "Migrate-SID-History ACL check: PASSED (delegated right confirmed on domain root)" -ForegroundColor Green
        return "Passed"
    }
    else {
        Write-Host "Migrate-SID-History ACL check: FAILED (no Migrate-SID-History ExtendedRight or GenericAll on domain root for user or any transitive group)" -ForegroundColor Red
        return "Failed"
    }
}

function Get-PDCeRole {
    try {
        # Bind to the LOCAL domain's DC so a cross-domain logon does not
        # misdirect this query to the (possibly unreachable) user domain.
        $localServer = Get-LocalDomainServer
        $domain = Get-ADDomain -Server $localServer -ErrorAction Stop
        $pdcEmulator = $domain.PDCEmulator
        $currentComputer = Get-ComputerFqdn

        $passed = $currentComputer -ieq $pdcEmulator
        if ($passed) {
            Write-Host "PDCe Test: PASSED" -ForegroundColor Green
        } else {
            Write-Host "PDCe Test: FAILED" -ForegroundColor Red
            Write-Host "Current machine ($currentComputer) is not the PDC emulator ($pdcEmulator)." -ForegroundColor Red
        }
        return $passed
    }
    catch {
        Write-Host "PDCe Test: FAILED" -ForegroundColor Red
        Write-Host "Error retrieving domain information: $($_.Exception.Message)" -ForegroundColor Red
        return $false
    }
}

function Get-LastReboot {
    try {
        (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
    }
    catch {
        Write-Host "Error retrieving last reboot time: $($_.Exception.Message)" -ForegroundColor Red
        return $null
    }
}

function Get-SourceGroupCheck {
    try {
        # Bind to the LOCAL domain's DC so a cross-domain logon does not
        # misdirect these queries to the (possibly unreachable) user domain.
        $localServer = Get-LocalDomainServer
        $adDomain    = Get-ADDomain -Server $localServer -ErrorAction Stop
        $netBiosName = $adDomain.NetBIOSName
        $groupName = $netBiosName + '$$$'

        # Retrieve the group and include GroupScope so we can validate it is Domain Local
        $group = Get-ADGroup `
            -Filter { Name -eq $groupName } `
            -SearchBase $adDomain.DistinguishedName `
            -SearchScope Subtree `
            -Properties GroupScope `
            -Server $localServer `
            -ErrorAction Stop

        if (-not $group) {
            Write-Host "Group Check: FAILED" -ForegroundColor Red
            Write-Host "Expected group $groupName was not found." -ForegroundColor Red
            return $false
        }

        # Validate the group is Domain Local
        if ($group.GroupScope -ne 'DomainLocal') {
            Write-Host "Group Check: FAILED" -ForegroundColor Red
            Write-Host "Group '$groupName' exists but is not a Domain Local group. Detected scope: '$($group.GroupScope)'." -ForegroundColor Red
            return $false
        }

        $members = Get-ADGroupMember -Identity $group.DistinguishedName -Server $localServer -ErrorAction Stop

        if ($members.Count -gt 0) {
            Write-Host "Group Check: FAILED" -ForegroundColor Red
            Write-Host "Group '$groupName' has members." -ForegroundColor Red
            return $false
        }

        Write-Host "Group Check: PASSED" -ForegroundColor Green
        return $true
    }
    catch {
        Write-Host "Group Check: FAILED" -ForegroundColor Red
        Write-Host "Error checking group: $($_.Exception.Message)" -ForegroundColor Red
        return $false
    }
}


function Get-TcpipClientSupport {
    try {
        $regPath  = "HKLM:\SYSTEM\CurrentControlSet\Control\LSA"
        $regValue = "TcpipClientSupport"

        $value = Get-ItemProperty -Path $regPath -Name $regValue -ErrorAction Stop

        if ($value.$regValue -ne 1) {
            Write-Host "TcpipClientSupport test: FAILED" -ForegroundColor Red
            Write-Host "Registry value '$regValue' is not set to 1." -ForegroundColor Red
            return @{ Passed = $false; Note = "" }
        }

        $lastReboot = Get-LastReboot
        if ($null -eq $lastReboot) {
            Write-Host "TcpipClientSupport test: PASSED (with warning)" -ForegroundColor Yellow
            Write-Host "Unable to retrieve last reboot time. If TcpipClientSupport was set recently, a reboot may still be required." -ForegroundColor Yellow
            return @{ Passed = $true; Note = "NOTE: Unable to retrieve last reboot time. If this setting was recently added, a reboot is required to activate." }
        }

        $daysSinceReboot = (Get-Date) - $lastReboot
        $days = $daysSinceReboot.TotalDays.ToString('N0')
        if ($daysSinceReboot.TotalDays -gt 7) {
            Write-Host "TcpipClientSupport test: PASSED (with warning)" -ForegroundColor Yellow
            Write-Host "This server has not been rebooted in $days days." -ForegroundColor Yellow
            Write-Host "If 'TcpipClientSupport' was changed recently, reboot is required for it to take effect." -ForegroundColor Yellow
            return @{ Passed = $true; Note = "NOTE: This server has not rebooted in $days days. If this setting was recently added, a reboot is required to activate." }
        }

        Write-Host "TcpipClientSupport test: PASSED" -ForegroundColor Green
        return @{ Passed = $true; Note = "" }
    }
    catch {
        Write-Host "TcpipClientSupport test: FAILED" -ForegroundColor Red
        Write-Host "Error checking TcpipClientSupport: $($_.Exception.Message)" -ForegroundColor Red
        return @{ Passed = $false; Note = "" }
    }
}

# ----------------------
# Windows Server 2025 + Workgroup Detection (PSP Server)
# ----------------------
function Get-PSPWorkgroupServer2025Check {
    <#
    .SYNOPSIS
        Detects Windows Server 2025 (build >= 26100) joined to a WORKGROUP on
        the PSP server. PowerSyncPro requires domain membership on 2025+
        servers unless a Remote Sync Agent is used. Returns $true (Passed)
        unless both conditions are met, in which case returns $false (Failed).
    #>
    Write-Host "Windows Server 2025 / Workgroup Membership Check (PSP Server)" -ForegroundColor Cyan
    Write-Host ("-" * 52) -ForegroundColor Cyan

    $buildNumber = 0
    $partOfDomain = $true
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $buildNumber = [int]$os.BuildNumber
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $partOfDomain = [bool]$cs.PartOfDomain
    }
    catch {
        Write-Host "Could not determine OS build/domain membership: $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Host "Server 2025 / Workgroup check: SKIPPED" -ForegroundColor Yellow
        return $true
    }

    $isServer2025 = ($buildNumber -ge 26100)

    if ($isServer2025 -and -not $partOfDomain) {
        Write-Host "Windows Server 2025 / Workgroup Check: FAILED" -ForegroundColor Red
        Write-Host "Windows Server 2025 has been detected in a WORKGROUP. When running PowerSyncPro on a 2025+ server, it will need to be joined to the target Active Directory domain, or a Remote Sync Agent will need to be used." -ForegroundColor Red
        return $false
    }
    elseif ($isServer2025) {
        Write-Host "Windows Server 2025 detected (build $buildNumber), domain-joined." -ForegroundColor Green
        Write-Host "Windows Server 2025 / Workgroup Check: PASSED" -ForegroundColor Green
    }
    else {
        Write-Host "OS build: $buildNumber (not Server 2025). Workgroup check not applicable." -ForegroundColor Cyan
        Write-Host "Windows Server 2025 / Workgroup Check: PASSED" -ForegroundColor Green
    }

    return $true
}

# ----------------------
# Connectivity tests
# ----------------------
function Test-IsPrivateIPv4 {
    param([Parameter(Mandatory=$true)][string]$IP)
    $addr = $null
    if (-not [System.Net.IPAddress]::TryParse($IP, [ref]$addr)) { return $false }
    if ($addr.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $true } # skip IPv6 here
    $b = $addr.GetAddressBytes()
    if ($b[0] -eq 10)                                      { return $true }  # 10.0.0.0/8
    if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $true }  # 172.16.0.0/12
    if ($b[0] -eq 192 -and $b[1] -eq 168)                  { return $true }  # 192.168.0.0/16
    if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return $true }  # 100.64.0.0/10 CGNAT
    if ($b[0] -eq 169 -and $b[1] -eq 254)                  { return $true }  # link-local
    if ($b[0] -eq 127)                                     { return $true }  # loopback
    return $false
}

function Test-DnsResolution {
    <#
    .SYNOPSIS
        Resolves a name, PRINTS the addresses returned, and warns when a name
        resolves to a PUBLIC address - the tell-tale sign that there is no
        internal DNS path (conditional forwarder / stub zone) to that domain
        and the query fell through to a public resolver (e.g. a parking/
        wildcard IP). In that case the port tests that follow are meaningless
        until DNS is corrected.
    #>
    param([Parameter(Mandatory=$true)][string]$Name)
    try {
        $recs = Resolve-DnsName -Name $Name -Type A -ErrorAction Stop | Where-Object { $_.IPAddress }
        $ips  = @($recs | Select-Object -ExpandProperty IPAddress -Unique)
        if (-not $ips -or $ips.Count -eq 0) {
            Write-Host "DNS Test: FAILED (no A record for $Name)" -ForegroundColor Red
            return $false
        }
        Write-Host "DNS Test: PASSED ($Name -> $($ips -join ', '))" -ForegroundColor Green
        $anyPublic = $false
        foreach ($ip in $ips) {
            if (-not (Test-IsPrivateIPv4 -IP $ip)) {
                $anyPublic = $true
                Write-Host "WARNING: $Name resolved to PUBLIC address $ip." -ForegroundColor Yellow
                Write-Host "         This usually means there is no internal DNS path to that domain and the name" -ForegroundColor Yellow
                Write-Host "         fell through to a public resolver. Add a conditional forwarder/stub zone for" -ForegroundColor Yellow
                Write-Host "         the other domain and re-test - the port results below cannot be trusted yet." -ForegroundColor Yellow
            }
        }
        return (-not $anyPublic)
    }
    catch {
        Write-Host "DNS Test: FAILED ($($_.Exception.Message))" -ForegroundColor Red
        return $false
    }
}

function Test-Port {
    param(
        [Parameter(Mandatory=$true)][string]$ComputerName,
        [Parameter(Mandatory=$true)][int]$Port,
        [Parameter(Mandatory=$true)][string]$Label
    )

    $originalProgress = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    try {
        $test = Test-NetConnection -ComputerName $ComputerName -Port $Port -ErrorAction Stop
        if ($test.TcpTestSucceeded) {
            Write-Host "$Label test (TCP $Port): PASSED" -ForegroundColor Green
            return $true
        } else {
            Write-Host "$Label test (TCP $Port): FAILED" -ForegroundColor Red
            return $false
        }
    }
    catch {
        Write-Host "$Label test (TCP $Port): FAILED" -ForegroundColor Red
        return $false
    }
    finally {
        $ProgressPreference = $originalProgress
    }
}

function Test-AdConnectivityProfile {
    param(
        [Parameter(Mandatory=$true)][string]$TargetFqdn
    )

    $results = [ordered]@{
        DnsPassed   = $false
        Rpc135      = $false
        Smb445      = $false
        Ldap389     = $false
        Ldaps636    = $false
    }

    # DNS
    try {
        Resolve-DnsName $TargetFqdn -ErrorAction Stop | Out-Null
        Write-Host "DNS Test: PASSED" -ForegroundColor Green
        $results.DnsPassed = $true
    } catch {
        Write-Host "DNS Test: FAILED" -ForegroundColor Red
        $results.DnsPassed = $false
    }

    # Core ports
    $results.Rpc135     = Test-Port -ComputerName $TargetFqdn -Port 135 -Label "RPC Endpoint Mapper"
    $results.Smb445     = Test-Port -ComputerName $TargetFqdn -Port 445 -Label "SMB"
    $results.Ldap389    = Test-Port -ComputerName $TargetFqdn -Port 389 -Label "LDAP"
    $results.Ldaps636   = Test-Port -ComputerName $TargetFqdn -Port 636 -Label "LDAPS"

    Show-RpcDynamicPortGuidance -TargetFqdn $TargetFqdn

    # Helpful interpretation (doesn't change pass/fail):
    if ($results.Ldaps636 -eq $false) {
        Write-Host "Note: LDAPS (636) being blocked isn't always fatal unless your environment/tooling requires LDAPS specifically." -ForegroundColor Yellow
    }

    return $results
}


function Test-PSPTGTIDHistoryConnectivity {
    param(
        [Parameter(Mandatory=$true)][string]$SourceFqdn
    )

    $dnsPassed  = Test-DnsResolution -Name $SourceFqdn
    $rpcPassed  = Test-Port -ComputerName $SourceFqdn -Port 135 -Label "RPC Endpoint Mapper"
    $smbPassed  = Test-Port -ComputerName $SourceFqdn -Port 445 -Label "SMB"
    $ldapPassed = Test-Port -ComputerName $SourceFqdn -Port 389 -Label "LDAP"

    Show-RpcDynamicPortGuidance -TargetFqdn $SourceFqdn

    return @{
        DnsPassed  = $dnsPassed
        RpcPassed  = $rpcPassed
        SmbPassed  = $smbPassed
        LdapPassed = $ldapPassed
    }
}

function Test-RpcHighPortConnectivity {
    param(
        [Parameter(Mandatory=$true)][string]$SourceFqdn,
        [int]$ProgressSeconds = 30
    )

    Write-Host "RPC High Port Test (Dynamic RPC / TCP 49152-65535)" -ForegroundColor Cyan
    Write-Host ("-" * 52) -ForegroundColor Cyan

    # Check rpcping availability
    $rpcpingCmd = Get-Command "rpcping.exe" -ErrorAction SilentlyContinue
    if (-not $rpcpingCmd) {
        Write-Host "RPC High Port Test: SKIPPED" -ForegroundColor Yellow
        Write-Host "rpcping.exe was not found in the system PATH." -ForegroundColor Yellow
        Write-Host "Ensure this server has RSAT or Windows Support Tools installed." -ForegroundColor Yellow
        return "Skipped"
    }

    Write-Host "rpcping.exe found: $($rpcpingCmd.Source)" -ForegroundColor Cyan
    Write-Host "Running 3 successive rpcping tests to $SourceFqdn ..." -ForegroundColor Cyan
    Write-Host "Each test contacts the RPC Endpoint Mapper (TCP 135) and connects via a dynamically" -ForegroundColor Cyan
    Write-Host "allocated high port - the same path used by sidHistory migration." -ForegroundColor Cyan

    $rpcpingSource = $rpcpingCmd.Source
    $allPassed     = $true

    for ($run = 1; $run -le 3; $run++) {

        $job = Start-Job -ScriptBlock {
            param($server, $exe)
            $output = & $exe -s $server -t ncacn_ip_tcp 2>&1
            [PSCustomObject]@{
                Output   = ($output | Out-String).Trim()
                ExitCode = $LASTEXITCODE
            }
        } -ArgumentList $SourceFqdn, $rpcpingSource

        # Progress bar for this run
        $barWidth = 30
        $elapsed  = 0

        while ($elapsed -lt $ProgressSeconds) {
            $done    = Wait-Job -Job $job -Timeout 1
            $elapsed++
            $filled  = [Math]::Min([int](($elapsed / $ProgressSeconds) * $barWidth), $barWidth)
            $bar     = ("#" * $filled) + ("." * ($barWidth - $filled))
            Write-Host "`r  Run $run / 3  [$bar] ${elapsed}s  " -NoNewline -ForegroundColor Cyan
            if ($done) { break }
        }

        if ($job.State -eq 'Running') {
            Write-Host "`r  Run $run / 3  [##############################] still running...  " -NoNewline -ForegroundColor Yellow
            Wait-Job -Job $job | Out-Null
        }

        Write-Host ""

        $result = Receive-Job -Job $job -ErrorAction SilentlyContinue
        Remove-Job -Job $job -Force | Out-Null

        if ($null -eq $result) {
            Write-Host "  Run $run : FAILED  (no result received from job)" -ForegroundColor Red
            $allPassed = $false
        }
        else {
            $passed = ($result.ExitCode -eq 0) -or ($result.Output -imatch "Completed\s+\d+\s+call")
            if ($passed) {
                Write-Host ("  Run {0} : PASSED  - {1}" -f $run, $result.Output) -ForegroundColor Green
            }
            else {
                Write-Host ("  Run {0} : FAILED  - {1}" -f $run, $result.Output) -ForegroundColor Red
                $allPassed = $false
            }
        }
    }

    if ($allPassed) {
        Write-Host "RPC High Port Test: PASSED" -ForegroundColor Green
        Write-Host "All 3 rpcping runs confirmed dynamic RPC high-port connectivity to $SourceFqdn." -ForegroundColor Green
    }
    else {
        Write-Host "RPC High Port Test: FAILED" -ForegroundColor Red
        Write-Host "One or more rpcping runs failed. Verify TCP 49152-65535 is permitted from this server to $SourceFqdn." -ForegroundColor Red
    }

    return $allPassed
}

function Test-PSPsidHistoryConnectivity {
    $fqdn = Read-Host "Enter the FQDN of the Target PDCe Server"

    # DNS test
    try {
        Resolve-DnsName $fqdn -ErrorAction Stop | Out-Null
        Write-Host "DNS Test: PASSED" -ForegroundColor Green
        $dnsPassed = $true
    } catch {
        Write-Host "DNS Test: FAILED" -ForegroundColor Red
        $dnsPassed = $false
    }

    $rpcPassed = Test-Port -ComputerName $fqdn -Port 135 -Label "RPC Endpoint Mapper"
    $smbPassed = Test-Port -ComputerName $fqdn -Port 445 -Label "SMB"

    Show-RpcDynamicPortGuidance -TargetFqdn $fqdn

    return @{
        DnsPassed = $dnsPassed
        RpcPassed = $rpcPassed
        SmbPassed = $smbPassed
    }
}

# ----------------------
# Service account permission checks
# ----------------------
function Get-SourceAccountPermissions {
    $username = Read-Host "Please type the username of the SOURCE PSP service account (DOMAIN\Username or UserPrincipalName user@domain.com), or ENTER to skip"
    if ([string]::IsNullOrWhiteSpace($username)) {
        Write-Host "Source Account Permissions: SKIPPED" -ForegroundColor Yellow
        return @{ Permissions = "Skipped"; ProtectedUsers = "Skipped" }
    }

    try {
        if (($username -notmatch '\\') -and ($username -notmatch '@')) {
            throw "Invalid format. Expected DOMAIN\Username or user@domain.com."
        }

        # Resolve the account to a SID over the trust (LSA translation,
        # falling back to a direct LDAP read against the account's own
        # domain) instead of Get-ADUser, so this does not hard-fail the
        # whole check the moment ADWS to the account's home domain is
        # unreachable - Test-ProtectedUsersGroup / Get-UserTransitiveSids
        # below already degrade gracefully to "Unknown" on their own.
        $sid = Resolve-AccountSid -Account $username

        $domainToken = $null
        if     ($username -match '\\') { $domainToken = ($username -split '\\', 2)[0] }
        elseif ($username -match '@')  { $domainToken = ($username -split '@', 2)[1] }
        $server = Resolve-DomainServer -DomainToken $domainToken

        # Protected Users check (tri-state: Passed / Failed / Unknown)
        $protectedUsersStatus = Test-ProtectedUsersGroup -Sid $sid -Server $server

        # Ask the helper for the FACT of privileged-group membership
        # (Yes / No / Unknown), then apply the ADMT semantics here:
        #   Yes     -> Passed (privileged membership is the documented
        #              source-side ADMT/Quest ODM prereq for sidHistory).
        #   No      -> Failed (source side has no ACL-based fallback).
        #   Unknown -> Unknown (fail-safe; do not flag compatibility).
        $userSidSet = Get-UserTransitiveSids -Sid $sid -Server $server
        $privStatus = Test-PrivilegedGroupMembershipBySid `
            -UserSidSet $userSidSet `
            -Server $server `
            -RoleLabel "Source"

        $permissionsStatus = "Unknown"
        if ($privStatus -eq "Yes") {
            Write-Host "Source Account Permissions: PASSED (account is a member of a privileged group)" -ForegroundColor Green
            $permissionsStatus = "Passed"
        }
        elseif ($privStatus -eq "No") {
            Write-Host "Source Account Permissions: FAILED (account is NOT a member of Domain Admins, Enterprise Admins, or Administrators; ADMT requires one of these for source-side sidHistory migration)" -ForegroundColor Red
            $permissionsStatus = "Failed"
        }
        else {
            Write-Host "Source Account Permissions: UNKNOWN (could not query AD to verify group membership)" -ForegroundColor Yellow
            $permissionsStatus = "Unknown"
        }

        return @{ Permissions = $permissionsStatus; ProtectedUsers = $protectedUsersStatus }
    }
    catch {
        Write-Host "Source Account Permissions: FAILED" -ForegroundColor Red
        Write-Host "Error checking account permissions: $($_.Exception.Message)" -ForegroundColor Red
        return @{ Permissions = "Failed"; ProtectedUsers = "Failed" }
    }
}
function Get-TargetAccountPermissions {
    $username = Read-Host "Please type the username of the TARGET PSP service account (DOMAIN\Username or UserPrincipalName user@domain.com), or ENTER to skip"
    if ([string]::IsNullOrWhiteSpace($username)) {
        Write-Host "Target Account Permissions: SKIPPED" -ForegroundColor Yellow
        Write-Host "Service Account SAM/UPN test: SKIPPED" -ForegroundColor Yellow
        return @{ Permissions = "Skipped"; SamUpn = "Skipped"; ProtectedUsers = "Skipped" }
    }

    try {
        if (($username -notmatch '\\') -and ($username -notmatch '@')) {
            throw "Invalid format. Expected DOMAIN\Username or user@domain.com."
        }

        # Bind to the LOCAL (target) domain's DC so a cross-domain logon does
        # not misdirect the target-side authorization checks below to the
        # (possibly unreachable) user domain.
        $targetServer = Get-LocalDomainServer

        # Resolve the SID over the trust regardless of the account's home
        # domain (LSA translation, falling back to a direct LDAP read
        # against the account's own domain) instead of Get-ADUser, so this
        # does not hard-fail the whole check the moment ADWS to the
        # account's home domain is unreachable.
        $sid = Resolve-AccountSid -Account $username

        $domainToken = $null
        if     ($username -match '\\') { $domainToken = ($username -split '\\', 2)[0] }
        elseif ($username -match '@')  { $domainToken = ($username -split '@', 2)[1] }
        $homeServer = if ($domainToken) { Resolve-DomainServer -DomainToken $domainToken } else { $targetServer }

        # --- Service Account SAM/UPN test (best-effort) ---
        # Reading sAMAccountName/UPN requires reaching the account's HOME
        # domain. Attempt it; if unreachable (e.g. foreign account, ADWS
        # blocked) report a Warning rather than a hard failure, so an
        # unrelated attribute-read hiccup does not mask the SID-based (and
        # therefore reliable) authorization checks below.
        $samUpn = "Warning"
        try {
            $user = Get-ADUser -Identity $sid -Server $homeServer -Properties userPrincipalName,sAMAccountName -ErrorAction Stop
            $upnLeft = ""
            if ($user.userPrincipalName -match '^(.+)@') { $upnLeft = $matches[1] }

            if ($user.sAMAccountName -eq $upnLeft) {
                Write-Host "Service Account SAM/UPN test: PASSED" -ForegroundColor Green
                $samUpn = "Passed"
            }
            else {
                Write-Host "Service Account SAM/UPN test: FAILED" -ForegroundColor Red
                Write-Host "The sAMAccountName must match the left part of the userPrincipalName value for the service account." -ForegroundColor Red
                $samUpn = "Failed"
            }
        }
        catch {
            Write-Host "Service Account SAM/UPN test: WARNING (could not read account attributes)" -ForegroundColor Yellow
            Write-Host "Unable to read sAMAccountName/UPN for '$username' (its home domain may be unreachable). Verify manually." -ForegroundColor Yellow
            $samUpn = "Warning"
        }

        # Protected Users check (tri-state: Passed / Failed / Unknown) -
        # evaluated in the account's OWN (home) domain, same as Source.
        $protectedUsersStatus = Test-ProtectedUsersGroup -Sid $sid -Server $homeServer

        # Build transitive SID set via tokenGroups (matches AD's own
        # access-check evaluation). Fallback to -Recursive group
        # membership; if both fail the ACL check will surface as Unknown.
        $userSidSet = Get-UserTransitiveSids -Sid $sid -Server $homeServer

        # Ask the helper for the FACT of privileged-group membership
        # (Yes / No / Unknown) against the target domain (where the script
        # is running). ADMT's DsAddSidHistory hard-codes a Domain Admins
        # check on the target side, so privileged membership is the
        # documented PASS condition here. If the account is not privileged,
        # we fall through to the delegated Migrate-SID-History ACL check
        # (least-privilege path), which is the only other supported route.
        $privStatus = Test-PrivilegedGroupMembershipBySid `
            -UserSidSet $userSidSet `
            -Server $targetServer `
            -RoleLabel "Target"

        # Privileged membership short-circuits to Passed; no need to read
        # the ACL (privileged principals implicitly hold the right).
        if ($privStatus -eq "Yes") {
            Write-Host "Target Account Permissions: PASSED (privileged group member)" -ForegroundColor Green
            return @{
                Permissions    = "Passed"
                SamUpn         = $samUpn
                ProtectedUsers = $protectedUsersStatus
            }
        }

        # Not privileged (or the privileged-group check was Unknown):
        # check the ACL on the domain root for the Migrate-SID-History
        # extended right or GenericAll. Uses the same tokenGroups-based
        # transitive SID set, so nested-group delegation is detected too.
        $aclStatus = Test-MigrateSidHistoryAcl `
            -UserSidSet $userSidSet `
            -Server $targetServer

        $permissionsStatus = "Failed"
        if ($aclStatus -eq "Passed") {
            Write-Host "Target Account Permissions: PASSED (has delegated Migrate-SID-History right on target domain root)" -ForegroundColor Green
            $permissionsStatus = "Passed"
        }
        elseif ($privStatus -eq "Unknown" -or $aclStatus -eq "Unknown") {
            Write-Host "Target Account Permissions: UNKNOWN (could not fully verify authorization paths)" -ForegroundColor Yellow
            $permissionsStatus = "Unknown"
        }
        else {
            # Both the privileged-group check (No) and the ACL check (Failed)
            # ran to completion and neither authorization path is present.
            Write-Host "Target Account Permissions: FAILED (not a privileged group member AND no delegated Migrate-SID-History right)" -ForegroundColor Red
            $permissionsStatus = "Failed"
        }

        return @{
            Permissions    = $permissionsStatus
            SamUpn         = $samUpn
            ProtectedUsers = $protectedUsersStatus
        }
    }
    catch {
        Write-Host "Target Account Permissions: FAILED" -ForegroundColor Red
        Write-Host "Service Account SAM/UPN test: FAILED" -ForegroundColor Red
        Write-Host "Error checking account permissions: $($_.Exception.Message)" -ForegroundColor Red
        return @{ Permissions = "Failed"; SamUpn = "Failed"; ProtectedUsers = "Failed" }
    }
}

# ----------------------
# Audit policy checks (advanced subcategories only)
# ----------------------
function Get-ADAuditPolicies {

    $advancedSubcategories = [ordered]@{
        "Account Management" = @(
            "Application Group Management",
            "Computer Account Management",
            "Distribution Group Management",
            "Other Account Management Events",
            "Security Group Management",
            "User Account Management"
        )
        "DS Access" = @(
            "Detailed Directory Service Replication",
            "Directory Service Access",
            "Directory Service Changes",
            "Directory Service Replication"
        )
    }

    $advancedDesiredSettings = @{}
    foreach ($group in $advancedSubcategories.Keys) {
        foreach ($subcat in $advancedSubcategories[$group]) {
            if ($group -eq "Account Management") {
                $advancedDesiredSettings[$subcat] = @{ Success = "Enabled"; Failure = "Enabled" }
            } else {
                $advancedDesiredSettings[$subcat] = @{ Success = "Enabled" }
            }
        }
    }

    function Get-AuditPolicy {
        param(
            [Parameter(Mandatory=$true)][string]$Name
        )

        function Convert-InclusionToFlags {
            param([string]$InclusionSetting)

            if (-not $InclusionSetting) { return $null }
            $s = $InclusionSetting.Trim()

            switch ($s) {
                "No Auditing"         { return 0 }
                "Success"             { return 1 }
                "Failure"             { return 2 }
                "Success and Failure" { return 3 }
                default               { return $null }
            }
        }

        try {
            # Attempt 1: CSV-style report output (/r)
            $csvOutput = auditpol /get /subcategory:"$Name" /r 2>$null
            if ($LASTEXITCODE -eq 0 -and $csvOutput) {
                $data = $csvOutput | ConvertFrom-Csv -ErrorAction SilentlyContinue
                if ($data -and $data.Count -ge 1) {
                    $row = $data | Where-Object { $_."Subcategory" -eq $Name } | Select-Object -First 1
                    if (-not $row) { $row = $data | Select-Object -First 1 }

                    $inclusionStr = $row."Inclusion Setting"
                    $flags = Convert-InclusionToFlags -InclusionSetting $inclusionStr

                    if ($flags -ne $null) {
                        return @{
                            Name      = $Name
                            Success   = if (($flags -band 1) -eq 1) { "Enabled" } else { "Disabled" }
                            Failure   = if (($flags -band 2) -eq 2) { "Enabled" } else { "Disabled" }
                            Inclusion = $inclusionStr
                        }
                    }
                }
            }

            # Attempt 2: Plain text parsing fallback
            $txt = auditpol /get /subcategory:"$Name" 2>$null
            if ($LASTEXITCODE -ne 0 -or -not $txt) { return $null }

            $line = $txt | Where-Object { $_ -match [regex]::Escape($Name) } | Select-Object -First 1
            if (-not $line) { return $null }

            $m = [regex]::Match($line, '(No Auditing|Success and Failure|Success|Failure)\s*$')
            if (-not $m.Success) { return $null }

            $inclusionStr = $m.Groups[1].Value
            $flags = Convert-InclusionToFlags -InclusionSetting $inclusionStr
            if ($flags -eq $null) { return $null }

            return @{
                Name      = $Name
                Success   = if (($flags -band 1) -eq 1) { "Enabled" } else { "Disabled" }
                Failure   = if (($flags -band 2) -eq 2) { "Enabled" } else { "Disabled" }
                Inclusion = $inclusionStr
            }
        }
        catch {
            return $null
        }
    }

    $allPassed = $true

    Write-Host "Audit Policy Configuration Status" -ForegroundColor Green
    Write-Host ("=" * 60) -ForegroundColor Green
    Write-Host "Default Domain Controllers Policy | Computer Configuration | Policies | Windows Settings | Security Settings | Advanced Audit Policy Configuration | Audit Policies" -ForegroundColor Yellow
    Write-Host ("-" * 60) -ForegroundColor Yellow

    foreach ($group in $advancedSubcategories.Keys) {
        Write-Host $group -ForegroundColor Yellow

        foreach ($subcat in $advancedSubcategories[$group]) {
            $policy = Get-AuditPolicy -Name $subcat

            if ($policy) {
                Write-Host "Audit $subcat" -ForegroundColor Cyan

                $desired = $advancedDesiredSettings[$subcat]

                $matchSuccess = ($policy.Success -eq $desired.Success)
                $matchFailure = $true
                if ($desired.ContainsKey('Failure')) {
                    $matchFailure = ($policy.Failure -eq $desired.Failure)
                }

                $match = $matchSuccess -and $matchFailure
                if (-not $match) { $allPassed = $false }

                $successText = "Success: $($policy.Success)"
                if ($policy.Success -eq $desired.Success) {
                    Write-Host $successText -ForegroundColor Green
                } else {
                    Write-Host "$successText (Desired: $($desired.Success))" -ForegroundColor Red
                }

                if ($desired.ContainsKey('Failure')) {
                    $failureText = "Failure: $($policy.Failure)"
                    if ($policy.Failure -eq $desired.Failure) {
                        Write-Host $failureText -ForegroundColor Green
                    } else {
                        Write-Host "$failureText (Desired: $($desired.Failure))" -ForegroundColor Red
                    }
                }
            } else {
                Write-Host "Audit $subcat" -ForegroundColor Cyan
                Write-Host "Unable to retrieve policy" -ForegroundColor Red
                $allPassed = $false
            }
        }
    }

    Write-Host ("=" * 60) -ForegroundColor Green
    return $allPassed
}

# ----------------------
# Summary
# ----------------------
function Display-Summary {
    param([hashtable]$results)

    $maxLength = 0
    foreach ($key in $results.Keys) {
        if ($key.Length -gt $maxLength) { $maxLength = $key.Length }
    }
    $maxLength += 2

    $border = "+" + ("-" * ($maxLength + 10)) + "+"
    Write-Host ""
    Write-Host "Summary" -ForegroundColor Green
    Write-Host $border -ForegroundColor Green

    foreach ($key in $results.Keys) {
        $val = $results[$key]
        $note = ""

        # Support hashtable entries with Value + Note
        if ($val -is [hashtable] -and $val.ContainsKey("Value")) {
            $note = $val.Note
            $val = $val.Value
        }

        $status =
            if ($val -eq "Passed") { "PASSED" }
            elseif ($val -eq "Failed") { "FAILED" }
            elseif ($val -eq "Skipped") { "SKIPPED" }
            elseif ($val -eq "Warning") { "WARNING" }
            elseif ($val -eq "Unknown") { "UNKNOWN" }
            else { if ($val) { "PASSED" } else { "FAILED" } }

        $tag = switch ($status) {
            "PASSED"  { "[+]" }
            "FAILED"  { "[-]" }
            "WARNING" { "[!]" }
            "UNKNOWN" { "[!]" }
            "SKIPPED" { "[!]" }
            default   { "[*]" }
        }
        $color = switch ($status) {
            "PASSED"  { "Green" }
            "FAILED"  { "Red" }
            "WARNING" { "Yellow" }
            "UNKNOWN" { "Yellow" }
            default   { "Yellow" }
        }
        $paddedKey = $key.PadRight($maxLength)
        Write-Host "| $tag $paddedKey| $status" -ForegroundColor $color -NoNewline
        if ($note -and $note -ne "") {
            Write-Host "  $note" -ForegroundColor Yellow
        }
        else {
            Write-Host ""
        }
    }

    Write-Host $border -ForegroundColor Green
    Write-Host ""
}

# ----------------------
# Main menu loop
# ----------------------
do {
    Write-Host "Please select the location from which you are running this sidHistory prereq check script." -ForegroundColor Cyan
    Write-Host "NOTE: This script must be ran from all 3 locations listed below to complete the PreReq check." -ForegroundColor Cyan
    Write-Host ""
    Write-Host "1.) This script is being ran on the PSP Server or Target Remote Agent (PSP Connectivity & Network Prereq Test)"
    Write-Host "2.) This script is being ran on the TARGET PDC Emulator"
    Write-Host "3.) This script is being ran on the SOURCE PDC Emulator"
    Write-Host "4.) Exit"
    Write-Host ""
    $choice = Read-Host "Enter your choice (1-4)"

    switch ($choice) {

        "1" {
            Write-Host "PSP Server or Remote Agent tests" -ForegroundColor Green
            Write-Host ("=" * 60) -ForegroundColor Green

            # Windows Server 2025 + Workgroup detection on the PSP server
            $pspWorkgroup2025Passed = Get-PSPWorkgroupServer2025Check

            $fqdn = Read-Host "Enter the FQDN of the Target PDCe Server"
            $profile = Test-AdConnectivityProfile -TargetFqdn $fqdn

            $rpcHighPassed = Test-RpcHighPortConnectivity -SourceFqdn $fqdn

            $summaryResults = [ordered]@{
                "Server 2025 / Workgroup Check" = $pspWorkgroup2025Passed
                "DNS Test"                     = $profile.DnsPassed
                "LDAP Test (TCP 389)"           = $profile.Ldap389
                "LDAPS Test (TCP 636)"          = $profile.Ldaps636
                "RPC Endpoint Test (TCP 135)"   = $profile.Rpc135
                "SMB Test (TCP 445)"            = $profile.Smb445
                "RPC High Port Test"            = $rpcHighPassed
            }

            Display-Summary -results $summaryResults
            Save-EvidenceIfRequested -Context "PSP" -ContextDisplay "PSP Server/Remote Agent"
        }

        "2" {
            Write-Host "Target PDCe tests" -ForegroundColor Green
            Write-Host ("=" * 60) -ForegroundColor Green
            Import-Module ActiveDirectory -ErrorAction SilentlyContinue -WarningAction SilentlyContinue

            $pdcPassed    = Get-PDCeRole
            $sourceFqdn   = Read-Host "Enter the FQDN of the SOURCE PDC Emulator"
            $connectivity  = Test-PSPTGTIDHistoryConnectivity -SourceFqdn $sourceFqdn
            $srcDnsPassed  = $connectivity.DnsPassed
            $rpcPassed     = $connectivity.RpcPassed
            $smbPassed     = $connectivity.SmbPassed
            $srcLdapPassed = $connectivity.LdapPassed

            $rpcHighPassed = Test-RpcHighPortConnectivity -SourceFqdn $sourceFqdn

            $accountResults       = Get-TargetAccountPermissions
            $accountPermissions   = $accountResults.Permissions
            $samUpn               = $accountResults.SamUpn
            $targetProtectedUsers = $accountResults.ProtectedUsers

            Write-Host ("=" * 60) -ForegroundColor Green
            $auditPassed = Get-ADAuditPolicies

            $summaryResults = [ordered]@{
                "PDCe Test"                    = $pdcPassed
                "Source DNS Test"               = $srcDnsPassed
                "RPC Endpoint Test (TCP 135)"   = $rpcPassed
                "SMB Test (TCP 445)"            = $smbPassed
                "LDAP Test (TCP 389)"           = $srcLdapPassed
                "RPC High Port Test"            = $rpcHighPassed
                "Account Permissions"           = $accountPermissions
                "Service Account SAM/UPN test"  = $samUpn
                "Protected Users Check"         = $targetProtectedUsers
                "Audit Policy Test"             = $auditPassed
            }

            Display-Summary -results $summaryResults
            Save-EvidenceIfRequested -Context "TargetPDCe" -ContextDisplay "Target PDCe" -IncludeAuditSnapshot:$true
        }

        "3" {
            Write-Host "Source PDCe tests" -ForegroundColor Green
            Write-Host ("=" * 60) -ForegroundColor Green
            Import-Module ActiveDirectory -ErrorAction SilentlyContinue -WarningAction SilentlyContinue

            $pdcPassed          = Get-PDCeRole
            $groupPassed        = Get-SourceGroupCheck
            $tcpipResult        = Get-TcpipClientSupport
            $accountResult      = Get-SourceAccountPermissions
            $accountPermissions = $accountResult.Permissions
            $sourceProtectedUsers = $accountResult.ProtectedUsers
            $auditPassed        = Get-ADAuditPolicies

            $summaryResults = [ordered]@{
                "Group Check"                  = $groupPassed
                "Account Permissions"          = $accountPermissions
                "Protected Users Check"        = $sourceProtectedUsers
                "Audit Policy Test"            = $auditPassed
                "PDCe Test"                    = $pdcPassed
                "TcpipClientSupport Test"      = @{ Value = $tcpipResult.Passed; Note = $tcpipResult.Note }
            }

            Display-Summary -results $summaryResults
            Save-EvidenceIfRequested -Context "SourcePDCe" -ContextDisplay "Source PDCe" -IncludeAuditSnapshot:$true
        }

        "4" {
            Write-Host "Exiting script." -ForegroundColor Cyan
        }

        default {
            Write-Host "Invalid choice. Please enter 1, 2, 3, or 4." -ForegroundColor Red
            Write-Host ""
        }
    }

} while ($choice -ne "4")
