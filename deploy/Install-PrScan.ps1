<#
.SYNOPSIS
  Installs or updates PrScan on IIS. Safe to run again. NOT TESTED ON WINDOWS yet.

.DESCRIPTION
  Checks prerequisites, backs up the database before an update, copies the published files, creates the application
  pool and the IIS application, sets least-privilege folder permissions, keeps the worker running, and checks that the
  app answers. Use -WhatIf to see every change without making it.

  It never overwrites an existing appsettings.Production.json and never deletes the data directory.

.EXAMPLE
  .\Install-PrScan.ps1 -PackagePath C:\build\publish -AppDir D:\apps\prscan -DataDir D:\prscan-data -WhatIf

.EXAMPLE
  .\Install-PrScan.ps1 -PackagePath C:\build\publish -AppDir D:\apps\prscan -DataDir D:\prscan-data
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    # Output of: dotnet publish src/PrScan -c Release -r win-x64 --self-contained false -o <folder>
    [Parameter(Mandatory = $true)][string]$PackagePath,
    [Parameter(Mandatory = $true)][string]$AppDir,
    # Database, Git repositories, keys, logs and backups. Never inside AppDir (updates replace AppDir).
    [Parameter(Mandatory = $true)][string]$DataDir,
    [string]$SiteName = 'Default Web Site',
    # Virtual path of the application under the site, for example /prscan.
    [string]$AppPath = '/prscan',
    [string]$AppPoolName = 'PrScan',
    # ApplicationPoolIdentity (default, least privilege), or an account such as CORP\svc-prscan$ (gMSA, no password needed).
    [string]$PoolIdentity = 'ApplicationPoolIdentity',
    # Only for a normal service account with a password; leave out for ApplicationPoolIdentity and gMSA.
    [System.Management.Automation.PSCredential]$Credential,
    # Address used for the final check. Default: http://localhost<AppPath>/healthz
    [string]$SmokeUrl,
    [int]$KeepBackups = 10
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:problems = New-Object System.Collections.Generic.List[string]
$script:warnings = New-Object System.Collections.Generic.List[string]

function Write-Step([string]$text) { Write-Host ''; Write-Host "== $text" -ForegroundColor Cyan }
function Write-Ok([string]$text)   { Write-Host "[ok]   $text" -ForegroundColor Green }
function Write-Skip([string]$text) { Write-Host "[skip] $text" -ForegroundColor DarkGray }
function Write-Warn([string]$text) { Write-Host "[warn] $text" -ForegroundColor Yellow; $script:warnings.Add($text) }
function Write-Fail([string]$text) { Write-Host "[FAIL] $text" -ForegroundColor Red; $script:problems.Add($text) }
function Write-Change([string]$text) { Write-Host "[do]   $text" -ForegroundColor White }

$appName = $AppPath.Trim('/')
if ($appName.Length -eq 0 -or $appName.Contains('/')) { throw "AppPath must be one segment such as /prscan (got '$AppPath')." }
if ($PackagePath -eq $AppDir -or $DataDir.StartsWith($AppDir, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw 'DataDir must not be inside AppDir, and PackagePath must not be AppDir.'
}

# ---------------------------------------------------------------- 1. Prerequisites (read only, always run)
Write-Step 'Prerequisites'

try { Import-Module WebAdministration -ErrorAction Stop; Write-Ok 'IIS administration module found' }
catch { Write-Fail 'IIS (with the management scripting tools) is not installed. Install-WindowsFeature Web-Server, Web-Scripting-Tools' }

$moduleDll = Join-Path $env:ProgramFiles 'IIS\Asp.Net Core Module\V2\aspnetcorev2.dll'
if (Test-Path $moduleDll) { Write-Ok 'ASP.NET Core Module (Hosting Bundle) found' }
else { Write-Fail 'ASP.NET Core Module is missing. Install the .NET 10 Hosting Bundle (not just the runtime), then run iisreset.' }

$dotnet = Join-Path $env:ProgramFiles 'dotnet\dotnet.exe'
if (Test-Path $dotnet) {
    $runtimes = (& $dotnet --list-runtimes) -join "`n"
    if ($runtimes -match 'Microsoft\.AspNetCore\.App 10\.') { Write-Ok 'Microsoft.AspNetCore.App 10.x runtime found' }
    else { Write-Fail 'No Microsoft.AspNetCore.App 10.x runtime. Install the .NET 10 Hosting Bundle.' }
} else { Write-Fail "dotnet.exe not found in $env:ProgramFiles\dotnet. Install the .NET 10 Hosting Bundle." }

$git = Get-Command git.exe -ErrorAction SilentlyContinue
if ($null -eq $git) { Write-Fail 'Git for Windows is not installed or not on the machine PATH. The scanner needs it. Install it for all users.' }
else {
    $gitVersionText = (& $git.Source --version) -join ' '
    if ($gitVersionText -match '(\d+)\.(\d+)') {
        $major = [int]$Matches[1]; $minor = [int]$Matches[2]
        if ($major -gt 2 -or ($major -eq 2 -and $minor -ge 31)) { Write-Ok "Git found ($gitVersionText)" }
        else { Write-Fail "Git is too old ($gitVersionText). Version 2.31 or newer is needed." }
    } else { Write-Warn "Could not read the Git version from '$gitVersionText'." }
}

# Application Initialization starts the app (and so the scan worker) after a restart without waiting for a request.
$appInit = $false
if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
    $f = Get-WindowsFeature -Name Web-AppInit -ErrorAction SilentlyContinue
    if ($null -ne $f -and $f.Installed) { $appInit = $true }
} elseif (Get-Command Get-WindowsOptionalFeature -ErrorAction SilentlyContinue) {
    $f = Get-WindowsOptionalFeature -Online -FeatureName IIS-ApplicationInit -ErrorAction SilentlyContinue
    if ($null -ne $f -and $f.State -eq 'Enabled') { $appInit = $true }
}
if ($appInit) { Write-Ok 'IIS Application Initialization is installed' }
else { Write-Warn 'IIS Application Initialization is not installed (Install-WindowsFeature Web-AppInit). Without it the scan worker only starts at the first request after a restart.' }

if (-not (Test-Path (Join-Path $PackagePath 'PrScan.dll'))) { Write-Fail "PackagePath '$PackagePath' has no PrScan.dll. Point it at the dotnet publish output." }
elseif (-not (Test-Path (Join-Path $PackagePath 'web.config'))) { Write-Fail "PackagePath '$PackagePath' has no web.config. Publish with the win-x64 runtime identifier." }
else { Write-Ok "Package found in $PackagePath" }

if ($problems.Count -eq 0 -and (Get-Module WebAdministration)) {
    if (Test-Path "IIS:\Sites\$SiteName") { Write-Ok "Site '$SiteName' exists" }
    else { Write-Fail "IIS site '$SiteName' does not exist. Create it with its HTTPS binding first, or pass -SiteName." }
}

if ($problems.Count -gt 0) {
    Write-Host ''
    Write-Host 'Fix these first:' -ForegroundColor Red
    $problems | ForEach-Object { Write-Host " - $_" -ForegroundColor Red }
    exit 1
}

# ---------------------------------------------------------------- helpers
function Get-PoolPrincipal {
    if ($PoolIdentity -eq 'ApplicationPoolIdentity') { return "IIS AppPool\$AppPoolName" }
    return $PoolIdentity
}

function Set-IisProperty {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Path, [string]$Name, $Value, [string]$What)
    $current = Get-ItemProperty -Path $Path -Name $Name
    # Some IIS properties come back wrapped (with a Value member), others as the plain value.
    if ($null -ne $current -and $null -ne $current.PSObject.Properties['Value']) { $current = $current.Value }
    if ("$current" -eq "$Value") { Write-Skip "$What already $Value"; return }
    Write-Change "$What : $current -> $Value"
    if ($PSCmdlet.ShouldProcess($Path, "set $Name to $Value")) { Set-ItemProperty -Path $Path -Name $Name -Value $Value }
}

function Set-FolderAccess {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Path, [string[]]$Grants, [string]$What)
    # icacls /inheritance:r removes inherited entries, so only the listed accounts have access.
    Write-Change "$What : only Administrators, SYSTEM and the pool identity get access to $Path"
    if ($PSCmdlet.ShouldProcess($Path, 'set permissions')) {
        $icaclsArgs = @($Path, '/inheritance:r')
        foreach ($g in $Grants) { $icaclsArgs += '/grant:r'; $icaclsArgs += $g }
        & icacls.exe @icaclsArgs | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls failed for $Path (exit $LASTEXITCODE)" }
    }
}

# ---------------------------------------------------------------- 2. Folders
Write-Step 'Folders'
foreach ($d in @($AppDir, $DataDir, (Join-Path $DataDir 'logs'), (Join-Path $DataDir 'backups'))) {
    if (Test-Path $d) { Write-Skip "$d exists" }
    else {
        Write-Change "create $d"
        if ($PSCmdlet.ShouldProcess($d, 'create folder')) { New-Item -ItemType Directory -Path $d | Out-Null }
    }
}

# ---------------------------------------------------------------- 3. Application pool (before ACLs: the identity must exist)
Write-Step 'Application pool'
$poolPath = "IIS:\AppPools\$AppPoolName"
$poolExists = Test-Path $poolPath
if (-not $poolExists) {
    Write-Change "create application pool $AppPoolName"
    if ($PSCmdlet.ShouldProcess($AppPoolName, 'create application pool')) { New-WebAppPool -Name $AppPoolName | Out-Null; $poolExists = $true }
} else { Write-Skip "pool $AppPoolName exists" }

if ($poolExists) {
    Set-IisProperty $poolPath 'managedRuntimeVersion' '' '.NET CLR version (No Managed Code)'
    Set-IisProperty $poolPath 'startMode' 'AlwaysRunning' 'startMode'
    Set-IisProperty $poolPath 'processModel.idleTimeout' ([TimeSpan]::Zero) 'idle time-out (0 = never)'
    Set-IisProperty $poolPath 'recycling.periodicRestart.time' ([TimeSpan]::Zero) 'timed recycle (0 = off)'
    if ($PoolIdentity -eq 'ApplicationPoolIdentity') {
        Set-IisProperty $poolPath 'processModel.identityType' 'ApplicationPoolIdentity' 'identity type'
    } elseif ($null -ne $Credential) {
        Write-Change "identity -> $PoolIdentity (password from -Credential)"
        if ($PSCmdlet.ShouldProcess($AppPoolName, "set identity to $PoolIdentity")) {
            Set-ItemProperty $poolPath -Name processModel -Value @{ userName = $Credential.UserName; password = $Credential.GetNetworkCredential().Password; identityType = 3 }
        }
    } else {
        Write-Change "identity -> $PoolIdentity (managed service account, no password)"
        if ($PSCmdlet.ShouldProcess($AppPoolName, "set identity to $PoolIdentity")) {
            Set-ItemProperty $poolPath -Name processModel -Value @{ userName = $PoolIdentity; password = ''; identityType = 3 }
        }
    }
}

# ---------------------------------------------------------------- 4. Stop, back up, copy
Write-Step 'Update'
$dbFile = Join-Path $DataDir 'prscan.db'
$stoppedByUs = $false
if ($poolExists -and (Get-WebAppPoolState -Name $AppPoolName).Value -eq 'Started') {
    Write-Change "stop pool $AppPoolName (scans in progress are retried once when it starts again)"
    if ($PSCmdlet.ShouldProcess($AppPoolName, 'stop application pool')) {
        Stop-WebAppPool -Name $AppPoolName
        $stoppedByUs = $true
        for ($i = 0; $i -lt 60 -and (Get-WebAppPoolState -Name $AppPoolName).Value -ne 'Stopped'; $i++) { Start-Sleep -Seconds 1 }
        if ((Get-WebAppPoolState -Name $AppPoolName).Value -ne 'Stopped') { throw "Pool $AppPoolName did not stop in 60 seconds." }
    }
}

if (Test-Path $dbFile) {
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $backup = Join-Path (Join-Path $DataDir 'backups') "prscan-$stamp"
    Write-Change "back up the database to $backup"
    if ($PSCmdlet.ShouldProcess($dbFile, "copy database files to $backup")) {
        New-Item -ItemType Directory -Path $backup | Out-Null
        # The pool is stopped, so the database and its -wal/-shm files are consistent.
        foreach ($suffix in @('', '-wal', '-shm')) {
            $src = "$dbFile$suffix"
            if (Test-Path $src) {
                Copy-Item $src $backup
                $a = (Get-FileHash $src -Algorithm SHA256).Hash
                $b = (Get-FileHash (Join-Path $backup (Split-Path $src -Leaf)) -Algorithm SHA256).Hash
                if ($a -ne $b) { throw "Backup of $src does not match the original. Update stopped." }
            }
        }
        Write-Ok "database backed up to $backup"
        $old = Get-ChildItem (Join-Path $DataDir 'backups') -Directory | Sort-Object Name -Descending | Select-Object -Skip $KeepBackups
        foreach ($o in $old) { Remove-Item $o.FullName -Recurse -Force }
    }
} else { Write-Skip 'no database yet (first install): nothing to back up' }

# robocopy exit codes below 8 mean success. /MIR removes files that are no longer in the package, but the settings file is excluded.
Write-Change "copy $PackagePath -> $AppDir (appsettings.Production.json is kept)"
if ($PSCmdlet.ShouldProcess($AppDir, "mirror files from $PackagePath")) {
    & robocopy.exe $PackagePath $AppDir /MIR /XF appsettings.Production.json /NFL /NDL /NJH /NJS /NP | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "robocopy failed (exit $LASTEXITCODE)" }
    $global:LASTEXITCODE = 0
    Write-Ok 'files copied'
}

# ---------------------------------------------------------------- 5. Settings file (never overwritten)
Write-Step 'Settings file'
$settings = Join-Path $AppDir 'appsettings.Production.json'
$example = Join-Path $PSScriptRoot 'appsettings.Production.example.json'
if (Test-Path $settings) { Write-Skip 'appsettings.Production.json exists and is left alone' }
elseif (Test-Path $example) {
    Write-Change "create $settings from the example (fill in every FILL-IN value and every empty secret; the app will not start until the secrets and Entra ids are set)"
    if ($PSCmdlet.ShouldProcess($settings, 'create from example')) {
        $text = (Get-Content $example -Raw).Replace('FILL-IN-DATA-DIRECTORY', $DataDir.Replace('\', '\\'))
        Set-Content -Path $settings -Value $text -Encoding UTF8
    }
    Write-Warn "Edit $settings now (PublicBaseUrl, Azure DevOps, provider, Entra). Secrets live only in this file."
} else { Write-Warn "No example settings file next to the script; create $settings by hand (see DEPLOY-IIS.md)." }

# ---------------------------------------------------------------- 6. web.config: log, preload, environment
Write-Step 'web.config'
$webConfig = Join-Path $AppDir 'web.config'
if (Test-Path $webConfig) {
    [xml]$xml = Get-Content $webConfig -Raw
    $changed = $false
    $sw = $xml.configuration.'system.webServer'
    $aspNet = $sw.SelectSingleNode('aspNetCore')
    if ($null -ne $aspNet) {
        $logFile = (Join-Path (Join-Path $DataDir 'logs') 'stdout')
        if ($aspNet.GetAttribute('stdoutLogEnabled') -ne 'true') { $aspNet.SetAttribute('stdoutLogEnabled', 'true'); $changed = $true }
        if ($aspNet.GetAttribute('stdoutLogFile') -ne $logFile) { $aspNet.SetAttribute('stdoutLogFile', $logFile); $changed = $true }
        if ($null -eq $aspNet.SelectSingleNode('environmentVariables')) {
            $ev = $xml.CreateElement('environmentVariables')
            $v = $xml.CreateElement('environmentVariable')
            $v.SetAttribute('name', 'ASPNETCORE_ENVIRONMENT'); $v.SetAttribute('value', 'Production')
            $ev.AppendChild($v) | Out-Null; $aspNet.AppendChild($ev) | Out-Null; $changed = $true
        }
    }
    if ($null -eq $sw.SelectSingleNode('applicationInitialization')) {
        $ai = $xml.CreateElement('applicationInitialization')
        $ai.SetAttribute('doAppInitAfterRestart', 'true')
        $add = $xml.CreateElement('add'); $add.SetAttribute('initializationPage', '/healthz')
        $ai.AppendChild($add) | Out-Null; $sw.AppendChild($ai) | Out-Null; $changed = $true
    }
    if ($changed) {
        Write-Change 'web.config: stdout log in the data folder, ASPNETCORE_ENVIRONMENT=Production, warm-up page /healthz'
        if ($PSCmdlet.ShouldProcess($webConfig, 'update web.config')) { $xml.Save($webConfig) }
    } else { Write-Skip 'web.config already set' }
} else { Write-Skip 'no web.config yet (the copy was skipped or this is -WhatIf)' }

# ---------------------------------------------------------------- 7. IIS application
Write-Step 'IIS application'
$appIisPath = "IIS:\Sites\$SiteName\$appName"
if (Test-Path $appIisPath) { Write-Skip "application /$appName exists" }
else {
    Write-Change "create application /$appName under '$SiteName'"
    if ($PSCmdlet.ShouldProcess($appIisPath, 'create application')) {
        New-WebApplication -Name $appName -Site $SiteName -PhysicalPath $AppDir -ApplicationPool $AppPoolName | Out-Null
    }
}
if (Test-Path $appIisPath) {
    Set-IisProperty $appIisPath 'physicalPath' $AppDir 'physical path'
    Set-IisProperty $appIisPath 'applicationPool' $AppPoolName 'application pool'
    Set-IisProperty $appIisPath 'preloadEnabled' $true 'preload'
}

# ---------------------------------------------------------------- 8. Permissions
Write-Step 'Permissions'
$principal = Get-PoolPrincipal
$admins = '*S-1-5-32-544'   # BUILTIN\Administrators
$system = '*S-1-5-18'       # NT AUTHORITY\SYSTEM
if ((Test-Path $DataDir) -and ($poolExists -or $PoolIdentity -ne 'ApplicationPoolIdentity')) {
    Set-FolderAccess $DataDir @("${admins}:(OI)(CI)F", "${system}:(OI)(CI)F", "${principal}:(OI)(CI)M") 'data folder (database, keys, Git copies, logs)'
}
if (Test-Path $AppDir) {
    Set-FolderAccess $AppDir @("${admins}:(OI)(CI)F", "${system}:(OI)(CI)F", "${principal}:(OI)(CI)RX") 'application folder (read and run only)'
}
if (Test-Path $settings) {
    Set-FolderAccess $settings @("${admins}:F", "${system}:F", "${principal}:R") 'settings file (holds secrets)'
}

# ---------------------------------------------------------------- 9. Start and check
Write-Step 'Start'
if ($poolExists) {
    if ((Get-WebAppPoolState -Name $AppPoolName).Value -ne 'Started') {
        Write-Change "start pool $AppPoolName"
        if ($PSCmdlet.ShouldProcess($AppPoolName, 'start application pool')) { Start-WebAppPool -Name $AppPoolName }
    } else { Write-Skip 'pool already started' }
}

if (-not $WhatIfPreference) {
    if ([string]::IsNullOrEmpty($SmokeUrl)) { $SmokeUrl = "http://localhost$AppPath/healthz" }
    $ok = $false
    for ($i = 0; $i -lt 20 -and -not $ok; $i++) {
        try { $r = Invoke-WebRequest -Uri $SmokeUrl -UseBasicParsing -TimeoutSec 10; $ok = ($r.StatusCode -eq 200 -and $r.Content.Trim() -eq 'ok') }
        catch { Start-Sleep -Seconds 3 }
    }
    if ($ok) { Write-Ok "$SmokeUrl answers ok" }
    else { Write-Warn "No answer from $SmokeUrl. If the secrets or Entra ids are still empty the app stops at startup on purpose. Read $DataDir\logs\stdout_*.log and the Windows Application event log." }
}

Write-Step 'Next steps'
Write-Host " 1. Edit $settings and fill in every FILL-IN value and every empty secret, then recycle the pool (Restart-WebAppPool $AppPoolName)."
Write-Host ' 2. Register the redirect URI <PublicBaseUrl>/signin-oidc in the Entra app registration (see DEPLOY-IIS.md).'
Write-Host ' 3. Create the service hook and the bot account token (see DEPLOY-IIS.md).'
Write-Host " 4. Logs: $DataDir\logs. Backups: $DataDir\backups."
if ($script:warnings.Count -gt 0) {
    Write-Host ''
    Write-Host 'Warnings:' -ForegroundColor Yellow
    $script:warnings | ForEach-Object { Write-Host " - $_" -ForegroundColor Yellow }
}
