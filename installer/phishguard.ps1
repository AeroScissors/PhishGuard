<#
PhishGuard Setup for Windows. Start it with PhishGuard-Setup.cmd.

  install    (default) Build and start PhishGuard, trust its certificate, prepare the
             Chrome extension so it connects by itself, start PhishGuard at sign-in
             and open the console. Running it again updates PhishGuard.
  start      Start Docker Desktop and PhishGuard (run at Windows sign-in).
  open       Start, then open the console.
  check      Check a text file of links, one per line (default: sample-links.txt).
  uninstall  Stop PhishGuard and remove what Setup added. Data is kept.
  review     Start a local review in a separate Chrome profile and Docker project.
  review-stop  Stop only the review from this folder. Data is kept.

Windows asks once for administrator permission: to trust the PhishGuard
certificate and to give the extension its server address and a single-use
connection code through Chrome policy (only administrators may write policy).
Chrome itself must be told to load the extension (Developer mode, Load unpacked):
Chrome allows nothing else for an extension that is not in the Chrome Web Store.
#>
param(
    [ValidateSet('install', 'start', 'open', 'check', 'uninstall', 'review', 'review-stop')][string]$Action = 'install',
    [string]$LinkFile = (Join-Path (Split-Path -Parent $PSScriptRoot) 'sample-links.txt')
)

# Native programs report through exit codes, which are checked one by one.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Root = Split-Path -Parent $PSScriptRoot
$rootBytes = [Text.Encoding]::UTF8.GetBytes($Root.ToLowerInvariant())
$rootHash = [Security.Cryptography.SHA256]::Create().ComputeHash($rootBytes)
$FolderId = -join ($rootHash[0..7] | ForEach-Object { $_.ToString('x2') })
$IsReview = $Action -in 'review', 'review-stop'
$Project = "phishguard-desktop-$FolderId"
if ($IsReview) { $Project = "phishguard-review-$FolderId" }
# A fixed port per folder, below the range Windows hands out itself, so a restart never moves it.
$env:PHISHGUARD_LOCAL_PORT = 20000 + ([Convert]::ToInt32($FolderId.Substring(0, 4), 16) % 10000) + $(if ($IsReview) { 10000 } else { 0 })
$ComposeArgs = @('-p', $Project, '-f', 'docker-compose.yml', '-f', 'docker-compose.desktop.yml')
$DockerArgs = @()
$GatewayPort = 8443
$Protocol = 'https'
$ExtensionId = 'mdpfickmnmjgcfeflmkbmalfogdclakj'  # fixed by "key" in extension/static/manifest.json
$PolicyRoot = 'HKLM:\SOFTWARE\Policies\Google\Chrome\3rdparty\extensions'
$PolicyKey = "$PolicyRoot\$ExtensionId\policy"
$AppDir = Join-Path $env:LOCALAPPDATA 'PhishGuard'
if ($IsReview) {
    $DockerArgs = @('--context', 'desktop-linux')
    $ComposeArgs += @('-f', 'docker-compose.review.yml')
    $GatewayPort = 8081
    $Protocol = 'http'
    $AppDir = Join-Path $env:LOCALAPPDATA "PhishGuard Review\$FolderId"
}
$ReviewProfile = Join-Path $AppDir 'Chrome profile'
$ExtensionDir = Join-Path $AppDir 'Chrome extension'
$LogFile = Join-Path $AppDir 'phishguard.log'
$CertFile = Join-Path $AppDir 'certificate-thumbprint.txt'
$RunKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$StartMenuLink = Join-Path ([Environment]::GetFolderPath('Programs')) 'PhishGuard.lnk'
$PowerShellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

New-Item -ItemType Directory -Force -Path $AppDir | Out-Null

function Write-Log([string]$Message) {
    Add-Content -Path $LogFile -Value "$(Get-Date -Format s) [$Action] $Message" -Encoding UTF8
}
function Say([string]$Message) { Write-Host $Message; Write-Log $Message }
function Step([string]$Message) { Write-Host ''; Write-Host "==> $Message" -ForegroundColor Cyan; Write-Log $Message }
function Stop-Setup([string]$Message) {
    Write-Host ''
    Write-Host "PhishGuard Setup stopped: $Message" -ForegroundColor Red
    Write-Log "FAILED: $Message"
    exit 1
}

# ------------------------------------------------------------------ Docker --

function Find-DockerDesktop {
    $candidates = @()
    $cli = Get-Command docker -ErrorAction SilentlyContinue
    if ($cli) { $candidates += Join-Path (Split-Path (Split-Path (Split-Path $cli.Source))) 'Docker Desktop.exe' }
    $candidates += "$env:ProgramFiles\Docker\Docker\Docker Desktop.exe", "$env:LOCALAPPDATA\Programs\DockerDesktop\Docker Desktop.exe"
    foreach ($c in $candidates) { if (Test-Path $c) { return $c } }
    return $null
}

function Test-DockerEngine {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { return $false }
    & docker @DockerArgs info --format '{{.ServerVersion}}' 2>$null | Out-Null
    return $LASTEXITCODE -eq 0
}

function Start-DockerEngine {
    if (Test-DockerEngine) { return }
    $desktop = Find-DockerDesktop
    if (-not $desktop) {
        Stop-Setup 'Docker Desktop is not installed. Install it from https://www.docker.com/products/docker-desktop/, open it once, then run PhishGuard Setup again.'
    }
    $bin = Join-Path (Split-Path $desktop) 'resources\bin'
    if (-not (Get-Command docker -ErrorAction SilentlyContinue) -and (Test-Path $bin)) { $env:Path = "$bin;$env:Path" }
    Say 'Starting Docker Desktop...'
    & docker desktop start --detach 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { Start-Process -FilePath $desktop -WindowStyle Hidden }
    $deadline = (Get-Date).AddMinutes(5)
    while (-not (Test-DockerEngine)) {
        if ((Get-Date) -gt $deadline) { Stop-Setup 'Docker Desktop did not start within 5 minutes. Open it, wait for "Engine running", then try again.' }
        Start-Sleep -Seconds 3
    }
}

function Invoke-Compose {
    & docker @DockerArgs compose @ComposeArgs @args
    if ($LASTEXITCODE -ne 0) { Stop-Setup "'docker compose $($args -join ' ')' failed for $Project. If port $env:PHISHGUARD_LOCAL_PORT is in use, close the program using it. Otherwise see the Docker Desktop logs." }
}

function Get-ServerUrl {
    $published = @(& docker @DockerArgs compose @ComposeArgs port gateway $GatewayPort 2>$null)
    if ($LASTEXITCODE -ne 0 -or "$($published[0])" -notmatch '^127\.0\.0\.1:(\d+)\s*$') {
        Stop-Setup "Could not find the local $Protocol port for $Project."
    }
    return "${Protocol}://localhost:$($Matches[1])"
}

function Wait-Ready([string]$Url) {
    $deadline = (Get-Date).AddMinutes(5)
    while ($true) {
        try {
            $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 -Uri "$Url/api/v1/ready"
            if ($r.StatusCode -eq 200) { return }
        } catch { }
        if ((Get-Date) -gt $deadline) { Stop-Setup "PhishGuard did not become ready at $Url within 5 minutes. Details: docker compose logs backend gateway (in $Root)" }
        Start-Sleep -Seconds 3
    }
}

# ------------------------------------------------------------- Certificate --

function Get-GatewayCertificate {
    $tmp = Join-Path $env:TEMP 'phishguard-local-tls.crt'
    & docker compose @ComposeArgs cp gateway:/etc/nginx/tls/tls.crt $tmp 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { Stop-Setup 'Could not read the PhishGuard certificate from the gateway.' }
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $tmp
    Remove-Item $tmp -Force
    Set-Content -Path $CertFile -Value $cert.Thumbprint -Encoding ASCII
    return $cert
}

function Test-Trusted([string]$Thumbprint) {
    return (Test-Path "Cert:\LocalMachine\Root\$Thumbprint") -or (Test-Path "Cert:\CurrentUser\Root\$Thumbprint")
}

function Invoke-Elevated([string]$Script) {
    # One Windows administrator prompt runs these few lines; nothing else in Setup is elevated.
    $errFile = Join-Path $AppDir 'elevated-error.txt'
    Remove-Item $errFile -Force -ErrorAction SilentlyContinue
    $wrapped = "`$ErrorActionPreference = 'Stop'`ntry {`n$Script`n} catch { `$_ | Out-String | Set-Content -Path '$($errFile.Replace("'", "''"))'; exit 1 }"
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($wrapped))
    try {
        $p = Start-Process -FilePath $PowerShellExe -Verb RunAs -WindowStyle Hidden -Wait -PassThru `
            -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded
    } catch {
        Write-Log "Elevation refused: $($_.Exception.Message)"  # the person chose No, or the prompt was not answered
        return $false
    }
    if (Test-Path $errFile) { Write-Log "Elevated step failed: $((Get-Content $errFile -Raw).Trim())" }
    return $p.ExitCode -eq 0
}

# ------------------------------------------------------------------ Chrome --

function Find-Chrome {
    foreach ($hive in 'HKCU:', 'HKLM:') {
        $p = (Get-ItemProperty "$hive\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe" -ErrorAction SilentlyContinue).'(default)'
        if ($p -and (Test-Path $p)) { return $p }
    }
    return $null
}

function Open-InChrome([string]$Url) {
    $chrome = Find-Chrome
    if ($IsReview) {
        if (-not $chrome) { Stop-Setup 'Install Google Chrome before starting the review.' }
        Start-Process -FilePath $chrome -ArgumentList @("--user-data-dir=`"$ReviewProfile`"", '--no-first-run', '--new-window', $Url) -ErrorAction Stop
    } elseif ($chrome) {
        Start-Process -FilePath $chrome -ArgumentList $Url
    } else {
        Start-Process $Url
    }
}

function Open-Console([string]$Url) {
    $setup = @(& docker @DockerArgs compose @ComposeArgs exec -T backend phishguard setup-token 2>$null)
    $token = "$($setup[0])".Trim()
    if ($LASTEXITCODE -eq 0 -and $token -match '^[A-Za-z0-9_-]{20,}$') {
        Open-InChrome "$Url/local#token=$token"
    } else {
        Open-InChrome "$Url/"
    }
}

function Update-ChromePolicy {
    # A running Chrome re-reads its policy only every so often; this switch makes it re-read it now.
    $chrome = Find-Chrome
    if ($chrome -and (Get-Process chrome -ErrorAction SilentlyContinue)) { Start-Process -FilePath $chrome -ArgumentList '--refresh-platform-policy' }
}

function Get-ExtensionIdFromManifest([string]$Dir) {
    $key = (Get-Content (Join-Path $Dir 'manifest.json') -Raw | ConvertFrom-Json).key
    if (-not $key) { return '' }
    $hash = [Security.Cryptography.SHA256]::Create().ComputeHash([Convert]::FromBase64String($key))
    return -join ($hash[0..15] | ForEach-Object { [char](97 + ($_ -shr 4)); [char](97 + ($_ -band 15)) })
}

function Install-ExtensionFiles([string]$Url) {
    $zip = Join-Path $AppDir 'extension-download.zip'
    $staging = Join-Path $AppDir ('extension-' + [guid]::NewGuid().ToString('N'))
    try {
        Invoke-WebRequest -UseBasicParsing -TimeoutSec 30 -Uri "$Url/downloads/phishguard-extension.zip" -OutFile $zip
        # Windows PowerShell 5.1 supports the two-argument extraction API.
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
        [IO.Compression.ZipFile]::ExtractToDirectory($zip, $staging)
        if ((Get-ExtensionIdFromManifest $staging) -ne $ExtensionId) { throw 'The extension has an unexpected ID.' }
        if ($IsReview) {
            # Chrome derives the unpacked ID from this folder. The review copy
            # must never read the installed extension's machine-wide policy.
            $manifestPath = Join-Path $staging 'manifest.json'
            $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
            $manifest.PSObject.Properties.Remove('key')
            $manifest.name = 'PhishGuard Review'
            [IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 20))
        }
        New-Item -ItemType Directory -Force -Path $ExtensionDir -ErrorAction Stop | Out-Null
        $files = (Get-ChildItem -LiteralPath $staging -Force).FullName
        Copy-Item -LiteralPath $files -Destination $ExtensionDir -Recurse -Force -ErrorAction Stop
    } catch {
        Stop-Setup "Could not prepare the extension from $Url. $($_.Exception.Message)"
    } finally {
        if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -ErrorAction SilentlyContinue }
        $staged = Resolve-Path -LiteralPath $staging -ErrorAction SilentlyContinue
        if ($staged -and (Split-Path -Parent $staged.Path) -eq $AppDir) {
            Remove-Item -LiteralPath $staged.Path -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Assert-ReviewDockerContext {
    $endpoint = & docker context inspect desktop-linux --format '{{.Endpoints.docker.Host}}' 2>$null
    if ($LASTEXITCODE -ne 0 -or $endpoint -ne 'npipe:////./pipe/dockerDesktopLinuxEngine') {
        Stop-Setup 'The review requires the local Docker Desktop Linux engine.'
    }
}

function Test-ReviewPrerequisites {
    if (-not (Find-Chrome)) { Stop-Setup 'Install Google Chrome before starting the review.' }
    foreach ($hive in 'HKLM:', 'HKCU:') {
        $policy = Get-ItemProperty -LiteralPath "$hive\SOFTWARE\Policies\Google\Chrome" -Name UserDataDir -ErrorAction SilentlyContinue
        if ($policy.UserDataDir) {
            Stop-Setup 'Chrome policy fixes its profile directory. The review needs to open its own profile.'
        }
    }
    Start-DockerEngine
    Assert-ReviewDockerContext
    $version = & docker @DockerArgs version --format '{{.Server.Version}}' 2>$null
    # Docker 28 fixed access to loopback-published ports from other LAN hosts.
    if ($LASTEXITCODE -ne 0 -or $version -notmatch '^(\d+)\.' -or [int]$Matches[1] -lt 28) {
        Stop-Setup 'Update Docker Desktop to a release with Docker Engine 28 or later before running the review.'
    }
}

function Set-MachineSettings([string]$Url, $Cert) {
    # A new single-use code for each run; an unused one from an earlier run stops working.
    $out = & docker compose @ComposeArgs exec -T backend phishguard enrollment-code --replace --hours 24 2>$null
    $code = ($out | Where-Object { $_ -match '^[A-Z2-7]{4}(-[A-Z2-7]{4}){3}$' } | Select-Object -Last 1)
    if (-not $code) { Stop-Setup 'Could not create the browser connection code.' }
    $lines = @()
    if (-not (Test-Trusted $Cert.Thumbprint)) {
        $b64 = [Convert]::ToBase64String($Cert.RawData)
        $lines += "`$c = New-Object Security.Cryptography.X509Certificates.X509Certificate2 (,[Convert]::FromBase64String('$b64'))"
        $lines += "`$s = New-Object Security.Cryptography.X509Certificates.X509Store 'Root', 'LocalMachine'; `$s.Open('ReadWrite'); `$s.Add(`$c); `$s.Close()"
    }
    # Chrome gives these values to the extension as its managed settings (chrome.storage.managed).
    $lines += "New-Item -Path '$PolicyKey' -Force | Out-Null"
    $lines += "New-ItemProperty -Path '$PolicyKey' -Name 'server_url' -Value '$Url' -PropertyType String -Force | Out-Null"
    $lines += "New-ItemProperty -Path '$PolicyKey' -Name 'enrollment_code' -Value '$code' -PropertyType String -Force | Out-Null"
    Say 'Windows will ask for administrator permission to trust the PhishGuard certificate and set up Chrome. Choose Yes.'
    Say '(If no prompt appears, look for a flashing shield button on the taskbar.)'
    $ok = Invoke-Elevated ($lines -join "`n")
    $policy = Get-ItemProperty -Path $PolicyKey -ErrorAction SilentlyContinue
    if (-not $ok -or -not (Test-Trusted $Cert.Thumbprint) -or $policy.server_url -ne $Url -or $policy.enrollment_code -ne $code) {
        Stop-Setup "Administrator permission is needed once, to trust the PhishGuard certificate and set up Chrome. Run Setup again and choose Yes. Details: $LogFile"
    }
    Update-ChromePolicy
    Say 'The certificate is trusted and Chrome is set up to connect the extension automatically.'
}

function Get-UninstallMachineScript {
    $lines = @("Remove-Item -Path '$PolicyRoot\$ExtensionId' -Recurse -Force -ErrorAction SilentlyContinue")
    # Remove the parent keys PhishGuard created if nothing else uses them, so Chrome stops showing "managed".
    foreach ($k in $PolicyRoot, 'HKLM:\SOFTWARE\Policies\Google\Chrome\3rdparty', 'HKLM:\SOFTWARE\Policies\Google\Chrome', 'HKLM:\SOFTWARE\Policies\Google') {
        $lines += "`$k = Get-Item '$k' -ErrorAction SilentlyContinue; if (`$k -and `$k.SubKeyCount -eq 0 -and `$k.ValueCount -eq 0) { Remove-Item '$k' }"
    }
    if (Test-Path $CertFile) {
        $thumb = (Get-Content $CertFile -Raw).Trim()
        $lines += "Remove-Item 'Cert:\LocalMachine\Root\$thumb' -ErrorAction SilentlyContinue"
    }
    return $lines -join "`n"
}

# --------------------------------------------------------------- Sign-in --

function Register-Startup {
    $script = Join-Path $PSScriptRoot 'phishguard.ps1'
    $common = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$script`""
    Set-ItemProperty -Path $RunKey -Name 'PhishGuard' -Value "`"$PowerShellExe`" $common start"
    $shell = New-Object -ComObject WScript.Shell
    $link = $shell.CreateShortcut($StartMenuLink)
    $link.TargetPath = $PowerShellExe
    $link.Arguments = "$common open"
    $link.WorkingDirectory = $Root
    $link.Description = 'Start PhishGuard and open its console'
    $link.Save()
}

# ----------------------------------------------------------------- Actions --

$links = (Resolve-Path -LiteralPath $LinkFile -ErrorAction SilentlyContinue).Path  # before the folder changes
Push-Location $Root
$reviewLock = $null
try {
    if ($IsReview) {
        try { $reviewLock = [IO.File]::Open((Join-Path $AppDir 'launcher.lock'), 'OpenOrCreate', 'ReadWrite', 'None') }
        catch { Stop-Setup 'Another PhishGuard reviewer launcher is using this folder.' }
    }
    switch ($Action) {
        'review' {
            Step '1/3 Checking Chrome and Docker Desktop'
            Test-ReviewPrerequisites
            Step '2/3 Starting the separate review project'
            Say "Docker project: $Project"
            Invoke-Compose up -d --build
            $url = Get-ServerUrl
            Wait-Ready $url
            Step '3/3 Opening the review console in its own Chrome profile'
            Install-ExtensionFiles $url
            Say "Review console: $url"
            Say "Review extension folder: $ExtensionDir"
            Open-Console $url
            Say 'Use the README to load and connect the extension in the Chrome window just opened.'
            Say 'To stop this review, run PhishGuard-Review.cmd stop from this folder.'
        }
        'review-stop' {
            if (Test-DockerEngine) {
                Assert-ReviewDockerContext
                Invoke-Compose stop
            }
            Say 'Review stopped. Its Docker data and Chrome profile are kept.'
        }
        'start' {
            Write-Log 'Starting at sign-in'
            Start-DockerEngine
            Invoke-Compose up -d
            Write-Log 'Started'
        }
        'open' {
            Start-DockerEngine
            Invoke-Compose up -d
            $url = Get-ServerUrl
            Wait-Ready $url
            Open-Console $url
        }
        'check' {
            if (-not $links) { Stop-Setup "Could not find the file $LinkFile." }
            Start-DockerEngine
            Say "Checking the links in $links"
            $OutputEncoding = New-Object Text.UTF8Encoding $false
            Get-Content -LiteralPath $links -Encoding UTF8 | & docker compose @ComposeArgs exec -T backend phishguard check-links
            if ($LASTEXITCODE -ne 0) { Stop-Setup 'The links could not be checked. Is PhishGuard installed from this folder and running, and does the file have one link per line?' }
        }
        'uninstall' {
            Step 'Removing PhishGuard from this computer (your data is kept)'
            # The administrator step goes first: without it nothing is removed, so the extension is never
            # left pointing at a server that has gone.
            Say 'Windows will ask for administrator permission to remove the Chrome settings and the certificate. Choose Yes.'
            Say '(If no prompt appears, look for a flashing shield button on the taskbar.)'
            if (-not (Invoke-Elevated (Get-UninstallMachineScript))) { Stop-Setup "Nothing was removed: administrator permission is needed. Run it again and choose Yes. Details: $LogFile" }
            Update-ChromePolicy
            if (Test-DockerEngine) { Invoke-Compose down }
            Remove-ItemProperty -Path $RunKey -Name 'PhishGuard' -ErrorAction SilentlyContinue
            Remove-Item $StartMenuLink -Force -ErrorAction SilentlyContinue
            if (Test-Path $CertFile) {
                $thumb = (Get-Content $CertFile -Raw).Trim()
                Remove-Item "Cert:\CurrentUser\Root\$thumb" -ErrorAction SilentlyContinue  # trusted this way by older versions
            }
            Remove-Item $ExtensionDir -Recurse -Force -ErrorAction SilentlyContinue
            Remove-Item $CertFile -Force -ErrorAction SilentlyContinue
            Say 'Done. Now remove the PhishGuard extension in chrome://extensions. Until you do, Chrome warns before'
            Say 'opening each website, because PhishGuard is no longer running to check links.'
            Say "Your data is still in Docker. To delete it as well, run 'docker compose -p $Project -f docker-compose.yml -f docker-compose.desktop.yml down -v' in $Root."
        }
        default {
            Write-Host 'PhishGuard Setup' -ForegroundColor Cyan
            Step '1/6 Checking Docker Desktop and Chrome'
            Start-DockerEngine
            if (-not (Find-Chrome)) { Say 'Google Chrome was not found. PhishGuard protects Chrome; install it to use the extension.' }

            Step '2/6 Building and starting PhishGuard (the first run takes several minutes)'
            Say "Docker project: $Project"
            Invoke-Compose up -d --build
            $url = Get-ServerUrl

            Step '3/6 Trusting the certificate and setting up Chrome'
            Set-MachineSettings $url (Get-GatewayCertificate)
            Wait-Ready $url
            Say "PhishGuard is running at $url"

            Step '4/6 Preparing the Chrome extension'
            Install-ExtensionFiles $url
            Say "Extension folder: $ExtensionDir"

            Step '5/6 Starting PhishGuard when you sign in to Windows'
            Register-Startup
            Say 'Added PhishGuard to your sign-in apps and the Start menu.'

            Step '6/6 Opening the console'
            Open-Console $url

            Write-Host ''
            Write-Host 'PhishGuard is installed and running.' -ForegroundColor Green
            Set-Clipboard -Value $ExtensionDir
            Write-Host ''
            # Always shown: Chrome's settings can keep an extension's ID after it is removed, so they cannot prove it is there.
            Write-Host 'Your browser is protected only while the PhishGuard extension is in Chrome. Chrome requires you to add it yourself:' -ForegroundColor Yellow
            Write-Host '  1. In Chrome, type chrome://extensions into the address bar and turn on Developer mode (top right).'
            Write-Host '  2. If PhishGuard is already listed there, click its reload arrow and you are done.'
            Write-Host '  3. If not, click Load unpacked and choose this folder (its path is on your clipboard):'
            Write-Host "     $ExtensionDir"
            Write-Host '  The extension then connects to PhishGuard by itself.'
            Write-Host 'Chrome now shows "Managed by your organisation": that is how Setup gives the extension its settings.'
            Write-Log 'Install finished'
        }
    }
} finally {
    if ($reviewLock) { $reviewLock.Dispose() }
    Pop-Location
}
