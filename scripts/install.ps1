$ErrorActionPreference = "Stop"

$Repo = if ($env:NULLGATE_REPO) { $env:NULLGATE_REPO } else { "Moji-Ny/nullgate" }
$Version = if ($env:NULLGATE_VERSION) { $env:NULLGATE_VERSION } else { "latest" }
$InstallDir = if ($env:NULLGATE_INSTALL_DIR) { $env:NULLGATE_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "NullGate\bin" }

if ($Version -eq "latest") {
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest"
    $Tag = $Release.tag_name
} else {
    $Tag = $Version
}

$Asset = "nullgate-windows-x86_64.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("nullgate-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ZipPath = Join-Path $TmpDir $Asset
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

    Write-Host "Downloading NullGate $Tag (windows/x86_64)..."
    Invoke-WebRequest -Uri "$BaseUrl/$Asset" -OutFile $ZipPath
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath

    $SumLine = Get-Content $SumsPath | Where-Object { $_ -match "\s+$Asset$" } | Select-Object -First 1
    if ($SumLine) {
        $Expected = ($SumLine -split "\s+")[0].ToLowerInvariant()
        $Actual = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($Actual -ne $Expected) {
            throw "SHA-256 checksum mismatch for $Asset"
        }
        Write-Host "Verified SHA-256 checksum."
    }

    Expand-Archive -Path $ZipPath -DestinationPath $TmpDir -Force
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Copy-Item -Path (Join-Path $TmpDir "nullgate.exe") -Destination (Join-Path $InstallDir "nullgate.exe") -Force

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $UserPath) { $UserPath = "" }
    if (($UserPath -split ";") -notcontains $InstallDir) {
        $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to User PATH. Restart your terminal if needed."
    }

    Write-Host "Installed nullgate.exe to $(Join-Path $InstallDir 'nullgate.exe')"
    & (Join-Path $InstallDir "nullgate.exe") --version
} finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
