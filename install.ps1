#!/usr/bin/env pwsh
$NOIZZ_VERSION = "0.1.0"
$NOIZZ_REPO = "subhradeepsarkae-ai/noizz"
$INSTALL_DIR = "$HOME\.noizz\bin"

function Write-Color($Text, $Color) { Write-Host $Text -ForegroundColor $Color }

Write-Host ""
Write-Color "NOIZZ -- Human Recon Engine" "Cyan"
Write-Host ""

# Detect architecture
$ARCH = if ([Environment]::Is64BitOperatingSystem) { "x86_64" } else { "i386" }

# Check nmap
$hasNmap = $null -ne (Get-Command nmap -ErrorAction SilentlyContinue)
if (-not $hasNmap) {
    Write-Color "  [!] nmap not found" "Yellow"
    $installNmap = Read-Host "  Install nmap now? [Y/n]"
    if ($installNmap -ne "n" -and $installNmap -ne "N") {
        Write-Color "  Downloading nmap installer..." "Yellow"
        $url = "https://nmap.org/dist/nmap-7.95-setup.exe"
        $out = "$env:TEMP\nmap-setup.exe"
        if (Get-Command curl.exe -ErrorAction SilentlyContinue) {
            & curl.exe -fsSL -o $out $url
        } else {
            Invoke-WebRequest -Uri $url -OutFile $out -ErrorAction Stop
        }
        Write-Color "  Run the installer: $out" "Yellow"
        Write-Color "  Then add C:\Program Files (x86)\Nmap to your PATH" "Yellow"
        Start-Process $out
    }
}

# Download or build
New-Item -ItemType Directory -Force -Path $INSTALL_DIR | Out-Null

Write-Color "  Installing Noizz v$NOIZZ_VERSION for Windows..." "Yellow"

# Step 1: try to grab a pre-built release (future)
$downloadUrl = "https://github.com/$NOIZZ_REPO/releases/download/v${NOIZZ_VERSION}/noizz_Windows_${ARCH}.zip"
$tmpZip = "$env:TEMP\noizz.zip"

$built = $false
if (Get-Command curl.exe -ErrorAction SilentlyContinue) {
    & curl.exe -fsSL -o $tmpZip $downloadUrl 2>$null
} elseif ($PSVersionTable.PSEdition -eq "Desktop" -or (Get-Command Invoke-WebRequest -ErrorAction SilentlyContinue)) {
    try {
        Invoke-WebRequest -Uri $downloadUrl -OutFile $tmpZip -ErrorAction Stop | Out-Null
    } catch { }
    if ((Test-Path $tmpZip) -and ((Get-Item $tmpZip).Length -gt 1000)) {
        Expand-Archive -Path $tmpZip -DestinationPath $INSTALL_DIR -Force
        Remove-Item $tmpZip -Force
        $built = $true
        Write-Color "  Downloaded successfully." "Green"
    }
}

if (-not $built) {
    Write-Color "  Pre-built binary not available. Building from source..." "Yellow"
    if (Get-Command cargo -ErrorAction SilentlyContinue) {
        $tmpDir = "$env:TEMP\noizz-build"
        if (Test-Path $tmpDir) { Remove-Item $tmpDir -Recurse -Force }
        git clone --depth 1 "https://github.com/$NOIZZ_REPO.git" $tmpDir 2>$null
        if (-not (Test-Path $tmpDir)) {
            Write-Color "  Git clone failed." "Red"
            Write-Color "    git clone https://github.com/$NOIZZ_REPO.git" "Red"
            Write-Color "    cd noizz && cargo build --release" "Red"
            exit 1
        }
        Push-Location $tmpDir
        cargo build --release
        if ($LASTEXITCODE -ne 0) {
            Write-Color "  Build failed." "Red"
            Pop-Location
            exit 1
        }
        Copy-Item "target\release\noizz.exe" "$INSTALL_DIR\noizz.exe" -Force
        Pop-Location
        Remove-Item $tmpDir -Recurse -Force
        $built = $true
        Write-Color "  Built from source successfully." "Green"
    } else {
        Write-Color "  Rust/Cargo not found. Install Rust: https://rustup.rs" "Red"
        exit 1
    }
}

if (-not (Test-Path "$INSTALL_DIR\noizz.exe")) {
    Write-Color "  Installation failed: binary not found." "Red"
    exit 1
}

# Create nz.bat alias
@"
@echo off
noizz %*
"@ | Set-Content "$INSTALL_DIR\nz.bat" -Encoding ASCII

# Add to PATH (User scope)
$userPath = [Environment]::GetEnvironmentVariable("PATH", "User")
if ($userPath -notlike "*$INSTALL_DIR*") {
    [Environment]::SetEnvironmentVariable("PATH", "$userPath;$INSTALL_DIR", "User")
    $env:PATH = "$env:PATH;$INSTALL_DIR"
    Write-Color "  Added to PATH (User)" "Green"
} else {
    Write-Color "  Already in PATH" "Green"
}

Write-Host ""
Write-Color "NOIZZ v$NOIZZ_VERSION installed!" "Cyan"
Write-Host ""
Write-Host "  Binary:     $INSTALL_DIR\noizz.exe"
Write-Host "  Alias:      $INSTALL_DIR\nz.bat"
Write-Host ""
Write-Host "  Quick start (open new terminal):"
Write-Host "    noizz scanme.nmap.org quick"
Write-Host "    nz scanme.nmap.org quick"
Write-Host ""

if (-not $hasNmap) {
    Write-Color "  [!] Note: nmap is not on PATH. Install it for full functionality." "Yellow"
    Write-Host ""
}
