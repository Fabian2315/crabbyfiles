<#
.SYNOPSIS
  Build the CrabbyFiles Microsoft Store MSIX package (unsigned).

.DESCRIPTION
  Stages crabbyfiles.exe + crabby_shell.dll (the Explorer
  thumbnail-provider COM server; it must sit beside the exe or
  the Settings thumbnail toggle stays disabled) +
  AppxManifest.xml + generated logo assets and packs them with
  MakeAppx.exe from the Windows SDK. The DLL is looked up
  beside -BinaryPath, then in target\release; a real (non-stub)
  build without it refuses unless -AllowMissingShellDll is
  passed, so a Store package cannot silently ship without
  thumbnails. -StubBinary output is named *-stub.msix so a
  pack-proof artifact cannot be mistaken for a submission.

  The package is intentionally UNSIGNED: the Microsoft Store
  re-signs MSIX packages after certification, so no code-signing
  certificate is needed (or wanted) for the Store upload.

  For a local sideload smoke test only, pass -SelfSign: a throwaway
  self-signed cert whose subject matches -Publisher is created in
  the current-user store and used with SignTool. Never upload a
  self-signed package to Partner Center.

  Identity values default to placeholders so CI can prove the pack
  step. For a real submission pass the exact values from Partner
  Center > Product management > Product identity:
    -IdentityName "12345Publisher.CrabbyFiles"
    -Publisher "CN=XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX"
    -PublisherDisplayName "<publisher display name>"

.EXAMPLE
  pwsh packaging/windows/msix/build-msix.ps1 -StubBinary
  pwsh packaging/windows/msix/build-msix.ps1 -BinaryPath target\release\crabbyfiles.exe -IdentityName ... -Publisher ... -PublisherDisplayName ...
#>
[CmdletBinding()]
param(
  [string]$BinaryPath = "",
  [switch]$StubBinary,
  [string]$IdentityName = "CrabbyFiles.Placeholder",
  [string]$Publisher = "CN=CrabbyFiles Placeholder",
  [string]$PublisherDisplayName = "CrabbyFiles Placeholder",
  [string]$Version = "",
  [string]$OutDir = "",
  [switch]$AllowMissingShellDll,
  [switch]$SelfSign
)
$ErrorActionPreference = "Stop"

$repo = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path

# A junction/symlink output or stage directory would redirect the
# recursive deletes and writes below into its target, so existing
# destinations must be plain directories (same guard as
# package-zip.ps1). Checked before anything is deleted or written.
function Assert-PlainDirectory([string]$Path, [string]$What) {
    $item = Get-Item -LiteralPath $Path -Force `
        -ErrorAction SilentlyContinue
    if ($null -eq $item) { return }
    if ($item.Attributes -band
        [System.IO.FileAttributes]::ReparsePoint) {
        throw "$What is a junction/symlink: $Path (refusing)"
    }
    if (-not $item.PSIsContainer) {
        throw "$What is not a directory: $Path (refusing)"
    }
}

# --- Validate every parameter BEFORE the stage dir is deleted:
# identity values are substituted raw into AppxManifest.xml
# attributes below, so a quote/angle/ampersand value would break
# or inject manifest XML; a bad version must not cost the stage.
if ($StubBinary -and $BinaryPath) {
  throw "-StubBinary and -BinaryPath conflict: pass only one"
}
if ($IdentityName -notmatch '^[A-Za-z0-9][A-Za-z0-9.\-]{1,48}[A-Za-z0-9]$' -or $IdentityName -match '\.\.') {
  throw "IdentityName '$IdentityName' invalid: 3-50 chars, letters/digits/period/hyphen (Partner Center identity name)"
}
if ($Publisher -notmatch '^CN=[A-Za-z0-9](?:[A-Za-z0-9 .,\-_]{0,253}[A-Za-z0-9])?$') {
  throw "Publisher '$Publisher' invalid: expected CN=<name or GUID> with no XML-special characters"
}
if ($PublisherDisplayName.Length -lt 1 -or $PublisherDisplayName.Length -gt 256 -or
    $PublisherDisplayName -match '["<>&{}\p{Cc}]' -or
    $PublisherDisplayName -ne $PublisherDisplayName.Trim()) {
  throw "PublisherDisplayName invalid: 1-256 chars, no XML-special or control characters"
}
if (-not $OutDir) { $OutDir = Join-Path $repo "dist\msix" }
if ($OutDir -match '^[A-Za-z]:\\?$' -or $OutDir -match '^\\\\[^\\]+\\[^\\]+\\?$' -or
    ($env:SystemRoot -and $OutDir.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase))) {
  throw "OutDir '$OutDir' refused: stage dir under it is deleted recursively; pass a build output directory"
}

# --- Version: Store requires 4-part, major >= 1, revision = 0,
# each part 0-65535 (MakeAppx rejects larger parts late).
if (-not $Version) {
  # Anchor to the [package] section: a version-looking string in a
  # comment or a dependency table must not mask the real version.
  $cargoVersion = $null; $inPackage = $false
  foreach ($line in Get-Content (Join-Path $repo "crates\app\Cargo.toml")) {
    if ($line -match '^\s*\[(.+)\]\s*(#.*)?$') {
      $inPackage = ($Matches[1] -eq "package"); continue
    }
    if ($inPackage -and $line -match '^\s*version\s*=\s*"(\d{1,5})\.(\d{1,5})\.(\d{1,5})"\s*(#.*)?$') {
      $cargoVersion = @([int]$Matches[1], [int]$Matches[2], [int]$Matches[3])
      break
    }
  }
  if (-not $cargoVersion) { throw "cannot read [package] version from crates/app/Cargo.toml" }
  $maj = $cargoVersion[0]; $min = $cargoVersion[1]; $pat = $cargoVersion[2]
  if ($maj -eq 0) { $maj = 1 }  # 0.2.0 -> 1.2.0.0 while pre-1.0
  $Version = "$maj.$min.$pat.0"
}
if ($Version -notmatch '^([1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.0$' -or
    [int]$Matches[1] -gt 65535 -or [int]$Matches[2] -gt 65535 -or [int]$Matches[3] -gt 65535) {
  throw "MSIX version '$Version' invalid: need major>=1, revision 0, each part <=65535 (e.g. 1.2.0.0)"
}

$stage = Join-Path $OutDir "stage"
Assert-PlainDirectory $OutDir "MSIX output directory"
Assert-PlainDirectory $stage "MSIX stage directory"
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path (Join-Path $stage "Assets") | Out-Null
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Write-Host "MSIX version: $Version  identity: $IdentityName  publisher: $Publisher"
# Placeholder guard covers every identity value, not just the
# identity name: a placeholder Publisher/PublisherDisplayName
# with a real IdentityName would still be rejected (or worse,
# misattributed) by Partner Center.
$placeholders = @()
if ($IdentityName -like "*Placeholder*") { $placeholders += "-IdentityName" }
if ($Publisher -like "*Placeholder*") { $placeholders += "-Publisher" }
if ($PublisherDisplayName -like "*Placeholder*") { $placeholders += "-PublisherDisplayName" }
if ($placeholders.Count -gt 0) {
  Write-Warning "Placeholder identity value(s) $($placeholders -join ', '): pack proof only, Partner Center will reject this package."
}

# --- Binary
$exeDest = Join-Path $stage "crabbyfiles.exe"
if ($StubBinary) {
  # Minimal PE stub: enough for MakeAppx pack proof in CI.
  $bytes = [byte[]](0x4D,0x5A) + (New-Object byte[] 510)
  [IO.File]::WriteAllBytes($exeDest, $bytes)
  Write-Host "stub binary staged (CI pack proof only)"
} else {
  if (-not $BinaryPath) { $BinaryPath = Join-Path $repo "target\release\crabbyfiles.exe" }
  if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
    throw "binary not found or not a regular file: $BinaryPath (build: cargo build --release -p crabbyfiles -p crabby-shell-dll)"
  }
  Copy-Item $BinaryPath $exeDest
  # crabby_shell.dll beside the exe (thumbnail COM server):
  # beside -BinaryPath first, then the default release dir.
  $binaryDir = Split-Path -Parent $BinaryPath
  if (-not $binaryDir) { $binaryDir = "." }
  $dllCandidates = @(
    (Join-Path $binaryDir "crabby_shell.dll"),
    (Join-Path $repo "target\release\crabby_shell.dll")
  )
  $dll = $dllCandidates | Where-Object {
    Test-Path -LiteralPath $_ -PathType Leaf
  } | Select-Object -First 1
  if ($dll) {
    Copy-Item $dll (Join-Path $stage "crabby_shell.dll")
    Write-Host "staged crabby_shell.dll from $dll"
  } elseif ($AllowMissingShellDll) {
    Write-Warning "crabby_shell.dll not found and -AllowMissingShellDll given: package ships WITHOUT Explorer thumbnails (Settings toggle disabled). Do not submit this build."
  } else {
    throw "crabby_shell.dll not found beside $BinaryPath or in target\release (build: cargo build --release -p crabby-shell-dll; or pass -AllowMissingShellDll to ship without thumbnails)"
  }
}
if ($StubBinary) {
  Write-Warning "Stub binary: no crabby_shell.dll staged; pack proof only, output is named *-stub.msix."
}

# --- Logo assets generated from the 512px brand icon.
Add-Type -AssemblyName System.Drawing
$src = [System.Drawing.Image]::FromFile((Join-Path $repo "assets\icons\crabbyfiles-512.png"))
function Save-Asset([string]$Name, [int]$W, [int]$H) {
  $bmp = New-Object System.Drawing.Bitmap($W, $H)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.Clear([System.Drawing.Color]::Transparent)
  $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
  $side = [Math]::Min($W, $H)
  $g.DrawImage($src, [int](($W-$side)/2), [int](($H-$side)/2), $side, $side)
  $g.Dispose()
  $bmp.Save((Join-Path $stage "Assets\$Name"), [System.Drawing.Imaging.ImageFormat]::Png)
  $bmp.Dispose()
}
Save-Asset "StoreLogo.png"        50  50
Save-Asset "Square44x44Logo.png"  44  44
Save-Asset "Square71x71Logo.png"  71  71
Save-Asset "Square150x150Logo.png" 150 150
Save-Asset "Square310x310Logo.png" 310 310
Save-Asset "Wide310x150Logo.png"  310 150
Save-Asset "SplashScreen.png"     620 300
$src.Dispose()

# --- Manifest from template.
$manifest = Get-Content (Join-Path $PSScriptRoot "AppxManifest.xml.in") -Raw
$manifest = $manifest.Replace("{{IDENTITY_NAME}}", $IdentityName)
$manifest = $manifest.Replace("{{PUBLISHER}}", $Publisher)
$manifest = $manifest.Replace("{{PUBLISHER_DISPLAY_NAME}}", $PublisherDisplayName)
$manifest = $manifest.Replace("{{VERSION}}", $Version)
if ($manifest -match '\{\{' -or $manifest -match '\}\}') { throw "unsubstituted token left in manifest" }
[IO.File]::WriteAllText((Join-Path $stage "AppxManifest.xml"), $manifest, (New-Object Text.UTF8Encoding($false)))

Copy-Item (Join-Path $repo "LICENSE") (Join-Path $stage "LICENSE.txt")

# --- Locate MakeAppx / SignTool in the Windows SDK.
function Find-SdkTool([string]$Name) {
  $cmd = Get-Command $Name -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  $roots = @("${env:ProgramFiles(x86)}\Windows Kits\10\bin", "$env:ProgramFiles\Windows Kits\10\bin")
  foreach ($root in $roots) {
    if (Test-Path $root) {
      $hit = Get-ChildItem $root -Recurse -Filter $Name -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match 'x64' } |
        Sort-Object FullName -Descending | Select-Object -First 1
      if ($hit) { return $hit.FullName }
    }
  }
  throw "$Name not found: install the Windows 10/11 SDK"
}
$makeappx = Find-SdkTool "makeappx.exe"
$stubSuffix = if ($StubBinary) { "-stub" } else { "" }
$msix = Join-Path $OutDir "CrabbyFiles_${Version}_x64${stubSuffix}.msix"
if (Test-Path $msix) { Remove-Item $msix -Force }
& $makeappx pack /d $stage /p $msix /o
if ($LASTEXITCODE -ne 0) { throw "makeappx failed ($LASTEXITCODE)" }
Write-Host "packed: $msix"

if ($SelfSign) {
  # Local sideload smoke ONLY. Subject must equal manifest Publisher.
  $signtool = Find-SdkTool "signtool.exe"
  $cert = New-SelfSignedCertificate -Type Custom -Subject $Publisher `
    -KeyUsage DigitalSignature -FriendlyName "CrabbyFiles MSIX sideload test" `
    -CertStoreLocation "Cert:\CurrentUser\My" `
    -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3", "2.5.29.19={text}")
  & $signtool sign /fd SHA256 /sha1 $cert.Thumbprint $msix
  if ($LASTEXITCODE -ne 0) { throw "signtool failed ($LASTEXITCODE)" }
  Write-Warning "Self-signed for LOCAL sideload test only. Do not upload to Partner Center."
} else {
  Write-Host "unsigned (correct for Store upload; Microsoft re-signs after certification)"
}
Write-Host "MSIX_OK $msix"
