<#
.SYNOPSIS
    Builds and registers the Ladybird Pass Windows DPAPI native messaging host
    and packages the WebExtension .xpi for Ladybird Browser.
#>
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$HostSrc = Join-Path $RepoRoot "host\LadybirdPassHost.cs"
$HostPsl = Join-Path $RepoRoot "host\public_suffix_list.dat"
$ExtDir = Join-Path $RepoRoot "extension"
$InstallDir = Join-Path $env:LOCALAPPDATA "LadybirdPass"
$NativeHostDir = Join-Path $env:APPDATA "Ladybird\NativeMessagingHosts"
$HostExe = Join-Path $InstallDir "LadybirdPassHost.exe"
$ManifestPath = Join-Path $NativeHostDir "com.ladybirdpass.host.json"

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
New-Item -ItemType Directory -Path $NativeHostDir -Force | Out-Null

# 1. Compile native host with built-in .NET Framework 4 csc.exe (zero extra SDK needed)
$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path $csc)) {
    throw "Could not find .NET Framework C# compiler at $csc"
}

Copy-Item $HostSrc (Join-Path $InstallDir "LadybirdPassHost.cs") -Force

$psiC = New-Object System.Diagnostics.ProcessStartInfo
$psiC.FileName = $csc
$psiC.Arguments = "/nologo /target:winexe /platform:x64 /optimize+ /out:`"$HostExe`" /r:System.Security.dll /r:System.Web.Extensions.dll /r:System.Core.dll /resource:`"$HostPsl`",LadybirdPassHost.PublicSuffixList.dat `"$HostSrc`""
$psiC.UseShellExecute = $false
$psiC.RedirectStandardOutput = $true
$psiC.RedirectStandardError = $true
$pC = [System.Diagnostics.Process]::Start($psiC)
$cOut = $pC.StandardOutput.ReadToEnd()
$cErr = $pC.StandardError.ReadToEnd()
$pC.WaitForExit()
if ($pC.ExitCode -ne 0) {
    Write-Error "csc.exe failed ($($pC.ExitCode)):`n$cOut`n$cErr"
}
Write-Host "Built native host: $HostExe ($((Get-Item $HostExe).Length) bytes)"

# 2. Register Ladybird native messaging manifest
$manifestObj = [ordered]@{
    name               = "com.ladybirdpass.host"
    description        = "Ladybird Pass Windows DPAPI Credential Vault"
    path               = $HostExe
    type               = "stdio"
    allowed_extensions = @("ladybird-pass@local")
}
$manifestJson = $manifestObj | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($ManifestPath, $manifestJson, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Registered native messaging manifest: $ManifestPath"

# 3. Run DPAPI + AES-256-CBC + HMAC-SHA256 self-test
$psiT = New-Object System.Diagnostics.ProcessStartInfo
$psiT.FileName = $HostExe
$psiT.Arguments = "--self-test"
$psiT.UseShellExecute = $false
$psiT.RedirectStandardOutput = $true
$psiT.RedirectStandardError = $true
$pT = [System.Diagnostics.Process]::Start($psiT)
$tOut = $pT.StandardOutput.ReadToEnd().Trim()
$tErr = $pT.StandardError.ReadToEnd().Trim()
$pT.WaitForExit()
if ($pT.ExitCode -ne 0) {
    Write-Error "Self-test failed ($($pT.ExitCode)): $tOut $tErr"
}
Write-Host "Self-test: $tOut"

# 4. Package WebExtension .xpi
$extManifest = Get-Content (Join-Path $ExtDir "manifest.json") -Raw | ConvertFrom-Json
$xpiPath = Join-Path $InstallDir "LadybirdPass-$($extManifest.version).xpi"
if (Test-Path $xpiPath) { Remove-Item $xpiPath -Force }
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::Open($xpiPath, 'Create')
try {
    Get-ChildItem -Path $ExtDir -Recurse -File | ForEach-Object {
        $rel = $_.FullName.Substring($ExtDir.Length + 1).Replace('\', '/')
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $_.FullName, $rel) | Out-Null
    }
} finally {
    $zip.Dispose()
}
Write-Host "Packaged extension: $xpiPath"

Write-Host ""
Write-Host "Next steps in Ladybird:"
Write-Host "  1. Enable unsigned extensions in Settings (extensions.allow_unsigned = true)."
Write-Host "  2. Open about:extensions -> Install from file -> select:"
Write-Host "     $xpiPath"
