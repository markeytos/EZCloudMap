#Requires -Version 7.2
<#
.SYNOPSIS
Builds everything an install needs into artifacts/.

.DESCRIPTION
artifacts/package/      app.zip, mainTemplate.json, createUiDefinition.json and the access script. Host this folder as it is.
artifacts/marketplace.zip   The same files, for a Marketplace or service catalog offer.

Both are replaced on every build. The same code and tools give the same files, byte for byte.

.EXAMPLE
./scripts/Build-Package.ps1 -Version 1.2.3
#>
[CmdletBinding()]
param(
    [string] $OutputFolder = (Join-Path $PSScriptRoot '../artifacts'),

    # Stamped on the app. Uses the one in Directory.Build.props if left out.
    [ValidatePattern('^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$')][string] $Version,

    # The Bicep compiler. Uses bicep from the PATH, or else the one of the Azure CLI.
    [string] $BicepPath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
$repository = Resolve-Path (Join-Path $PSScriptRoot '..')
$OutputFolder = [IO.Path]::GetFullPath($OutputFolder)
$packageFolder = Join-Path $OutputFolder 'package'
$workFolder = Join-Path ([IO.Path]::GetTempPath()) "ezcloudmap-$([guid]::NewGuid())"

function Invoke-Tool([string] $Tool, [string[]] $Arguments) {
    & $Tool @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Tool $($Arguments[0]) failed." }
}

# Compress-Archive leaves out .azurefunctions on Linux, and the app doesn't start without it. It also
# stores the time and order of the files, which are different in every build.
function New-Zip([string] $Folder, [string] $ZipFile) {
    Remove-Item $ZipFile -ErrorAction Ignore
    $names = [string[]] @(Get-ChildItem $Folder -Recurse -File -Force |
            ForEach-Object { [IO.Path]::GetRelativePath($Folder, $_.FullName).Replace('\', '/') })
    [Array]::Sort($names, [StringComparer]::Ordinal)
    $zip = [IO.Compression.ZipFile]::Open($ZipFile, 'Create')
    try {
        foreach ($name in $names) {
            $entry = $zip.CreateEntry($name, 'Optimal')
            $entry.LastWriteTime = [DateTimeOffset]::new(2000, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
            # Readable by everyone on Linux (rw-r--r--).
            $entry.ExternalAttributes = 0x81A4 -shl 16
            $target = $entry.Open()
            $source = [IO.File]::OpenRead((Join-Path $Folder $name))
            try { $source.CopyTo($target) }
            finally { $source.Dispose(); $target.Dispose() }
        }
    }
    finally { $zip.Dispose() }
}

try {
    $appFolder = Join-Path $workFolder 'app'
    $viewerFolder = Join-Path $workFolder 'viewer'
    Remove-Item $packageFolder -Recurse -Force -ErrorAction Ignore
    New-Item -ItemType Directory -Force $packageFolder | Out-Null
    # Keeps the builder's folders out of the files we ship. Set here and not in a project, because the
    # Functions SDK builds one more project that only sees what comes from the command line.
    $pathMap = "$([IO.Path]::GetFullPath("$repository/"))=/ezcloudmap/%2C$([IO.Path]::GetFullPath("$workFolder/"))=/build/"
    $publishArguments = @('-c', 'Release', '--nologo', '-v', 'q', "-p:PathMap=$pathMap")
    if ($Version) { $publishArguments += "-p:Version=$Version" }

    # Both build in a folder of their own, so nothing left over from an earlier build gets in.
    Invoke-Tool dotnet (@('publish', "$repository/src/EZCloudMap.Functions", '-o', $appFolder, '--artifacts-path', "$workFolder/a", '-p:UseAppHost=false') + $publishArguments)
    # Browsers don't use the debug files, and without them the result doesn't depend on the folder.
    Invoke-Tool dotnet (@('publish', "$repository/src/EZCloudMap.Viewer", '-o', $viewerFolder, '--artifacts-path', "$workFolder/v", '-p:DebugType=none') + $publishArguments)
    Copy-Item "$viewerFolder/wwwroot" "$appFolder/wwwroot" -Recurse
    # The app answers appsettings.json itself and doesn't serve the compressed copies.
    Get-ChildItem "$appFolder/wwwroot" -Recurse -File |
        Where-Object { $_.Extension -in '.br', '.gz' -or $_.Name -eq 'appsettings.json' } |
        Remove-Item
    New-Zip $appFolder (Join-Path $packageFolder 'app.zip')

    $templateFile = Join-Path $packageFolder 'mainTemplate.json'
    if (-not $BicepPath) { $BicepPath = (Get-Command bicep -ErrorAction Ignore)?.Source }
    if ($BicepPath) {
        Invoke-Tool $BicepPath @('build', "$repository/deploy/azure/main.bicep", '--outfile', $templateFile)
    }
    else {
        Invoke-Tool az @('bicep', 'build', '--file', "$repository/deploy/azure/main.bicep", '--outfile', $templateFile)
    }
    Copy-Item "$repository/deploy/azure/createUiDefinition.json", "$repository/deploy/azure/Grant-EZCloudMapAccess.ps1" $packageFolder

    New-Zip $packageFolder (Join-Path $OutputFolder 'marketplace.zip')
}
finally {
    Remove-Item $workFolder -Recurse -Force -ErrorAction Ignore
}
Get-Item "$packageFolder/*", (Join-Path $OutputFolder 'marketplace.zip') | Select-Object @{ n = 'File'; e = { [IO.Path]::GetRelativePath($OutputFolder, $_.FullName) } }, @{ n = 'KB'; e = { [math]::Ceiling($_.Length / 1KB) } }
