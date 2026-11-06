param(
    [string]$NdkPath = $env:ANDROID_NDK_HOME,
    [switch]$InstallR27d
)

$ErrorActionPreference = "Stop"

$javaCandidates = @(
    $env:JAVA_HOME,
    "C:\Program Files\Microsoft\jdk-21.0.13.21-hotspot",
    "C:\Program Files\Java\jdk-21"
) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
if (-not $javaCandidates) {
    throw "JDK 21 not found. Install a JDK 21 distribution and set JAVA_HOME."
}

$sdkCandidates = @(
    $env:ANDROID_SDK_ROOT,
    $env:ANDROID_HOME,
    (Join-Path $env:LOCALAPPDATA "Android\Sdk"),
    (Join-Path $env:USERPROFILE "AppData\Local\Android\Sdk"),
    (Join-Path $env:USERPROFILE "Android\Sdk")
) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
$sdkRoot = $sdkCandidates | Select-Object -First 1
if (-not $sdkRoot) {
    throw "Android SDK not found. Install command-line tools or Android Studio first."
}

if (-not $NdkPath) { $NdkPath = $env:ANDROID_NDK_ROOT }
if (-not $NdkPath) {
    $ndkRoot = Join-Path $sdkRoot "ndk"
    if (Test-Path -LiteralPath $ndkRoot) {
        $NdkPath = Get-ChildItem -LiteralPath $ndkRoot -Directory |
            Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName "ndk-build.cmd") } |
            Sort-Object Name -Descending |
            Select-Object -First 1 -ExpandProperty FullName
    }
}
if (-not $NdkPath) {
    foreach ($candidateVersion in @("27.3.13750724", "27.2.12479018")) {
        $candidate = Join-Path $env:USERPROFILE "ndk\$candidateVersion"
        if (Test-Path -LiteralPath $candidate) { $NdkPath = $candidate; break }
    }
}

$env:JAVA_HOME = $javaCandidates
$env:ANDROID_SDK_ROOT = $sdkRoot
$env:ANDROID_HOME = $sdkRoot
if ($NdkPath) { $env:ANDROID_NDK_HOME = $NdkPath; $env:ANDROID_NDK_ROOT = $NdkPath }
$toolPaths = @(
    (Join-Path $sdkRoot "platform-tools"),
    (Join-Path $sdkRoot "cmdline-tools\latest\bin"),
    (Join-Path $sdkRoot "cmdline-tools\latest\cmdline-tools\bin"),
    (Join-Path $env:USERPROFILE "cmdline-tools\latest\bin")
) | Where-Object { Test-Path -LiteralPath $_ }
$env:Path = (($toolPaths + $env:Path) -join ";")

if ($InstallR27d -and -not $NdkPath) {
    $sdkManager = @(
        (Join-Path $sdkRoot "cmdline-tools\latest\bin\sdkmanager.bat"),
        (Join-Path $env:USERPROFILE "cmdline-tools\latest\bin\sdkmanager.bat"),
        (Join-Path $sdkRoot "cmdline-tools\latest\cmdline-tools\bin\sdkmanager.bat")
    ) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $sdkManager) { throw "sdkmanager.bat not found under $sdkRoot." }
    & $sdkManager --sdk_root=$sdkRoot "ndk;27.3.13750724"
    if ($LASTEXITCODE -ne 0) { throw "sdkmanager failed to install NDK r27d." }
    $env:ANDROID_NDK_HOME = Join-Path $sdkRoot "ndk\27.3.13750724"
    $env:ANDROID_NDK_ROOT = $env:ANDROID_NDK_HOME
}

Write-Host "JAVA_HOME=$env:JAVA_HOME"
Write-Host "ANDROID_SDK_ROOT=$env:ANDROID_SDK_ROOT"
if ($env:ANDROID_NDK_HOME) {
    Write-Host "ANDROID_NDK_HOME=$env:ANDROID_NDK_HOME"
} else {
    Write-Host "ANDROID_NDK_HOME=<missing: install NDK 27.2.12479018 (r27d)>"
}
