param(
  [switch]$Release,
  [switch]$KeepSymbols,
  [switch]$V2Create,
  [switch]$NoV2
)

$ErrorActionPreference = "Stop"
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"

$sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { Join-Path $env:LOCALAPPDATA "Android\Sdk" }
$ndkRoot = Join-Path $sdk "ndk"
$ndkVer = Get-ChildItem $ndkRoot -Directory |
  Where-Object { Test-Path (Join-Path $_.FullName "toolchains\llvm\prebuilt\windows-x86_64\bin\clang.exe") } |
  Sort-Object Name -Descending |
  Select-Object -First 1 -ExpandProperty Name
if (-not $ndkVer) { throw "Valid Android NDK with clang.exe not found under $ndkRoot" }

$toolchain = Join-Path $ndkRoot "$ndkVer\toolchains\llvm\prebuilt\windows-x86_64\bin"
Write-Host "Using Android NDK $ndkVer ($toolchain)"

if ($NoV2 -and $V2Create) {
  throw "Cannot specify both -NoV2 and -V2Create."
}
$enableV2Create = if ($NoV2) { $false } elseif ($V2Create) { $true } else { $true }
$profile = if ($Release) { "release" } else { "debug" }
$cargoFlags = @("build", "--locked", "-p", "asterwarden-mobile-ffi")
if (-not $enableV2Create) {
  $cargoFlags += "--no-default-features"
} else {
  $cargoFlags += @("--features", "v2-create")
}
if ($Release) { $cargoFlags += "--release" }

$targets = @(
  @{ Rust = "aarch64-linux-android"; Abi = "arm64-v8a"; Clang = "aarch64-linux-android28-clang.cmd"; EnvKey = "AARCH64_LINUX_ANDROID" },
  @{ Rust = "x86_64-linux-android";  Abi = "x86_64";    Clang = "x86_64-linux-android28-clang.cmd";  EnvKey = "X86_64_LINUX_ANDROID" }
)

$ar = Join-Path $toolchain "llvm-ar.exe"
$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

foreach ($t in $targets) {
  $linker = Join-Path $toolchain $t.Clang
  $cc = Join-Path $toolchain "clang.exe"
  $targetClangFlag = "--target=$($t.Rust)28"

  Set-Item "Env:CARGO_TARGET_$($t.EnvKey)_LINKER" $linker
  Set-Item "Env:CC_$($t.Rust.Replace('-', '_'))" $cc
  Set-Item "Env:CFLAGS_$($t.Rust.Replace('-', '_'))" $targetClangFlag
  Set-Item "Env:AR_$($t.Rust.Replace('-', '_'))" $ar

  Write-Host "Building $($t.Rust) ($profile)..."
  & cargo @cargoFlags --target $t.Rust
  if ($LASTEXITCODE -ne 0) { throw "Cargo build failed for $($t.Rust)" }

  $srcSo = Join-Path $repoRoot "target\$($t.Rust)\$profile\libasterwarden_mobile.so"
  $dstDir = Join-Path $repoRoot "apps\android\app\src\main\jniLibs\$($t.Abi)"
  New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
  $dstSo = Join-Path $dstDir "libasterwarden_mobile.so"
  $strip = Join-Path $toolchain "llvm-strip.exe"
  # Keep Cargo's original binary for debugging. Only strip the copy packaged in the APK.
  if ($KeepSymbols -or !(Test-Path -LiteralPath $strip)) {
    Copy-Item -LiteralPath $srcSo -Destination $dstSo -Force
  } else {
    & $strip --strip-unneeded -o $dstSo $srcSo
    if ($LASTEXITCODE -ne 0) { throw "Stripping Android library failed for $($t.Rust)" }
  }
  Write-Host "Copied -> $dstDir\libasterwarden_mobile.so"
}

Write-Host "Android native Rust libraries ready!"
