#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Builds, deploys and integration-tests the EKM provider against a local SQL Server and a
    running Cosmian KMS. One entry point for CI runners and developer machines.

.DESCRIPTION
    Prerequisites (not handled here):
      - SQL Server with the Database Engine running locally (default instance), reachable with
        Windows authentication by the current user, who must be a sysadmin.
      - A Cosmian KMS listening on https://localhost:9998 (mTLS) that accepts the client
        certificate given with -KmsClientCert.
      - OPENSSL_DIR (static OpenSSL, vcpkg triplet x64-windows-static), OPENSSL_STATIC and
        LIBCLANG_PATH set, as for .github\scripts\build_ekm_dll.ps1.

    Steps:
      1. Create the machine-wide environment (New-EkmCertificate.ps1, Initialize-EkmEnvironment.ps1).
      2. Copy the KMS client certificate and key under %ProgramData%\Cosmian\EKM\certificates
         (the SQL Server service account cannot read a CI workspace or a user profile) and render
         config.test.toml into %ProgramData%\Cosmian\EKM\config.toml.
      3. Enable the SQL Server 'EKM provider enabled' option.
      4. Build, sign and deploy the DLL (registers the cryptographic provider).
      5. Run tests\integration.rs sequentially; the exit code is that of cargo test.
      6. Always copy the provider logs to $env:EKM_LOG_OUT when it is set.

.PARAMETER KmsClientCert
    PEM client certificate presented to the KMS.

.PARAMETER KmsClientKey
    PEM private key of KmsClientCert.

.PARAMETER KmsUsername
    KMS username of the client certificate. The provider requires it to equal the certificate
    CN; it is also used as the identity of the SQL Server credentials created by the tests.

.PARAMETER SqlServiceName
    Windows service name of the SQL Server instance. Default: MSSQLSERVER.
#>

param(
    [Parameter(Mandatory)][string]$KmsClientCert,
    [Parameter(Mandatory)][string]$KmsClientKey,
    [Parameter(Mandatory)][string]$KmsUsername,
    [string]$SqlServiceName = "MSSQLSERVER"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot   = Split-Path $PSScriptRoot -Parent
$dataDir    = "C:\ProgramData\Cosmian\EKM"
$certDir    = Join-Path $dataDir "certificates"
$logsDir    = Join-Path $dataDir "logs"
$sqlAccount = if ($SqlServiceName -eq "MSSQLSERVER") { "NT SERVICE\MSSQLSERVER" }
              else { "NT SERVICE\" + $SqlServiceName }

# Run a native command and fail on a non-zero exit code.
function Invoke-Checked {
    param([Parameter(Mandatory)][string]$Exe, [string[]]$Arguments)
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "'$Exe $($Arguments -join ' ')' failed with exit code $LASTEXITCODE"
    }
}

# Escape a value for a TOML basic string.
function ConvertTo-TomlString {
    param([Parameter(Mandatory)][string]$Value)
    $Value.Replace('\', '\\').Replace('"', '\"')
}

$testExit = 1
Push-Location $repoRoot
try {
    foreach ($f in $KmsClientCert, $KmsClientKey) {
        if (-not (Test-Path $f)) { throw "File not found: $f" }
    }

    Write-Host "[1/6] Preparing the EKM environment..."
    & "$PSScriptRoot\New-EkmCertificate.ps1"
    & "$PSScriptRoot\Initialize-EkmEnvironment.ps1" -SqlServiceAccount $sqlAccount

    Write-Host "[2/6] Installing KMS client certificate and test config..."
    New-Item -ItemType Directory -Force -Path $certDir | Out-Null
    $destCert = Join-Path $certDir "kms-client.crt"
    $destKey  = Join-Path $certDir "kms-client.key"
    Copy-Item -Path $KmsClientCert -Destination $destCert -Force
    Copy-Item -Path $KmsClientKey  -Destination $destKey  -Force

    $config = Get-Content (Join-Path $repoRoot "config.test.toml") -Raw -Encoding UTF8
    $config = $config.
        Replace('@CLIENT_CERT@',  (ConvertTo-TomlString $destCert)).
        Replace('@CLIENT_KEY@',   (ConvertTo-TomlString $destKey)).
        Replace('@KMS_USERNAME@', (ConvertTo-TomlString $KmsUsername))
    if ($config -match '@[A-Z_]+@') {
        throw "Unsubstituted placeholder in config.test.toml: $($Matches[0])"
    }
    # BOM-less UTF-8: Set-Content -Encoding UTF8 writes a BOM under Windows PowerShell 5.1.
    [System.IO.File]::WriteAllText((Join-Path $dataDir "config.toml"), $config,
        (New-Object System.Text.UTF8Encoding($false)))

    Write-Host "[3/6] Enabling the SQL Server EKM provider option..."
    Invoke-Checked sqlcmd @("-S", "localhost", "-E", "-b", "-Q",
        "EXEC sp_configure 'show advanced options',1; RECONFIGURE; EXEC sp_configure 'EKM provider enabled',1; RECONFIGURE;")

    Write-Host "[4/6] Building, signing and deploying the provider DLL..."
    . "$repoRoot\.github\scripts\build_ekm_dll.ps1"
    Build-EkmDll
    & "$PSScriptRoot\Sign-EkmDll.ps1"
    & "$PSScriptRoot\Deploy-EkmDll.ps1" -SqlServiceName $SqlServiceName

    Write-Host "[5/6] Running the integration tests..."
    # The suite maps the SQL Server credentials to this Windows login and uses this identity,
    # which must match the CN of the KMS client certificate.
    $env:EKM_WIN_LOGIN = "$env:USERDOMAIN\$env:USERNAME"
    $env:EKM_IDENTITY  = $KmsUsername
    # cargo reports progress on stderr, which Windows PowerShell 5.1 turns into errors under 'Stop'.
    $ErrorActionPreference = 'Continue'
    & cargo test --test integration -- --test-threads=1
    $testExit = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
}
finally {
    Pop-Location
    Write-Host "[6/6] Collecting provider logs..."
    if ($env:EKM_LOG_OUT -and (Test-Path $logsDir)) {
        New-Item -ItemType Directory -Force -Path $env:EKM_LOG_OUT | Out-Null
        Copy-Item -Path (Join-Path $logsDir "*") -Destination $env:EKM_LOG_OUT -Force -Recurse
    }
}
exit $testExit
