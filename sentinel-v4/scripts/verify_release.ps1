<#
.SYNOPSIS
    Explicit release verification script for Sentinel-V4.

.DESCRIPTION
    Runs V3 backend tests, V4 backend tests, browser E2E tests, frontend
    TypeScript typecheck, and frontend production build in order. Stops
    immediately on any failure and returns a non-zero exit code.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$FrontendDir = Join-Path $RepoRoot "frontend"
$NodeModulesDir = Join-Path $FrontendDir "node_modules"

function Fail-Prerequisite {
    param([string]$Message)
    Write-Error "Missing prerequisite: $Message"
    exit 1
}

# Verify prerequisites without installing anything or skipping checks.
if (-not (Test-Path -Path $PythonExe -PathType Leaf)) {
    Fail-Prerequisite "Python virtual environment executable not found at '$PythonExe'."
}

foreach ($TestDirName in @("tests", "tests_v4", "tests_e2e")) {
    $TestDirPath = Join-Path $RepoRoot $TestDirName
    if (-not (Test-Path -Path $TestDirPath -PathType Container)) {
        Fail-Prerequisite "Test directory not found at '$TestDirPath'."
    }
}

if (-not (Test-Path -Path $FrontendDir -PathType Container)) {
    Fail-Prerequisite "Frontend directory not found at '$FrontendDir'."
}

if (-not (Test-Path -Path $NodeModulesDir -PathType Container)) {
    Fail-Prerequisite "Frontend dependencies not found at '$NodeModulesDir'. Run 'npm --prefix frontend install' manually."
}

$NpmCmd = Get-Command npm -ErrorAction SilentlyContinue
if (-not $NpmCmd) {
    Fail-Prerequisite "'npm' command not found in PATH."
}

function Invoke-Stage {
    param(
        [string]$Heading,
        [scriptblock]$Command
    )

    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "  $Heading" -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan

    & $Command
    if ($LASTEXITCODE -ne 0) {
        Write-Host ""
        Write-Host "FAILED: $Heading (exit code $LASTEXITCODE)" -ForegroundColor Red
        exit $LASTEXITCODE
    }
}

Push-Location $RepoRoot
try {
    Invoke-Stage -Heading "1/5: V3 backend tests (pytest tests -q)" -Command {
        & $PythonExe -m pytest tests -q
    }

    Invoke-Stage -Heading "2/5: V4 backend tests (pytest tests_v4 -q)" -Command {
        & $PythonExe -m pytest tests_v4 -q
    }

    Invoke-Stage -Heading "3/5: Browser E2E tests (pytest tests_e2e -q)" -Command {
        & $PythonExe -m pytest tests_e2e -q
    }

    Invoke-Stage -Heading "4/6: Frontend automated tests (npm --prefix frontend test)" -Command {
        & npm --prefix frontend test
    }

    Invoke-Stage -Heading "5/6: Frontend TypeScript check (npm --prefix frontend run typecheck)" -Command {
        & npm --prefix frontend run typecheck
    }

    Invoke-Stage -Heading "6/6: Frontend production build (npm --prefix frontend run build)" -Command {
        & npm --prefix frontend run build
    }

    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Green
    Write-Host "  ALL RELEASE VERIFICATION STAGES PASSED" -ForegroundColor Green
    Write-Host "============================================================" -ForegroundColor Green
    exit 0
}
finally {
    Pop-Location
}
