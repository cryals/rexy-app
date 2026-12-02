param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("android", "windows", "linux")]
    [string]$Platform,

    [Parameter(Mandatory = $true)]
    [string]$OutDir
)

$ErrorActionPreference = "Stop"
$pythonCmd = Get-Command python -ErrorAction SilentlyContinue
if ($null -eq $pythonCmd) {
    $pythonCmd = Get-Command python3 -ErrorAction SilentlyContinue
}
if ($null -eq $pythonCmd) {
    throw "Python 3 is required to fetch bundled cores."
}

& $pythonCmd.Source "$PSScriptRoot\fetch-bundled-cores.py" --platform $Platform --out-dir $OutDir
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
