<#
.SYNOPSIS
A PowerShell wrapper to reliably execute the ransomware simulation Python script.
This script searches for a Python executable and uses it to run the propagation script.
#>

$ErrorActionPreference = 'Stop'

# Define the path to the propagation script
$propagatorScript = "C:\\Windows\\Temp\\propagate_ransomware.py"

# Find a Python executable
$pythonExecutable = Get-Command python -ErrorAction SilentlyContinue
if (-not $pythonExecutable) {
    $pythonExecutable = Get-Command python3 -ErrorAction SilentlyContinue
}
if (-not $pythonExecutable) {
    # Add more search paths if necessary
    $commonPaths = @(
        "C:\\Python*\\python.exe",
        "$env:LOCALAPPDATA\\Programs\\Python\\Python*\\python.exe",
        "$env:ProgramFiles\\Python*\\python.exe"
    )
    foreach ($path in $commonPaths) {
        $found = Get-Item $path -ErrorAction SilentlyContinue
        if ($found) {
            $pythonExecutable = $found.FullName
            break
        }
    }
}

if (-not $pythonExecutable) {
    Write-Error "Could not find a Python executable on the system."
    Exit 1
}

# Get all arguments passed to this script
$scriptArgs = $args -join ' '

# Execute the Python script with all forwarded arguments
try {
    Write-Host "Found Python at: $pythonExecutable"
    Write-Host "Executing: $pythonExecutable $propagatorScript $scriptArgs"
    Start-Process -FilePath $pythonExecutable -ArgumentList "$propagatorScript $scriptArgs" -NoNewWindow -Wait
    Write-Host "Script execution finished."
}
catch {
    Write-Error "Failed to execute the Python script: $_"
    Exit 1
}
