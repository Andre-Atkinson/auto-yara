# Requires admin rights to run (for writing to Program Files)
function Assert-Admin {
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($currentUser)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Error "This script must be run as Administrator."
        exit 1
    }
}

Assert-Admin

# Configuration
$outputDir = "yara_rules"
$logFile = "download_log.txt"
$targetDir = "C:\Program Files\Veeam\Backup and Replication\Backup\YaraRules"
$timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$baseUrl = "https://api.ransomware.live/v2/yara/"

# Ransomware names
$names = @(
    "Akira", "Alphv", "Avoslocker", "Babuk", "Beast", "Bianlian", "Bitpaymer",
    "Blackbasta", "Blackbyte", "Blackcat", "Blackmatter", "Blacksuit", "Bluelocker",
    "Cactus", "Chaos", "Clop", "Cobaltstrike", "Conti", "Darkside", "Dharma",
    "Enmity", "Esxiarg", "Globeimposter", "Grief", "Hellokitty", "Hive", "Hsharada",
    "Incransom", "Lockbit3", "Lorenz", "Losttrust", "Mallox", "Maze", "Medusa",
    "Medusalocker", "Monti", "Mount-locker", "Netwalker", "Nevada", "Nokoyawa",
    "Phobos", "Play", "Proton", "Proxima", "Qilin", "Ragnarlocker", "Ransomhouse",
    "Raworld", "Rcru64", "Rhysida", "Royal", "Snatch", "Suncrypt", "Thanos",
    "Trinity", "Tuga", "Unibowood", "Voidcrypt", "Zeppelin"
)

# Ensure directories exist
foreach ($dir in @($outputDir, $targetDir)) {
    if (-not (Test-Path $dir)) {
        try {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        } catch {
            Write-Error "Failed to create directory: $dir - $($_.Exception.Message)"
            exit 1
        }
    }
}

# Start logging
Add-Content -Path $logFile -Value "`n--- Run at $timestamp ---"

foreach ($name in $names) {
    $url = "$baseUrl$name".ToLower()
    $filename = "$name.yara"
    $outputPath = Join-Path $outputDir $filename
    $targetPath = Join-Path $targetDir $filename

    try {
        # Download the file
        Invoke-WebRequest -Uri $url -OutFile $outputPath -ErrorAction Stop
    
        # Confirm file exists
        if (Test-Path $outputPath) {
            Copy-Item -Path $outputPath -Destination $targetPath -Force
            Add-Content -Path $logFile -Value "$timestamp - $name - SUCCESS"
            Write-Host "[✓] $name.yara saved and copied."
        } else {
            throw "Download succeeded but file not found at: $outputPath"
        }
    } catch {
        $errorMsg = $_.Exception.Message
        Add-Content -Path $logFile -Value "$timestamp - $name - FAILED - $errorMsg"
        Write-Host "[✗] $name.yara failed - $errorMsg"
    }
}    

Write-Host "`nAudit log written to $logFile"
