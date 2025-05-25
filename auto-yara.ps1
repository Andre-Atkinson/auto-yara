<#
    This script downloads YARA rules from https://api-pro.ransomware.live
    and copies them into Veeam's YARA rule folder.

    🔐 API Key is required (get yours at https://my.ransomware.live)

    ➤ Option 1: Set API Key persistently (for your user profile)
        [System.Environment]::SetEnvironmentVariable("RANSOMWARELIVE_API_KEY", "your-api-key-here", "User")

    ➤ Option 2: Set API Key only for the current session
        $env:RANSOMWARELIVE_API_KEY = "your-api-key-here"

    🧠 Original idea by: Andre Atkinson
    ✍️ Modified by: Julien Mousqueton to use the new Ransomware.live PRO API
#>

# Requires admin rights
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
$apiBase = "https://api-pro.ransomware.live"
$outputDir = "yara_rules"
$targetDir = "C:\Program Files\Veeam\Backup and Replication\Backup\YaraRules"
$logFile = "download_log.txt"
$timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

# Load API key from env or prompt
$apiKey = $env:RANSOMWARELIVE_API_KEY
if (-not $apiKey) {
    $apiKey = Read-Host -Prompt "Enter your API key from https://my.ransomware.live"
}

$headers = @{
    "Authorization" = "Bearer $apiKey"
}

# Ensure output directories exist
foreach ($dir in @($outputDir, $targetDir)) {
    if (-not (Test-Path $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
}

# Begin logging
Add-Content -Path $logFile -Value "`n--- Run at $timestamp ---"

# Fetch all groups with YARA rules
try {
    $groupsResponse = Invoke-RestMethod -Uri "$apiBase/yara" -Headers $headers -Method GET
    $groupList = $groupsResponse.groups
} catch {
    Write-Error "❌ Failed to fetch YARA groups: $_"
    exit 1
}

# Download and save rules per group
foreach ($group in $groupList) {
    $groupName = $group.group
    $groupUrl = "$apiBase/yara/$groupName"

    try {
        $ruleResponse = Invoke-RestMethod -Uri $groupUrl -Headers $headers -Method GET

        if ($ruleResponse.count -eq 0) {
            Add-Content -Path $logFile -Value "$timestamp - $groupName - NO RULES"
            continue
        }

        foreach ($rule in $ruleResponse.rules) {
            $fileName = "$($groupName.ToLower())`_$($rule.filename)"
            $outputPath = Join-Path $outputDir $fileName
            $targetPath = Join-Path $targetDir $fileName

            if ($null -ne $rule.content) {
                $rule.content | Out-File -FilePath $outputPath -Encoding UTF8
                Copy-Item -Path $outputPath -Destination $targetPath -Force
                Add-Content -Path $logFile -Value "$timestamp - $groupName/$fileName - SUCCESS"
                Write-Host "[✓] $fileName downloaded."
            } else {
                Add-Content -Path $logFile -Value "$timestamp - $groupName/$fileName - FAILED - null content"
                Write-Host "[✗] $fileName - Null content"
            }
        }
    } catch {
        Add-Content -Path $logFile -Value "$timestamp - $groupName - FAILED - $($_.Exception.Message)"
        Write-Host "[✗] $groupName - API error: $($_.Exception.Message)"
    }
}

Write-Host "`n📝 Audit log saved to $logFile"
