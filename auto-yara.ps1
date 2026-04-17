param(
    [string]$CatalogUrl = "https://ransomware.live/yara",
    [string]$TargetDir = "C:\temp\Yara",
    [string]$LogFile,
    [switch]$SkipCleanup,
    [string]$EnvPath = ".\.env",
    [switch]$SkipVeeamJobStart,
    [switch]$CreateJob,
    [string]$CreateJobTargetHost,
    [string]$CreateJobTargetDir,
    [string]$CreateJobSourceHost,
    [string]$CreateJobDescription
)

$scriptRoot = if ($PSScriptRoot) {
    $PSScriptRoot
} else {
    Split-Path -Parent $MyInvocation.MyCommand.Path
}

if (-not $LogFile) {
    $LogFile = Join-Path $scriptRoot "download_log.txt"
}

function Get-DotEnvSettings {
    param(
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Environment file not found: $Path"
    }

    $settings = @{}

    foreach ($line in Get-Content -LiteralPath $Path) {
        $trimmedLine = $line.Trim()

        if (-not $trimmedLine -or $trimmedLine.StartsWith('#')) {
            continue
        }

        $parts = $trimmedLine -split '=', 2
        if ($parts.Count -ne 2) {
            continue
        }

        $settings[$parts[0].Trim()] = $parts[1].Trim()
    }

    return $settings
}

function Get-PlainTextPassword {
    param(
        [string]$EncryptedPasswordFilePath,
        [string]$UserName
    )

    if (-not (Test-Path -LiteralPath $EncryptedPasswordFilePath)) {
        throw "Encrypted password file not found: $EncryptedPasswordFilePath"
    }

    $encryptedPassword = (Get-Content -LiteralPath $EncryptedPasswordFilePath -Raw).Trim()
    $securePassword = ConvertTo-SecureString -String $encryptedPassword
    $credential = [System.Management.Automation.PSCredential]::new($UserName, $securePassword)

    return $credential.GetNetworkCredential().Password
}

function Get-VeeamConnectionSettings {
    param(
        [string]$Path
    )

    $envFullPath = [System.IO.Path]::GetFullPath($Path)
    $envDirectory = Split-Path -Parent $envFullPath
    $settings = Get-DotEnvSettings -Path $envFullPath

    $requiredKeys = @(
        'VEEAM_USERNAME',
        'VEEAM_PASSWORD_FILE'
    )

    foreach ($requiredKey in $requiredKeys) {
        if (-not $settings[$requiredKey]) {
            throw "Missing required setting $requiredKey in $envFullPath"
        }
    }

    $server = $settings['VEEAM_SERVER']

    if (-not $server) {
        throw "Missing required setting VEEAM_SERVER in $envFullPath"
    }

    $passwordFile = $settings['VEEAM_PASSWORD_FILE']
    if (-not [System.IO.Path]::IsPathRooted($passwordFile)) {
        $passwordFile = Join-Path $envDirectory $passwordFile
    }

    return [pscustomobject]@{
        EnvFullPath = $envFullPath
        Server = $server
        Port = $settings['VEEAM_PORT']
        JobName = $settings['VEEAM_JOB_NAME']
        JobId = $settings['VEEAM_JOB_ID']
        UserName = $settings['VEEAM_USERNAME']
        PasswordFile = $passwordFile
    }
}

function Format-VeeamUserName {
    param(
        [string]$UserName
    )

    if ($UserName -match '^[^\\]+\\[^\\]+$' -or $UserName -match '@') {
        return $UserName
    }

    return ".\$UserName"
}

function Connect-VeeamServerSession {
    param(
        [string]$Path
    )

    $settings = Get-VeeamConnectionSettings -Path $Path

    if (-not $settings.JobName -and -not $settings.JobId) {
        throw "Missing required setting VEEAM_JOB_NAME or VEEAM_JOB_ID in $($settings.EnvFullPath)"
    }

    Import-Module Veeam.Backup.PowerShell -ErrorAction Stop

    $plainTextPassword = Get-PlainTextPassword -EncryptedPasswordFilePath $settings.PasswordFile -UserName $settings.UserName
    $connectParameters = @{
        Server = $settings.Server
        User = (Format-VeeamUserName -UserName $settings.UserName)
        Password = $plainTextPassword
        ForceAcceptTlsCertificate = $true
        ErrorAction = 'Stop'
    }

    if ($settings.Port) {
        $connectParameters['Port'] = [int]$settings.Port
    }

    Connect-VBRServer @connectParameters | Out-Null

    return $settings
}

function Get-VeeamJobs {
    return @(Get-VBRJob)
}

function Resolve-VeeamJob {
    param(
        [pscustomobject]$ConnectionSettings,
        [object[]]$Jobs
    )

    if ($ConnectionSettings.JobId) {
        $jobMatches = @($Jobs | Where-Object {
            $_.Id.ToString() -eq $ConnectionSettings.JobId -or ($_.Id.PSObject.Properties['Guid'] -and $_.Id.Guid -eq $ConnectionSettings.JobId)
        })

        if ($jobMatches.Count -eq 0 -and $ConnectionSettings.JobName) {
            $jobMatches = @($Jobs | Where-Object { $_.Name -ceq $ConnectionSettings.JobName })
        }
    } else {
        $jobMatches = @($Jobs | Where-Object { $_.Name -ceq $ConnectionSettings.JobName })
    }

    if ($jobMatches.Count -eq 1) {
        return $jobMatches[0]
    }

    if ($jobMatches.Count -gt 1) {
        $selector = if ($ConnectionSettings.JobId) { $ConnectionSettings.JobId } else { $ConnectionSettings.JobName }
        throw "Multiple Veeam jobs matched '$selector'. Set VEEAM_JOB_ID to disambiguate."
    }

    return $null
}

function Resolve-VeeamSourceHost {
    param(
        [object]$Job
    )

    $sourceHosts = @($Job.GetSourceHosts())
    if ($sourceHosts.Count -eq 1) {
        $directMatch = Get-VBRServer -Name $sourceHosts[0].Name | Where-Object {
            $_.Id.ToString() -eq $sourceHosts[0].Id.ToString()
        } | Select-Object -First 1

        if ($directMatch) {
            return $directMatch
        }
    }

    $localHostNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    [void]$localHostNames.Add($env:COMPUTERNAME)

    try {
        [void]$localHostNames.Add([System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName)
    } catch {
    }

    try {
        $computerSystem = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        if ($computerSystem.Domain) {
            [void]$localHostNames.Add("$($env:COMPUTERNAME).$($computerSystem.Domain)")
        }
    } catch {
    }

    $windowsServers = @(Get-VBRServer | Where-Object { $_.Type.ToString() -eq 'Windows' })
    $nameMatch = $windowsServers | Where-Object {
        $_.Name -in $localHostNames
    } | Select-Object -First 1

    if ($nameMatch) {
        return $nameMatch
    }

    if ($windowsServers.Count -eq 1) {
        return $windowsServers[0]
    }

    return $null
}

function Resolve-VeeamServerByName {
    param(
        [string]$ServerName,
        [string]$Purpose,
        [string]$Type
    )

    $candidateServers = @(Get-VBRServer)

    if ($Type) {
        $candidateServers = @($candidateServers | Where-Object { $_.Type.ToString() -eq $Type })
    }

    $matches = @($candidateServers | Where-Object { $_.Name -ceq $ServerName })

    if ($matches.Count -eq 1) {
        return $matches[0]
    }

    if ($matches.Count -gt 1) {
        throw "Multiple Veeam servers matched $Purpose '$ServerName'. Use a unique Veeam server name."
    }

    return $null
}

function Get-ManagedRulePaths {
    param(
        [string]$SourceDir,
        [string[]]$ManagedFiles
    )

    return @($ManagedFiles | ForEach-Object {
        [System.IO.Path]::GetFullPath((Join-Path $SourceDir $_))
    } | Sort-Object -Unique)
}

function Resolve-VeeamSourceHostForCreate {
    param(
        [string]$SourceHostName
    )

    if ($SourceHostName) {
        $configuredSourceHost = Resolve-VeeamServerByName -ServerName $SourceHostName -Purpose 'CreateJobSourceHost' -Type 'Windows'
        if ($configuredSourceHost) {
            return $configuredSourceHost
        }

        throw "Configured CreateJobSourceHost '$SourceHostName' was not found among managed Windows servers."
    }

    $localHostNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    [void]$localHostNames.Add($env:COMPUTERNAME)

    try {
        [void]$localHostNames.Add([System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName)
    } catch {
    }

    try {
        $computerSystem = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        if ($computerSystem.Domain) {
            [void]$localHostNames.Add("$($env:COMPUTERNAME).$($computerSystem.Domain)")
        }
    } catch {
    }

    $windowsServers = @(Get-VBRServer | Where-Object { $_.Type.ToString() -eq 'Windows' })
    $nameMatch = $windowsServers | Where-Object {
        $_.Name -in $localHostNames
    } | Select-Object -First 1

    if ($nameMatch) {
        return $nameMatch
    }

    if ($windowsServers.Count -eq 1) {
        return $windowsServers[0]
    }

    throw 'Could not auto-resolve the Windows source host for the new job. Pass -CreateJobSourceHost.'
}

function New-VeeamConfiguredJob {
    param(
        [pscustomobject]$ConnectionSettings,
        [string]$SourceDir,
        [string[]]$ManagedFiles,
        [string]$TargetHostName,
        [string]$TargetDirectory,
        [string]$SourceHostName,
        [string]$JobDescription
    )

    if (-not $ConnectionSettings.JobName) {
        throw 'VEEAM_JOB_NAME is required when -CreateJob is used.'
    }

    if (-not $TargetHostName) {
        throw 'CreateJobTargetHost is required when -CreateJob is used.'
    }

    if (-not $TargetDirectory) {
        throw 'CreateJobTargetDir is required when -CreateJob is used.'
    }

    $sourceHost = Resolve-VeeamSourceHostForCreate -SourceHostName $SourceHostName
    $targetHost = Resolve-VeeamServerByName -ServerName $TargetHostName -Purpose 'CreateJobTargetHost'

    if (-not $targetHost) {
        throw "Configured CreateJobTargetHost '$TargetHostName' was not found among managed Veeam servers."
    }

    $desiredPaths = Get-ManagedRulePaths -SourceDir $SourceDir -ManagedFiles $ManagedFiles
    $missingPaths = @($desiredPaths | Where-Object { -not (Test-Path -LiteralPath $_ -PathType Leaf) })
    if ($missingPaths.Count -gt 0) {
        throw "Cannot create '$($ConnectionSettings.JobName)' because the following rule files are missing: $($missingPaths -join ', ')"
    }

    $addJobParameters = @{
        Name = $ConnectionSettings.JobName
        Type = 'Files'
        SourceServer = $sourceHost
        Server = $targetHost
        Folder = $TargetDirectory
        Objects = $desiredPaths
        ErrorAction = 'Stop'
    }

    if ($JobDescription) {
        $addJobParameters['Description'] = $JobDescription
    }

    $newJob = Add-VBRCopyJob @addJobParameters
    $message = "Created Veeam job '$($newJob.Name)' with $($desiredPaths.Count) rule file object(s)."
    Write-Host "[+] $message"
    Write-LogEntry "INFO - $message"

    return $newJob
}

function Format-VeeamJobSummary {
    param(
        [object[]]$Jobs
    )

    if (-not $Jobs -or $Jobs.Count -eq 0) {
        return 'none'
    }

    return (($Jobs | Sort-Object Name | ForEach-Object {
        "$($_.Name) [$($_.JobType)]"
    }) -join '; ')
}

function Test-IsAdministrator {
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($currentUser)

    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-LogEntry {
    param(
        [string]$Message
    )

    $entryTimestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Add-Content -Path $LogFile -Value "$entryTimestamp - $Message"
}

function Get-ManagedRuleFileName {
    param(
        [System.Uri]$RuleUri
    )

    $segments = $RuleUri.AbsolutePath.TrimStart('/') -split '/' | Select-Object -Skip 1
    $leafName = Split-Path -Leaf $RuleUri.AbsolutePath

    if ($segments.Count -le 1) {
        return $leafName
    }

    $prefix = ($segments[0..($segments.Count - 2)] -join '_') -replace '[\\/:*?"<>| ]', '_'

    if ([System.IO.Path]::GetFileNameWithoutExtension($leafName) -ieq $prefix) {
        return $leafName
    }

    return "${prefix}_$leafName"
}

function Get-YaraRuleUris {
    param(
        [string]$CatalogUrl
    )

    $catalogResponse = Invoke-WebRequest -Uri $CatalogUrl -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop
    $ruleMatches = [regex]::Matches(
        $catalogResponse.Content,
        'href="(?<path>/yara/[^"]+\.(?:yar|yara))"',
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
    )

    if ($ruleMatches.Count -eq 0) {
        throw "No YARA rule links were found at $CatalogUrl"
    }

    $uniqueUris = New-Object 'System.Collections.Generic.HashSet[string]'
    $ruleUris = New-Object 'System.Collections.Generic.List[System.Uri]'
    $catalogUri = [System.Uri]$CatalogUrl

    foreach ($match in $ruleMatches) {
        $ruleUri = [System.Uri]::new($catalogUri, $match.Groups['path'].Value)
        if ($uniqueUris.Add($ruleUri.AbsoluteUri)) {
            $ruleUris.Add($ruleUri)
        }
    }

    return $ruleUris.ToArray()
}

function Update-VeeamConfiguredJob {
    param(
        [string]$Path,
        [string]$SourceDir,
        [string[]]$ManagedFiles,
        [switch]$CreateJob,
        [string]$CreateJobTargetHost,
        [string]$CreateJobTargetDir,
        [string]$CreateJobSourceHost,
        [string]$CreateJobDescription
    )

    if (-not $ManagedFiles -or $ManagedFiles.Count -eq 0) {
        $message = 'No managed rule files are available, skipping Veeam file copy job update.'
        Write-Host "[!] $message"
        Write-LogEntry "WARN - $message"
        return
    }

    try {
        $connectionSettings = Connect-VeeamServerSession -Path $Path
        $jobs = Get-VeeamJobs
        $resolvedJob = Resolve-VeeamJob -ConnectionSettings $connectionSettings -Jobs $jobs
        $desiredPaths = Get-ManagedRulePaths -SourceDir $SourceDir -ManagedFiles $ManagedFiles

        $missingPaths = @($desiredPaths | Where-Object { -not (Test-Path -LiteralPath $_ -PathType Leaf) })
        if ($missingPaths.Count -gt 0) {
            throw "Cannot update the configured Veeam job because the following rule files are missing: $($missingPaths -join ', ')"
        }

        if (-not $resolvedJob) {
            if ($CreateJob) {
                $resolvedJob = New-VeeamConfiguredJob -ConnectionSettings $connectionSettings -SourceDir $SourceDir -ManagedFiles $ManagedFiles -TargetHostName $CreateJobTargetHost -TargetDirectory $CreateJobTargetDir -SourceHostName $CreateJobSourceHost -JobDescription $CreateJobDescription
            }
        }

        if (-not $resolvedJob) {
            $copyJobs = @($jobs | Where-Object { $_.JobType -eq 'Copy' -or $_.IsFileCopy() })
            $availableJobs = Format-VeeamJobSummary -Jobs $copyJobs
            $jobSelector = if ($connectionSettings.JobId) { $connectionSettings.JobId } else { $connectionSettings.JobName }
            $message = "Configured Veeam file copy job '$jobSelector' was not found. Available Copy jobs: $availableJobs"
            Write-Host "[!] $message"
            Write-LogEntry "WARN - $message"
            return
        }

        if (-not $resolvedJob.IsFileCopy()) {
            throw "Resolved Veeam job '$($resolvedJob.Name)' is not a file copy job. Reported type: $($resolvedJob.JobType)"
        }

        $sourceHost = Resolve-VeeamSourceHost -Job $resolvedJob
        if (-not $sourceHost) {
            throw "Could not resolve the managed Windows source host for '$($resolvedJob.Name)'."
        }

        $targetHost = $resolvedJob.GetTargetHost()
        if (-not $targetHost) {
            throw "Could not resolve the Linux target host for '$($resolvedJob.Name)'."
        }

        $targetDir = $resolvedJob.TargetDir.ToString()
        if (-not $targetDir) {
            throw "Could not resolve the target directory for '$($resolvedJob.Name)'."
        }

        $currentLocations = @($resolvedJob.GetObjectsInJob() | ForEach-Object { $_.Location } | Sort-Object -Unique)
        $needsRebuild = $currentLocations.Count -ne $desiredPaths.Count -or @(Compare-Object -ReferenceObject $desiredPaths -DifferenceObject $currentLocations -CaseSensitive).Count -gt 0

        if ($needsRebuild) {
            if ($resolvedJob.IsRunning) {
                throw "Veeam file copy job '$($resolvedJob.Name)' is currently running and cannot be rebuilt until it finishes."
            }

            $jobName = $resolvedJob.Name
            $jobDescription = $resolvedJob.Description
            Remove-VBRJob -Job $resolvedJob -Confirm:$false -ErrorAction Stop

            $addJobParameters = @{
                Name = $jobName
                Type = 'Files'
                SourceServer = $sourceHost
                Server = $targetHost
                Folder = $targetDir
                Objects = $desiredPaths
                ErrorAction = 'Stop'
            }

            if ($jobDescription) {
                $addJobParameters['Description'] = $jobDescription
            }

            $resolvedJob = Add-VBRCopyJob @addJobParameters
            $message = "Rebuilt Veeam job '$($resolvedJob.Name)' with $($desiredPaths.Count) rule file object(s)."
            Write-Host "[+] $message"
            Write-LogEntry "INFO - $message"
        } else {
            $message = "Veeam job '$($resolvedJob.Name)' already matches the current rule file set."
            Write-Host "[+] $message"
            Write-LogEntry "INFO - $message"
        }

        if ($resolvedJob.IsRunning) {
            $message = "Veeam job '$($resolvedJob.Name)' is already running. Skipping duplicate start request."
            Write-Host "[+] $message"
            Write-LogEntry "INFO - $message"
            return
        }

        $startResult = Start-VBRJob -Job $resolvedJob -RunAsync -ErrorAction Stop
        $startMessage = if ($startResult -and $startResult.Id) {
            "Started Veeam job '$($resolvedJob.Name)' with session ID $($startResult.Id)."
        } else {
            "Started Veeam job '$($resolvedJob.Name)'."
        }

        Write-Host "[+] $startMessage"
        Write-LogEntry "INFO - $startMessage"
    } finally {
        Disconnect-VBRServer -ErrorAction SilentlyContinue | Out-Null
    }
}

try {
    $targetPath = [System.IO.Path]::GetFullPath($TargetDir)
    $manifestPath = Join-Path $targetPath '.auto-yara.manifest.json'
    $logDir = Split-Path -Parent $LogFile
    $resolvedEnvPath = if ([System.IO.Path]::IsPathRooted($EnvPath)) {
        $EnvPath
    } else {
        Join-Path $scriptRoot $EnvPath
    }
    $programFilesPaths = @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ }

    if (
        ($programFilesPaths | Where-Object {
            $targetPath.StartsWith($_, [System.StringComparison]::OrdinalIgnoreCase)
        }) -and
        -not (Test-IsAdministrator)
    ) {
        throw "This script must be run as Administrator when writing to $targetPath"
    }

    foreach ($dir in @($targetPath, $logDir)) {
        if ($dir -and -not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null
        }
    }

    $runTimestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Add-Content -Path $LogFile -Value "`n--- Run at $runTimestamp ---"
    Write-Host "[+] Download target: $targetPath"
    Write-LogEntry "INFO - Download target - $targetPath"

    $ruleUris = Get-YaraRuleUris -CatalogUrl $CatalogUrl
    Write-Host "[+] Discovered $($ruleUris.Count) YARA rule links from $CatalogUrl"
    Write-LogEntry "INFO - Discovered $($ruleUris.Count) rule links"

    $previousManagedFiles = @()

    if (Test-Path -LiteralPath $manifestPath) {
        try {
            $manifest = Get-Content -Path $manifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            if ($manifest.files) {
                $previousManagedFiles = @($manifest.files)
            }
        } catch {
            Write-LogEntry "WARN - Failed to read manifest - $($_.Exception.Message)"
            Write-Host "[!] Existing manifest could not be read. Cleanup will continue with current downloads only."
        }
    }

    $managedFiles = New-Object 'System.Collections.Generic.List[string]'
    $downloadedCount = 0
    $failedCount = 0

    foreach ($ruleUri in $ruleUris) {
        $managedFileName = Get-ManagedRuleFileName -RuleUri $ruleUri
        $destinationPath = Join-Path $targetPath $managedFileName

        try {
            Invoke-WebRequest -Uri $ruleUri.AbsoluteUri -OutFile $destinationPath -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop

            if (-not (Test-Path -LiteralPath $destinationPath)) {
                throw "Download succeeded but file was not found at $destinationPath"
            }

            $managedFiles.Add($managedFileName)
            $downloadedCount++
            Write-LogEntry "SUCCESS - $managedFileName - $($ruleUri.AbsoluteUri)"
            Write-Host "[+] $managedFileName downloaded."
        } catch {
            $failedCount++
            Write-LogEntry "FAILED - $managedFileName - $($_.Exception.Message)"
            Write-Host "[!] $managedFileName failed - $($_.Exception.Message)"
        }
    }

    $currentManagedFiles = $managedFiles.ToArray()

    if (-not $SkipCleanup) {
        foreach ($staleFile in $previousManagedFiles | Where-Object { $_ -and ($_ -notin $currentManagedFiles) }) {
            $stalePath = Join-Path $targetPath $staleFile
            if (-not (Test-Path -LiteralPath $stalePath)) {
                continue
            }

            try {
                Remove-Item -LiteralPath $stalePath -Force -ErrorAction Stop
                Write-LogEntry "REMOVED - $staleFile"
                Write-Host "[-] Removed stale managed rule $staleFile"
            } catch {
                Write-LogEntry "WARN - Failed to remove stale rule $staleFile - $($_.Exception.Message)"
                Write-Host "[!] Failed to remove stale managed rule $staleFile - $($_.Exception.Message)"
            }
        }
    }

    @{
        catalogUrl = $CatalogUrl
        generatedAt = (Get-Date).ToString('o')
        files = $currentManagedFiles
    } | ConvertTo-Json -Depth 3 | Set-Content -Path $manifestPath -Encoding UTF8

    if (-not $SkipVeeamJobStart -and (Test-Path -LiteralPath $resolvedEnvPath)) {
        try {
            Update-VeeamConfiguredJob -Path $resolvedEnvPath -SourceDir $targetPath -ManagedFiles $currentManagedFiles -CreateJob:$CreateJob -CreateJobTargetHost $CreateJobTargetHost -CreateJobTargetDir $CreateJobTargetDir -CreateJobSourceHost $CreateJobSourceHost -CreateJobDescription $CreateJobDescription
        } catch {
            Write-LogEntry "WARN - Veeam job sync failed - $($_.Exception.Message)"
            Write-Host "[!] Veeam job sync failed - $($_.Exception.Message)"
        }
    }

    Write-LogEntry "SUMMARY - Downloaded $downloadedCount rules, failed $failedCount"
    Write-Host "`nDownloaded $downloadedCount rule(s) to $targetPath"
    Write-Host "Audit log written to $LogFile"
} catch {
    Write-Error $_.Exception.Message
    exit 1
}