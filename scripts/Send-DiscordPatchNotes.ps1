<#
.SYNOPSIS
    Sends formatted Fosheptic release patch notes to a Discord channel via Webhook.
.DESCRIPTION
    Automatically extracts commits since the previous v* tag (unless -CustomNotes is provided),
    groups them into Yeni Ozellikler / Duzeltmeler / Diger Iyilestirmeler, and posts a sleek
    monochrome dark Discord Embed with direct download and SHA-256 verification links.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$WebhookUrl,

    [Parameter(Mandatory = $true)]
    [string]$VersionTag,

    [string]$RepoUrl = "https://github.com/casicxn/fosheptic",
    [string]$CustomNotes = "",
    [string]$Sha256Text = "",
    [string]$MentionRoleId = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$trimmedTag = $VersionTag.Trim()
if (-not $trimmedTag.StartsWith("v", [System.StringComparison]::OrdinalIgnoreCase)) {
    $trimmedTag = "v$trimmedTag"
}
$cleanVersion = $trimmedTag.TrimStart("v", "V")
$releasePageUrl = "$RepoUrl/releases/tag/$trimmedTag"
$setupDownloadUrl = "$RepoUrl/releases/download/$trimmedTag/Fosheptic-Setup-$cleanVersion.exe"
$shaUrl = "$RepoUrl/releases/download/$trimmedTag/SHA256SUMS.txt"

function Get-ChangelogSection {
    param([string]$TargetTag)

    $repoRoot = Split-Path -Parent $PSScriptRoot
    $changelogPath = Join-Path $repoRoot "CHANGELOG.md"
    if (-not (Test-Path $changelogPath)) { return $null }

    $lines = Get-Content -Path $changelogPath -Encoding UTF8
    $escapedTag = [regex]::Escape($TargetTag)
    $startIdx = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match "^\s*##\s*\[?$escapedTag\]?\b") {
            $startIdx = $i + 1
            break
        }
    }
    if ($startIdx -lt 0) { return $null }

    $sectionLines = New-Object System.Collections.Generic.List[string]
    for ($j = $startIdx; $j -lt $lines.Count; $j++) {
        if ($lines[$j] -match "^\s*##\s+") { break }
        $sectionLines.Add($lines[$j])
    }

    $text = ($sectionLines -join "`n").Trim()
    if ([string]::IsNullOrWhiteSpace($text)) { return $null }
    return $text
}

function Get-AutoChangelogLines {
    param([string]$TargetTag)

    $gitCmd = Get-Command git -ErrorAction SilentlyContinue
    if (-not $gitCmd) { return @() }

    $hasTargetTag = $false
    try {
        $null = & git rev-parse --verify "refs/tags/$TargetTag" 2>$null
        if ($LASTEXITCODE -eq 0) { $hasTargetTag = $true }
    } catch { }

    $rangeStart = ""
    try {
        if ($hasTargetTag) {
            $rangeStart = (& git describe --tags --abbrev=0 "$TargetTag^" 2>$null | Select-Object -First 1)
        } else {
            $rangeStart = (& git describe --tags --abbrev=0 2>$null | Select-Object -First 1)
        }
    } catch { }

    $rangeEnd = if ($hasTargetTag) { $TargetTag } else { "HEAD" }
    $logRange = if ([string]::IsNullOrWhiteSpace($rangeStart)) { $rangeEnd } else { "$rangeStart..$rangeEnd" }

    $lines = & git log $logRange --no-merges --pretty=format:"%s" 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $lines) { return @() }
    return @($lines | Where-Object {
        -not [string]::IsNullOrWhiteSpace($_) -and
        $_ -notmatch "^chore(\([^\)]+\))?:" -and
        $_ -notmatch "(?i)\bbump\s+ci\b"
    })
}

function Format-PatchNotesBody {
    param([string]$NotesOverride, [string]$Tag)

    if (-not [string]::IsNullOrWhiteSpace($NotesOverride)) {
        return $NotesOverride.Trim()
    }

    $changelogSection = Get-ChangelogSection -TargetTag $Tag
    if (-not [string]::IsNullOrWhiteSpace($changelogSection)) {
        return $changelogSection
    }

    $commits = Get-AutoChangelogLines -TargetTag $Tag
    if ($commits.Count -eq 0) {
        return "• Released with stability, performance, and security improvements."
    }

    $features = New-Object System.Collections.Generic.List[string]
    $fixes = New-Object System.Collections.Generic.List[string]
    $others = New-Object System.Collections.Generic.List[string]

    foreach ($msg in $commits) {
        $clean = $msg.Trim()
        if ($clean -match "^feat(\([^\)]+\))?:\s*(.+)$") {
            $features.Add("• $($Matches[2].Trim())")
        } elseif ($clean -match "^fix(\([^\)]+\))?:\s*(.+)$") {
            $fixes.Add("• $($Matches[2].Trim())")
        } else {
            $stripped = ($clean -replace "^[a-zA-Z]+(\([^\)]+\))?:\s*", "").Trim()
            $others.Add("• $stripped")
        }
    }

    $sb = New-Object System.Text.StringBuilder
    if ($features.Count -gt 0) {
        [void]$sb.AppendLine("**What's New**")
        foreach ($f in ($features | Select-Object -First 12)) { [void]$sb.AppendLine($f) }
        [void]$sb.AppendLine()
    }
    if ($fixes.Count -gt 0) {
        [void]$sb.AppendLine("**Bug Fixes**")
        foreach ($x in ($fixes | Select-Object -First 12)) { [void]$sb.AppendLine($x) }
        [void]$sb.AppendLine()
    }
    if ($others.Count -gt 0) {
        [void]$sb.AppendLine("**Other Improvements**")
        foreach ($o in ($others | Select-Object -First 8)) { [void]$sb.AppendLine($o) }
    }

    return $sb.ToString().Trim()
}

$bodyText = Format-PatchNotesBody -NotesOverride $CustomNotes -Tag $trimmedTag
if ($bodyText.Length -gt 3800) {
    $bodyText = $bodyText.Substring(0, 3790) + "`n..."
}

$fields = @(
    @{
        name   = "Download & Install"
        value  = "[Fosheptic-Setup-$cleanVersion.exe]($setupDownloadUrl)`n[Release Page]($releasePageUrl) · [SHA256SUMS.txt]($shaUrl)"
        inline = $false
    }
)

if (-not [string]::IsNullOrWhiteSpace($Sha256Text)) {
    $shaLine = ($Sha256Text -split "`r?`n" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -First 1).Trim()
    if (-not [string]::IsNullOrWhiteSpace($shaLine)) {
        $fields += @{
            name   = "SHA-256 Verification"
            value  = "``````$shaLine``````"
            inline = $false
        }
    }
}

$contentPrefix = ""
if (-not [string]::IsNullOrWhiteSpace($MentionRoleId)) {
    $cleanRole = $MentionRoleId.Trim()
    if ($cleanRole -match "^\d+$") {
        $contentPrefix = "<@&$cleanRole>"
    }
}

$payload = @{
    username = "Fosheptic Releases"
    content  = $contentPrefix
    embeds   = @(
        @{
            title       = "FOSHEPTIC $trimmedTag Released"
            url         = $releasePageUrl
            description = $bodyText
            color       = 0x18181B
            thumbnail   = @{
                url = "https://fosheptic.xyz/og-image.jpg"
            }
            fields      = $fields
        }
    )
}

$jsonPayload = $payload | ConvertTo-Json -Depth 8
$utf8Bytes = [System.Text.Encoding]::UTF8.GetBytes($jsonPayload)

Invoke-RestMethod -Uri $WebhookUrl -Method Post -ContentType "application/json; charset=utf-8" -Body $utf8Bytes | Out-Null
Write-Host "Discord patch notes sent successfully for $trimmedTag." -ForegroundColor Green
