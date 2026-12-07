# End-to-end check of the Spanish messages in real Windows consoles. Each case runs in a new console window
# (minimized) set to a code page with chcp; that console then reads its own screen buffer back into a file, so
# the check sees what a person sees, not what a pipe receives.
#
# Usage: powershell -ExecutionPolicy Bypass -File windows-console-e2e.ps1 <jar> <empty work dir> [code pages]
# Needs Windows, Java 21 and Git for Windows. It opens one window per case; nothing is typed or clicked.
# The code pages default to 850 and 1252 (the input code page of a Spanish or Western Windows) and 65001.
#
# Kept ASCII-only: Windows PowerShell 5.1 reads a script without a BOM in the ANSI code page.
param(
    [Parameter(Mandatory = $true)][string]$Jar,
    [Parameter(Mandatory = $true)][string]$Work,
    [string[]]$Pages = @('850', '1252', '65001')
)
$ErrorActionPreference = 'Stop'
$Jar = (Resolve-Path $Jar).Path
if (Test-Path $Work) { Remove-Item -Recurse -Force $Work }
New-Item -ItemType Directory -Path $Work | Out-Null
$Work = (Resolve-Path $Work).Path
$repo = Join-Path $Work 'repo'
New-Item -ItemType Directory -Path $repo | Out-Null

# The screen reader each console runs at the end.
$dump = Join-Path $Work 'dump.ps1'
@'
param([string]$Out)
$raw = $Host.UI.RawUI
$rect = New-Object System.Management.Automation.Host.Rectangle 0, 0, ($raw.BufferSize.Width - 1), $raw.CursorPosition.Y
$buf = $raw.GetBufferContents($rect)
$lines = New-Object System.Collections.Generic.List[string]
for ($y = 0; $y -le $buf.GetUpperBound(0); $y++) {
    $sb = New-Object System.Text.StringBuilder
    for ($x = 0; $x -le $buf.GetUpperBound(1); $x++) { $cell = $buf.GetValue($y, $x); [void]$sb.Append($cell.Character) }
    $lines.Add($sb.ToString().TrimEnd())
}
[System.IO.File]::WriteAllLines($Out, $lines, (New-Object System.Text.UTF8Encoding $false))
'@ | Set-Content -Path $dump -Encoding ASCII

# A repository with the tool's own hook in Spanish and a fake key staged (assembled so no whole token is committed).
Push-Location $repo
try {
    git init -q . ; git config user.name e2e ; git config user.email e2e@example.invalid ; git config commit.gpgsign false
    git commit -q --allow-empty -m init
    & java -jar $Jar --install-hook --lang es | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "--install-hook failed" }
    [System.IO.File]::WriteAllText((Join-Path $repo '.env'), "K=AKIA" + "Q7LM2XV9RT4KP8WZ`n")
    git add .env
} finally { Pop-Location }

# What each case must show, built from character codes.
$explained = 'Qu' + [char]0xE9 + ' hacer'                       # the --explain heading
$stopped = 'Todav' + [char]0xED + 'a no est' + [char]0xE1     # the hook's message

$bash = Join-Path ${env:ProgramFiles} 'Git\bin\bash.exe'
$explain = "--explain AWS_ACCESS_KEY --lang es"
$cases = [ordered]@{
    'cmd: --explain'                   = @("java -jar `"$Jar`" $explain", $explained)
    'PowerShell: --explain'            = @("powershell -NoProfile -Command `"java -jar '$Jar' $explain`"", $explained)
    'cmd: git commit, the hook'        = @("cd /d `"$repo`" && git commit -q -m key", $stopped)
    'PowerShell: git commit, the hook' = @("powershell -NoProfile -Command `"Set-Location '$repo'; git commit -q -m key`"", $stopped)
    'cmd: a git alias'                 = @("cd /d `"$repo`" && git -c alias.ex=`"!java -jar '$Jar' $explain`" ex", $explained)
    'PowerShell: captured, UTF-8 set'  = @("powershell -NoProfile -Command `"[Console]::OutputEncoding = [Text.Encoding]::UTF8; `$o = java -jar '$Jar' $explain; `$o -join [char]10`"", $explained)
}
if (Test-Path $bash) { $cases['Git Bash in a console: --explain'] = @("`"$bash`" -c `"java -jar '$Jar' $explain`"", $explained) }
# Known gap, reported and not failed: PowerShell decodes a captured pipe with the console code page.
$gap = @("powershell -NoProfile -Command `"`$o = java -jar '$Jar' $explain; `$o -join [char]10`"", $explained)

function Show-Case([string]$command, [string]$out) {
    Remove-Item $out -ErrorAction SilentlyContinue
    Start-Process cmd.exe -ArgumentList '/c', "$command & powershell -NoProfile -ExecutionPolicy Bypass -File `"$dump`" `"$out`"" -WindowStyle Minimized -Wait
    if (Test-Path $out) { [System.IO.File]::ReadAllText($out) } else { '' }
}

$passed = 0; $failed = 0; $n = 0
foreach ($cp in $Pages) {
    foreach ($name in $cases.Keys) {
        $n++
        $text = Show-Case "chcp $cp >nul & $($cases[$name][0])" (Join-Path $Work "case$n.txt")
        if ($text.Contains($cases[$name][1])) { "windows-console-e2e: ok: $name (code page $cp)"; $passed++ }
        else {
            "windows-console-e2e: FAIL: $name (code page $cp)"; $failed++
            $text -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 8 | ForEach-Object { "    $_" }
        }
    }
    $n++
    $text = Show-Case "chcp $cp >nul & $($gap[0])" (Join-Path $Work "case$n.txt")
    $state = if ($text.Contains($gap[1])) { 'intact' } else { 'mangled' }
    "windows-console-e2e: known gap: PowerShell capture without UTF-8 set (code page $cp): $state"
}
"windows-console-e2e: $passed passed, $failed failed"
if ($failed -gt 0) { exit 1 }
