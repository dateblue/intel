# Windows PowerShell 5.1. Use in the existing sb-rust worktree only.
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$env:GIT_PAGER = 'cat'
function Invoke-PreviewGit {
    & git --no-pager -c core.autocrlf=false @args
    if ($LASTEXITCODE -ne 0) { throw "Git failed. Stopping without retry." }
}
if (-not (Test-Path '.git') -or (Test-Path 'go.mod') -or -not (Test-Path '.github\workflows\rust-r2.yml')) {
    throw 'Extract the source into the existing sb-rust worktree and keep its .git directory.'
}
$branch = Invoke-PreviewGit branch --show-current
if ($branch -cne 'sb-rust') { throw 'Expected branch sb-rust.' }
$pushUrl = @(Invoke-PreviewGit remote get-url --push --all origin)
if ($pushUrl.Count -ne 1 -or $pushUrl[0] -notmatch '^(https://github\.com/|git@github\.com:|ssh://git@github\.com/)dateblue/intel(\.git)?/?$') {
    throw 'Expected origin dateblue/intel on GitHub.'
}
& git --no-pager diff --cached --quiet
if ($LASTEXITCODE -ne 0) { throw 'There are staged changes. Resolve them first.' }
if (-not (Test-Path -LiteralPath '.\SOURCE-SHA256.txt' -PathType Leaf)) { throw 'Missing integrity manifest.' }
$expected = Get-Content -LiteralPath '.\SOURCE-SHA256.txt' -Encoding UTF8
$pathList = @()
foreach ($line in $expected) {
    if ($line -notmatch '^([a-f0-9]{64})  (.+)$') { throw 'Invalid integrity manifest.' }
    $hash = $Matches[1]
    $item = $Matches[2]
    if ($item -match '(^/|(^|/)\.\.?(/|$)|:|\\|(^|/)\.git(/|$))') { throw 'Invalid path.' }
    if ($item -notmatch '^(\.cargo/|\.github/|android/|docs/|examples/|external/|scripts/|src/|tests/|vendor/|yacd/|\.gitignore$|\.gitattributes$|Cargo\.(toml|lock)$|Push-R2\.ps1$|LICENSE$|[A-Z_]+\.md$)') { throw 'Unexpected source path.' }
    if ((Get-FileHash -LiteralPath $item -Algorithm SHA256).Hash -ne $hash) { throw "Changed file $item. Push cancelled." }
    $pathList += $item
}
if ($pathList.Count -eq 0) { throw 'Empty manifest.' }
# Stage only the files listed in the original package, never local configs.
Invoke-PreviewGit add -- SOURCE-SHA256.txt
for ($offset=0; $offset -lt $pathList.Count; $offset+=50) {
    $end = [Math]::Min($offset+49, $pathList.Count-1)
    $chunk = $pathList[$offset..$end]
    Invoke-PreviewGit add -f -- @chunk
}
Invoke-PreviewGit diff --cached --check
Invoke-PreviewGit diff --cached --stat
& git --no-pager diff --cached --quiet
if ($LASTEXITCODE -eq 0) { throw 'The package is already committed.' }
if ($LASTEXITCODE -ne 1) { throw 'Unable to inspect Git index.' }
Invoke-PreviewGit commit -m 'sb-rust R2.6.2: fix Linux service replies, bound DNS and relay waits, trim TUN and HY2 overhead'
Invoke-PreviewGit push origin HEAD:refs/heads/sb-rust
Write-Host 'https://github.com/dateblue/intel/actions?query=branch%3Asb-rust'
