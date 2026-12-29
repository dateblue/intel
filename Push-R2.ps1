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
# A ZIP overlay cannot delete the early 2.7.4 TUN controller. Remove only
# a byte-identical stock copy (LF or CRLF). Leave edited files untouched.
$retired = 'vendor/smoltcp/src/socket/tcp/congestion/cubic.rs'
if (Test-Path -LiteralPath $retired) {
    $known = @(
        '048778a2b6196d3d2ba43cf07fce2ae58cdd438d9cb4577ff07b306170f9bfb3',
        'b6fce9f99cc123fcb10c72fba19918df6735ed432184abaaa091146829880ffe'
    )
    if ($known -notcontains (Get-FileHash -LiteralPath $retired -Algorithm SHA256).Hash) {
        throw "Local edits detected in $retired. Kept the file and stopped before staging."
    }
    Remove-Item -LiteralPath $retired
}
if (@(Invoke-PreviewGit ls-files -- $retired).Count -gt 0) {
    Invoke-PreviewGit add -u -- $retired
}
# Stage only the verified package and the single retired source.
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
Invoke-PreviewGit commit -m 'sb-rust R2.7.5 - primary-first XMUX, adaptive FEC standby, TUN pacing, uplink selection and Yacd entry'
Invoke-PreviewGit push origin HEAD:refs/heads/sb-rust
Write-Host 'https://github.com/dateblue/intel/actions?query=branch%3Asb-rust'
