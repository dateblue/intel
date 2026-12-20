# Local PowerShell 5.1. Run only in a new folder extracted from this package.
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
function Invoke-PreviewGit {
    & git @args
    if ($LASTEXITCODE -ne 0) { throw "Git failed. Stopping without retry." }
}
if (-not (Test-Path -LiteralPath '.github\workflows\rust-r2.yml') -or -not (Test-Path 'Cargo.lock')) { throw 'Wrong directory.' }
if ((Test-Path '.git') -or (Test-Path 'go.mod') -or (Test-Path 'config.json')) { throw 'Use a fresh directory, separate from sing-box.' }
$null = & cmd.exe /d /c "git rev-parse --is-inside-work-tree 2>nul"
if ($LASTEXITCODE -eq 0) { throw 'Do not nest the preview inside another Git worktree.' }
$origin = 'https://github.com/dateblue/intel.git'
$remoteBranch = Invoke-PreviewGit ls-remote --heads $origin refs/heads/sb-rust
if ($remoteBranch) { throw 'Remote sb-rust already exists. Refusing to overwrite it.' }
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
Invoke-PreviewGit init -b sb-rust
Invoke-PreviewGit remote add origin $origin
# Stage only the files listed in the original package, never local configs.
Invoke-PreviewGit add -- SOURCE-SHA256.txt
for ($offset=0; $offset -lt $pathList.Count; $offset+=50) {
    $end = [Math]::Min($offset+49, $pathList.Count-1)
    $chunk = $pathList[$offset..$end]
    Invoke-PreviewGit add -f -- @chunk
}
Invoke-PreviewGit commit -m 'SB Rust R2 preview from R5.2, isolated Rust builds'
Invoke-PreviewGit push --set-upstream origin HEAD:refs/heads/sb-rust
Write-Host 'https://github.com/dateblue/intel/actions?query=branch%3Asb-rust'
