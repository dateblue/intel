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
# Overlaying a ZIP cannot remove retired files from the worktree or Git.
# Accept stock bytes (LF/CRLF) from R2.7.5 fix1 and both R2.7.6 archives.
# Check every path first, including legacy TUN source from R2.7.4.
$retired = @{
    'docs/R2.7.0-loopback.csv' = @('8b508d0095cea8872da3bde60332c1d99534a9a486697e92ef2d86ad1622300a', 'aabf2a472132b03b97b60559fe358c1e2ec7cc180812a5b83c05c5cf8c4ee16f')
    'docs/R2.7.0.md' = @('24c303d03034d923670eb0ee2f58b7d692c132248ca175c956346a2e093d5c4e', 'a3336c825ad8a636cca35da5c792921923c641367739aa708ef94fb8bee3a529')
    'docs/R2.7.1.md' = @('7f1fc2b1876e7d0c7132ffc69856a8754e1db8d96e846aaaddeea0e213ab4379', '8eaa5e68662fde78a9389094a7290d23b54635228cb2a609707b9fd3f0ef79b9')
    'docs/R2.7.2.md' = @('7a550d961610fcbfcef95b532d3afce48f32d5ebaff3640b2ad063a2978a25bb', 'a0d3a3028225c0dc8123a064ee8866ab4b10267269b0974207cf0223f8921896')
    'docs/R2.7.3.md' = @('766bc14b7522645550c377ab5840d696d64e5ed7d11616ab2649ab6650e872ff', 'df11e48ebc1339b846027d0609fc34fcdcf47c9ece739c58eb71a2ef5e049dfd')
    'docs/R2.7.4.md' = @('b8094a4395358d219b3b9e87ef60e99bfd19bf732fb111bae25623f1b2776290', 'bf264fb3c23f392a32073c0d5bc90a7e446634774658e17424d2001ff5b70a42')
    'docs/R2.7.6.md' = @('1d9d3d9a852c3e159ab283b80f3dc74c43b8f288fb86e5b8fdfe01d66170e222', '26fcd33665b53a0b334fe2ef850a0f3e6353d404126fdbcc694bcdf1e03c4268', '3cc0a20dad2866f1b75b6b8e0e63f3f66722889a0f6603eddafb52b6cf912998', 'ca99a544a4220e30467465f273859aedd1649f6019abd70a4e6ee424ec4fd409')
    'examples/auto-client.json' = @('429a1728f4b647f5a6122d6ef9dc83441668de6aed6f8aa96d3cd7abe45b3443', '45434d2ce6bde223315adf24e3993e1fc263989dce2919a9a8922bfbcc16a664')
    'examples/auto-server.json' = @('1726006f3c1f27086c7bc58c7e0e373b49ded50d8ed4e5643ac01da16f5cc771', '2cc8be804e84e531415031b746d13d7105f25eba31707a8645da000d331518f6')
    'examples/fec-client.json' = @('52070b7dece7a3c90446797db1468a85e08033fa02dadf752e72deb093ad419e', 'bcd36d95d76b94f0d1b902132bb8e5ad4073c617b8ec237bf7df730cb48f3bc4')
    'examples/fec-server.json' = @('9a5716fbc8c2b86635aa85796eb0cdbabb9dc2b1950720e88af893881383c5c1', 'b2f0221d163ab76e25b683aad895223130a4bfb1c82b78277c474faecf52d9ad')
    'scripts/auto_compare.py' = @('236b4d42f114cba79397468dc4e8289a51739f713e504dcb283992ccdebf6af0', '78145e6dfb48d1cb63ede1011abebacc422833586fbd00d96a40037acd1de81e')
    'scripts/auto_loopback.py' = @('58c7e8429a6bd9b83ad01f2e904b39b845b6d083616dc68d2f03b00e1b53cead', '7531974529e1464e0fbd562d44b20e48e41508ba3ae2c4409e53d60fd5555a2c')
    'scripts/cc_loopback.py' = @('0deff45a30981d573afb9341995ed15b70a6819291009bf928c369f80523e4f4', '221c973172d3c5bd709f8e078041011a4e5d60ce05638430e99e1028a29ce10d', '23c2fd0f414a8dbe123dbca96877b8a3ce935ddee3639619de56eff32ebcb7c2', '4efe9e996ea66ade5dcf801f4f433cc35ed3b91c9934b0878d2bde263e1749a7')
    'scripts/check_fec_pair.py' = @('3847b30fb70becbb4a47394bcb5091a316dc87bcef6efe0a7b3bfa48b00b50a0', 'f90397d0c0f926853c88600e248192d77c5c9b7c10aeb2e9692a4952659efd2c')
    'scripts/direction_loopback.py' = @('8732988daad0dba7b8488ef1a4b37354b0465ace3e8d233492644518c7f228eb', 'b827a7b0d688993c42bdae384e06ffcb99cec9623ca9775359bdb14aa039e262')
    'scripts/elastic_loopback.py' = @('502fe222fbf3c9de9dded726a04586407da372438fca973978bd573565a7f964', '5c3b2803b4c0a127fa17679cdbe6ea686697fb012a76184d447062769e38131e')
    'scripts/fec_loopback.py' = @('5a6ca7cb4b46695c0234480270ef49972b7714a78fc822842466a182c1f2285e', 'da232b0a173bf6bad0fbc64fe342da6e99fa92c5d5a201f269396514c5402b31')
    'scripts/repair_compare.py' = @('8b193d2e5d1305ffd1b429b8401626694fefc938c716909374827bf6ca05c6ae', 'ab3634fdfccfde483da81ea0470d0495c92cfb446723ddcdd9393f221619050d')
    'scripts/repair_loopback.py' = @('1438e03fa362ef9463ecc965972d081278512d6cb5c9930786cc20d6a453ff3f', 'e19dc8291fdffda74663911e529152fa499720416a18d1fabe7339a01f4a9cef')
    'scripts/standby_loopback.py' = @('0de3da8c7a940fe2ff35155b6d5092bb665a944718b0ca9a0fba83fde2004ef4', '15adbb977e54be155ed9c4234bf09d1ea643afbb053b1bd164f7a9bd4f07159f')
    'src/fec_group.rs' = @('16aa126b2910e0e55e17772d782556969778ab744a300d2ec0fcefb3a5217fe7', '5f4c55ade4246e8f12afeeaae5f6e1f7cd2a6496e606d797e7ff648a39237f62', 'c0f0728929a7585502a2050c5e7f9bcf5da8f019a45f0ec9475dd77f37369ccf', 'f0fb1cfa1f878c1614ee36a2224a977e0eeaea22246cf4d704c419b9ff951c47')
    'vendor/clash-lib/src/proxy/vless/fec.rs' = @('44f26f03c0959ed8d310856dac038d7120c01f25a23c1279fddfd44b78403c7a', 'd8496e07e82f699d928d7bd23396b07796d53b4e0159fbc32bbc0f0d5c691bf5')
    'vendor/sb-h2/src/fec.rs' = @('4c0c8d3ce38f813f768baca433cc8991152d7e519a31a379e532ff94a279b448', '63719699e4ce9d84f5710d0727a2212259ef93f43b9ea6decf5a60039d14a231', '8d3903cb1a96a215b6ac90a7e9a3dbf925e3a3fccf7063e3b5f6a1dcde97fbea', 'e059c3911a78348e771d0acd8e6c032a6cf1c2ec87e16c4781b45740a201471c')
    'vendor/sb-h2/src/fec/adaptive.rs' = @('0815e68ed55ce1916ad4b8ef1149c8a7c5b96312f57fd35ac2fb3209fc5b1fa5', '327559e711f819cba129158adc8055f991b46c186d0e19163317222ab4d7d7d5', 'bedfce78fc2c8e57c737dc33a026d715a3ba7c104680cb3a4f082ae2aef417dd', 'f3a82dec95d1cbedd252774d023cf63b8fdf157b512fd5f8ede95f6ab59d97ca')
    'vendor/sb-h2/src/fec/budget.rs' = @('01d47c4ad625fcc57d18bae7ab42b4f4cb61a00e017951659c39a33bd524be86', '6905792792a7c02bf1278469cdcf63e9d16334c566f8f5bfe079dbbf0696f61e', 'be261e2febaf8df4047d6fd1756bea30dc1e4b80c8106379ad9ebc8ad393e427', 'cabd857ba846d753ef326208a77c4d5f7a21de05459d40321a889844a7f69cf2')
    'vendor/sb-h2/src/fec/elastic.rs' = @('3c21a2406c11ab7ac3cf276a11079e6845177db8cb0fb3e46e0f92b0d06043fb', '9447e75028a59a5b3cf33e71ca0d23495a9063405ef29cdf30b1f5ce34b10b5e')
    'vendor/sb-h2/src/fec/repair.rs' = @('3159a3622635a5722666d815d543207f8657477952bf2b9a0b2bfc325b6c1559', '53979eda8a38a99ed5573a672319b1976f6b6a3d461b5414e35325cfcee1c302', '9cdd6bf08ef90d4e6170eb0a651574f240227623d23f154e303172b6f60d3fd5', 'cb562650c49913db6f7512b35666781b093f4b759cca35a15e07aa681f4c8685')
    'vendor/sb-h2/src/fec/stats.rs' = @('114ce2fa885ef5ad8d62ff58045b21bd5c2dcbcb6d5e6d6acf0ea7cc524ec1b7', '2aa1b27e4f5606c0546ca9b48c4b8cc53d3d9f25fa3e1525534449d759e70075', '2b85132666cb3b9fd34a2d01a0569c17b40d8399d649bb209a6738cb910a6401', 'b8f7405688f7d23b47a00f1a115a8ed7a45b5797566b955a4b753d9b23f89448')
    'vendor/sb-h2/src/fec/timing.rs' = @('a2b370d1fdf31527e9b46211ebc89a9f3fd97712f523340ec57e06f54059a45e', 'f3bff4c895447ab85197504726a5189ed0a26f8487b9eb9ad565179bc6e3cf05')
    'vendor/smoltcp/src/socket/tcp/congestion/cubic.rs' = @('048778a2b6196d3d2ba43cf07fce2ae58cdd438d9cb4577ff07b306170f9bfb3', 'b6fce9f99cc123fcb10c72fba19918df6735ed432184abaaa091146829880ffe')
}
function Assert-StockFile([string]$Item) {
    $partial = $PSScriptRoot
    foreach ($part in $Item.Split('/')) {
        $partial = Join-Path $partial $part
        if (-not (Test-Path -LiteralPath $partial)) { return }
        if ((Get-Item -LiteralPath $partial -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Refusing linked path $partial."
        }
    }
    if (-not (Test-Path -LiteralPath $Item -PathType Leaf) -or
        $retired[$Item] -notcontains (Get-FileHash -LiteralPath $Item -Algorithm SHA256).Hash) {
        throw "Local changes in $Item. Kept the file and stopped."
    }
}
foreach ($oldFile in $retired.Keys) {
    if ($pathList -contains $oldFile) { throw "Unexpected retired source: $oldFile" }
    Assert-StockFile $oldFile
}
foreach ($oldFile in $retired.Keys) {
    if (Test-Path -LiteralPath $oldFile -PathType Leaf) {
        Assert-StockFile $oldFile
        Remove-Item -LiteralPath $oldFile
    }
    if (@(Invoke-PreviewGit ls-files '--' $oldFile).Count -gt 0) {
        Invoke-PreviewGit add -u '--' $oldFile
    }
}
# Stage the manifest and only files with matching package hashes.
Invoke-PreviewGit add '--' SOURCE-SHA256.txt
for ($offset=0; $offset -lt $pathList.Count; $offset+=50) {
    $end = [Math]::Min($offset+49, $pathList.Count-1)
    $chunk = $pathList[$offset..$end]
    Invoke-PreviewGit add -f '--' @chunk
}
Invoke-PreviewGit diff --cached --check
Invoke-PreviewGit diff --cached --stat
& git --no-pager diff --cached --quiet
if ($LASTEXITCODE -eq 0) { throw 'The package is already committed.' }
if ($LASTEXITCODE -ne 1) { throw 'Unable to inspect Git index.' }
Invoke-PreviewGit commit -m 'sb-rust R2.7.8 - directional delivery feedback, adaptive direct and CDN XMUX, warm opens and fair scheduling'
Invoke-PreviewGit push origin HEAD:refs/heads/sb-rust
Write-Host 'https://github.com/dateblue/intel/actions?query=branch%3Asb-rust'
