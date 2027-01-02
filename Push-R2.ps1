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
# Only accept known package files, including R2.8.0 through R2.8.2-any2 (LF/CRLF).
# Check every path first, including legacy TUN source from R2.7.4.
$retired = @{
    'docs/R2.8.0-cdn-loopback.csv' = @('4ee39a7ba12bf1f4670894a95498f02b4d3f08a2d910d0c785ed6c918cc6773f', 'ba7d56d1bf8c6273e0cf81dbffc10553656fc1eea0f21b2393adcbe074de92bb')
    'docs/R2.8.0.md' = @('11da0556ecdddfa57bed0e6affa6a353962276d644c4c966d762617fe9feff8d', '91dd8382d14689815bbbe70df9c87d09819c287e0b5f4ee3bf5807ef6086f345', 'd39352ad4b4dbdd219f472c39a928c6c731ba00f69f9a091778dd4f634f18844', 'd6b17ae66fd7d8d2ba47d473014ed7e7c534103c6436946794d04be8bb5b1419')
    'docs/R2.8.1-cdn-loopback.csv' = @('057e0a2051d81cf57f07c1b674eda8d3571378e9c26cd599205c9b4c2bef9645', '40d835ff3dad6ef32799694c4e71091208f37be9cbc325412fb567ef43a6c8be')
    'docs/R2.8.1-cdn-peak.csv' = @('07e7da250d64ac8450a2f88ea52df83780dc6e4e0a575f97c31e8f1be7736d8d', '55f58fa634a689d5fdb4215d18ff639195487232d402255563d121c5c91e0204')
    'docs/R2.8.1-fix1-media.csv' = @('8b4342509836a1b4a02a7f2b32948b7009e9097c191d8602017549465fa521a1', 'c15763f97d2d9b82257b43e6719e99e3109d1d1e685a4ef64f70c87a2e33eb03')
    'docs/R2.8.1-fix1.md' = @('205bf5ba9f9921711e81947a0ac915676341e288b9baa60507172788bc201168', '38b6ab8380bce2ed2c1c4ea3e6f43d3822ef4ee9f6f60127f2ad077e702e24f0', '39a29f260022c93109bfecf9151e5f9c8ee43963ecc9662d56562514a983df15', 'b8d03c7e53c8cec039971d7ab707069bb34ff34444ac2f4dc910337cb6b4f063')
    'docs/R2.8.1.md' = @('170850486bc4eb490de876b67aaa57f506ce5117ddc07e17ee2f564af96cdd3d', '2c705337af239750689b3dcccf2a909bd1271f35d8aa1093450ce02ddf9a687c', '8f474559ad02c8f916223b8f3e0ecb9dc77f2a5b74373f0f71c8099d5da8f1b5', 'dd56c63f704fe3cf8e4138a3b80f40f02cc466d7b2850ddfba75e4dd7b156bc1')
    'docs/R2.8.2-media.csv' = @('55a7795bcfea616983a29c6670dcdf9353e8359b831b9492a24cb6c2efcc92b5', '9a83a590a36d615d25dff298e53cec62cc0a1a4291fb101281845c10d1f150e3')
    'docs/R2.8.2-throughput.csv' = @('1ce2d0eebf040c0a0448fbf0b24d2a89505ed1b5c92ce784a61a8921e654e448', '353e56aa3bc9ce4dad1b92220ba7fd17d0ec556a9616bb1f422f70e1b1a834a0')
    'docs/R2.8.2.md' = @('329a348b82b6e05ad2c820fa5201d8c88ddb92e6d164af6ba6444886ae20a377', '459aea8fcfab2d975afff6c6ae25f959717e69536d75a852ead789fffda8e19b', '521af231a57646f4b7584cd9321e283d569802f3d475f77364b69515d2649e06', 'b4b49c204dfab9e2b6e1f122e4f16c11344927a5257a148b876386027d249500')
    'scripts/cdn_media.py' = @('105d6bfce124f6f2dd9a5ae760a5a7653efd5c35f27f537bee2d17d4b4e4f019', '7a42684b9f4b454b0ac3262494d9a07482b8d68c567ea9916456ea3801cd6e35', '8e34818095141971f3ebcf0ef817a99367922985a915fc8ef0a037b5521ad039', '9b22f8476a3c2352e4a0a0fd732d8b8372db78da2d2910cd59da600300aa622d')
    'scripts/cdn_pair.py' = @('1e1ee78981ce44731998e668128f7f227dc42af915781c3c24672f66d2af76ff', '55423d2d0364ee34e885420746fb06d9ee787aadbbfd41f9e7f0bbd0c85a5f5a', 'a48a4ace62bf7d9990e4dd35ff43d7451554b85d61a0764560e34406a9fecd56', 'd29659af6663547990faff8431c676914afda1c490e70d3bdbffbb369f9c6a10')
    'scripts/cdn_peak.py' = @('1c996a321d449392dcfd43ccdda85a4847cb8c47562e394adf00aacec51fba67', '2adde751d4de05c9e5e96106feebb7f64780a21b908081c2305a80ecaf33eeb4', '59df1f24ee0929b6fcd632c63210ae065b8f751b387401723d38f74e5b80851b', '5b58971935e7052f6a0114a4a8853167a4906a15961e2a14658dd5cfe9dd110f', 'ae0cceb1b4575197be3f3c98d6d0598346cc002009f184b61fd2af7c1182d0f4', 'd48d8e835024257f4b958e3b5f539aca34fd358cc822707a33fc315b98420007')
    'scripts/cdn_stripe.py' = @('0316baf01f61077ccba31ce7d926b877b8283ca449e65ababd5db0d89b574104', '0960f47414d1354ef9f30df2c72c517aefbe0a72c335ff5a91f354979e5f614d', '38893dfa310f6d622968add59a2e1be16bbe055542bba5c382bf554a2d9bf4af', '71515228d6879acb4cd90a836c37337226bdf94e990ce6561d81fdcdeb81289f', '969602e739d4e273b0fa475af56809329a9553a6e4b82b56435aa9aea7a40d6f', 'ab41d4eb9c0e3f589498949e671677c2d87a143da80bed171817fe60c5c6c27e', 'bf875e54f9558a060134ca4fca6805f4901b95b1724da9f8392fb74030978da3', 'c3ce0b31cfac5ea7266a985fd63e60c3b9d6fad676c3a1e566ad326fdc003225', 'd0089be9471d67bdfca25be102aef72fec83ff019d6d148f8c9979700812301c', 'e5b2fc5302d9ebe3f32b07ba7ec3646d1e62624060885ffb9ea30ddc1fa85e7f')
    'vendor/clash-lib/src/proxy/vless/cdn/multi.rs' = @('032e5f9cebceec636dc943f048519051d53b2c0429ccee4bb707647d66c72828', '1425d85394157bcdb48f76e762e5a5268718888f6e03fb43ee3ec297c9bcb1d5', '23fb59f49ef97af0c3d4da60efd9366f9855251038b10446db7b294f72fb9d23', '2d39163a0d7c696da87e1d07de22533d7cab00927c2dcc69c049fad854bcac25', '3186401c6fa08472f31b04d3d629d9310f693589b03e61c89332ea94620b3c25', '5d74763fd1b62323ae16c536a2416328136a11fa06b2cb942172b13624aa6f75', '876dbe8dd9e2f071491df2b429afbf41c4c8efb509c0584ca432d2b2a877b4e8', '9dd980a5d8e72729b897e347ca4e7562409c10f3b15cb9344bdb2431d134666f', 'c3a9df9fd81522420d02480bc9a6b282dd8feab0f631093a688377513f5442a0', 'e2c37ed38e2376570fd257c6a731e1b8714284e5169a296e2d3311615d518d5f')
    'vendor/sb-cdn/src/stripe.rs' = @('0dd1feead69e3527fd46581ca606a29d8ae02fcaa318eb145e0b08c4aba53495', '2e666b8fe8f257ac38a001b0a9f9ed24920f6d96ba5180ec5194cae2a93c7640', '59f4e889f7612752a3eb561fee285f04b38c3304bbc52816f3b83f4f452984d8', '926744a59a3a3a068c4f2157874adf3cd687daf6c14c426128d1f064768c44d1', '932d57e46ce923e4c05ce9e68487a717cf31eba263dcb283fd13f7abf635375c', 'aa796374520022fa5c3e108ea57b9b067193fab57f5bb2fea9395701dba84a4e', 'ea9bb1715263c5d283b66bd611c304f534d82c8b913b98de455c3fa28bccbfb3', 'f8cfd19481591201309baf04d06f4a230c7100ca0ec4a9f877d65afbdfbeeff8')
    'vendor/sb-cdn/src/stripe/edges.rs' = @('2116d61be5774dfb2557c29349f3492665fc4b3f570bab1f356c909459d7e582', '54f596d7097406b67bf470763ce4a2919a989a0c39628fccb0b4b380d6b9e9b4', '701b55de76c9d6d75c6e217c8864eb0fd5d677282c6c20a65347d6b29c5761a8', '8f5336b2016096665a55598c0acf08e5fb3462ae6f854c46465d13288a8c2d5e', 'ec4d9e8e07e942dd26faed7faa7ddd7b91259b8a7d318c15d83838927aae79a7', 'f8b64b3e113e17998748652954b1f8d61e85c184dbfa417489e8820ec20a389f')
    'vendor/sb-cdn/src/stripe/metrics.rs' = @('39afdabcacce0553559e211c086adc4fb274c39940c8bfe26b2a6667ba27feb7', '41a5751546dfee7319a551f3e4b2a0cff60e584effb2dc250cd6826cd6cba0ad', '5037ad0f9bf108f0d94a407dc3d13078dbd51d38a839fa489bdb072d45d50428', '61b45c2e5d0e32faf7917be4391173e1392e763aabc03003fc9b59aa7f5be393', 'e83352376451754b3db7cf200eac723606cecf282e57bfbc6d3fb4e0cf251a9a', 'f660fd7d6c67484aa1c3ad6e3da7517be00b04a9d36a8126c539d79db196fc1c')
    'vendor/sb-cdn/src/stripe/schedule.rs' = @('032fa1422765b88a098f02612eaebff47be30b269032bb7540103c5b91a00f3c', '0d122b8ccd15a1bc3bda8330f2fe3492ba31e5ac9e806cc1aa2e5f259fd383ec', '102cd07d47a502720f02ee4189e4bfa63d9d4859c16a8c008a78d8ce1d7d5376', '2afd32beb2e98b928902a6f509aa3dcd98fa0bc02d8a6738290ac644f1089022', '4b67a0923603e3e4e269bccfda7d69c26793faec1ab413bf482753dc4a79ac12', '7b76310b4f1c3143444237125db5b759765ed4a1a96107ca88c76b997dee2600', 'a57dc5b1bf600ffe14c9115b494a0af497022c9118d2f99e9f7260e0aa587a8e', 'b7a1e7964345121c5603e77c72e794b0842a5e5b9684294c95e724c391db9fab')
    'vendor/sb-cdn/src/stripe/wire.rs' = @('1abb0881573223c85cef45230b766d8e025e1a80c9b4b5cc519be88f2bacc831', '54e27e4c299b1878368d9bd14cc28d9fef137f343e216f83c526ec7429ad70a7', '60155f0677ccb799e3b25c877882b718d855cf45e52925efc962bf3d46f2b51a', 'b8acd531a9fab426a18fcf069de7e6c5a864d97145b8949d0e6e857f4a1f32bb', 'dfcd2d9711bfb4022519cfce854e35ae27848e073cd953c8da8a1e1070302cd5', 'fbc6fbc1aede3a2d89a679e146dc8c44e67bc0073fc1d4bd0d7ea11c26b226e1')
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
Invoke-PreviewGit commit -m 'sb-rust R2.8.4 - single-IP CDN duplex, realtime delivery and staged Yacd probes'
Invoke-PreviewGit push origin HEAD:refs/heads/sb-rust
Write-Host 'https://github.com/dateblue/intel/actions?query=branch%3Asb-rust'
