# Windows PowerShell 5.1+. No administrator privileges or configuration changes.
[CmdletBinding()]
param(
    [string]$InterfaceAlias = 'WLAN',
    [ValidateRange(1024, 65535)][int]$Port = 7890,
    [switch]$CompareExit
)
$ErrorActionPreference = 'Stop'
$curl = (Get-Command 'curl.exe' -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$net = @(Get-NetIPConfiguration -InterfaceAlias $InterfaceAlias -ErrorAction Stop)
$gw = @($net | ForEach-Object { $_.IPv4DefaultGateway.NextHop } | Where-Object { $_ } | Select-Object -Unique)
if ($gw.Count -ne 1 -or $gw[0] -notmatch '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)' -or
    ([System.Net.IPAddress]::Parse($gw[0])).AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
    throw 'Select a Wi-Fi adapter with exactly one private IPv4 hotspot gateway using -InterfaceAlias.'
}
$gateway = $gw[0]
$addr = "$gateway" + ':' + $Port
$routes = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction Stop | Where-Object {
    $_.DestinationPrefix -in @('0.0.0.0/1','128.0.0.0/1') -or
    ($_.DestinationPrefix -eq '0.0.0.0/0' -and $_.InterfaceAlias -match 'sing-box|sb-rust|wintun')
})
if ($routes.Count -gt 0) {
    throw 'Another IPv4 tunnel or split default route is present. Pause the PC tunnel and retry on the phone hotspot.'
}
Write-Host "Adapter $InterfaceAlias    Gateway $addr"
Write-Host 'Use only on your own phone hotspot. Leave the phone VPN on. A direct test also accesses YouTube without an HTTP proxy.'
$methods = [ordered]@{
    DIRECT = @('--noproxy','www.youtube.com,api.ipify.org')
    HTTP = @('--noproxy','localhost','--proxy',"http://$addr")
    SOCKS5 = @('--noproxy','localhost','--proxy',"socks5h://$addr")
}
$common = @('--disable','--silent','--show-error','--ipv4','--connect-timeout','7','--max-time','15')
$exitByMethod = @{}
foreach ($method in $methods.Keys) {
    $options = $methods[$method]
    $format = "$method  CONNECT=%{http_connect}  HTTP=%{http_code}  TLS=%{time_appconnect}s  total=%{time_total}s"
    $summary = & $curl @common @options --output NUL --write-out $format 'https://www.youtube.com/generate_204'
    $rc = $LASTEXITCODE
    Write-Host "$summary  curl=$rc"
    if ($CompareExit) {
        # Optional. Only report equality, never display or persist public addresses.
        $raw = & $curl @common @options --fail --max-filesize 64 'https://api.ipify.org/'
        $value = $null
        if ($LASTEXITCODE -eq 0 -and [System.Net.IPAddress]::TryParse(([string]$raw).Trim(), [ref]$value)) {
            $exitByMethod[$method] = $value
        }
    }
}
if ($CompareExit) {
    foreach ($name in 'HTTP','SOCKS5') {
        $relation = 'UNKNOWN'
        if ($exitByMethod.ContainsKey('DIRECT') -and $exitByMethod.ContainsKey($name)) {
            $relation = if ($exitByMethod['DIRECT'].Equals($exitByMethod[$name])) { 'SAME' } else { 'DIFFERENT' }
        }
        Write-Host "EXIT DIRECT vs $name = $relation (ipify only, not proof of full tethering)"
    }
}
