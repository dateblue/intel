# Windows PowerShell 5.1. Read-only checks. No profiles, keys, IP logs or system changes.
[CmdletBinding()]
param(
    [ValidateRange(1,65535)][int]$PanelPort = 9090,
    [ipaddress]$TunAddress = '172.18.0.1',
    [ipaddress]$TunDns = '172.18.0.2',
    [string]$TunAlias = 'sing-box',
    [switch]$Stopped,
    [switch]$Offline
)
$ErrorActionPreference = 'Stop'
$names = @('www.baidu.com','www.google.com')
$proc = @(Get-Process -Name 'sb-rust' -ErrorAction SilentlyContinue)
$tun = @(Get-NetIPAddress -IPAddress ($TunAddress.ToString()) -ErrorAction SilentlyContinue)
Write-Output ('sb-rust processes: {0}    interfaces with expected TUN address: {1}' -f $proc.Count,$tun.Count)
if ($Stopped) {
    $left = @(Get-NetRoute -InterfaceAlias $TunAlias -ErrorAction SilentlyContinue | Where-Object {
        $_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1','::/0','::/1','8000::/1')
    })
    Write-Output ('Remaining TUN default/split routes: {0}' -f $left.Count)
    if ($proc.Count -or $tun.Count -or $left.Count) {
        Write-Output 'Process or interface still present. Check again after shutdown has completed.'
    } else {
        Write-Output 'Process and expected TUN address absent. Check normal browsing after disconnect.'
    }
    return
}
if ($proc.Count -ne 1 -or $tun.Count -ne 1) {
    Write-Output 'Start one sb-rust TUN client first. Set -TunAddress if using another subnet.'
    return
}
$idx = $tun[0].InterfaceIndex
$outside = @(Get-NetRoute -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceIndex -ne $idx })
$under4 = @($outside | Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' })
$under6 = @($outside | Where-Object { $_.DestinationPrefix -eq '::/0' })
Write-Output ('Default routes outside this TUN: IPv4={0} IPv6={1}' -f $under4.Count,$under6.Count)
$tcp = @(Get-NetTCPConnection -OwningProcess ($proc[0].Id) -State Established -ErrorAction SilentlyContinue |
    Where-Object { $_.RemoteAddress -notin @('127.0.0.1','::1','::ffff:127.0.0.1') })
$tcp6 = @($tcp | Where-Object { $_.RemoteAddress -like '*:*' -and $_.RemoteAddress -notlike '::ffff:*' })
Write-Output ('Non-loopback TCP sessions, all roles: IPv4={0} IPv6={1}' -f ($tcp.Count - $tcp6.Count),$tcp6.Count)
$dnsRecords = @(Get-DnsClientServerAddress -InterfaceIndex $idx -ErrorAction SilentlyContinue)
$assigned = @($dnsRecords | ForEach-Object { $_.ServerAddresses })
Write-Output ('TUN DNS assigned: {0}' -f ($assigned -contains $TunDns.ToString()))
$routes = @(Get-NetRoute -InterfaceIndex $idx -ErrorAction SilentlyContinue)
$prefix = @($routes | ForEach-Object { $_.DestinationPrefix })
$v4 = ($prefix -contains '0.0.0.0/0') -or (($prefix -contains '0.0.0.0/1') -and ($prefix -contains '128.0.0.0/1'))
$v6 = ($prefix -contains '::/0') -or (($prefix -contains '::/1') -and ($prefix -contains '8000::/1'))
Write-Output ('TUN default or split route: IPv4={0} IPv6={1}' -f $v4,$v6)
$curl = Get-Command curl.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
function Test-SbHttpStatus([string]$Name,[string]$Url) {
    if (-not $curl) { Write-Output 'curl.exe not available'; return }
    $code = & $curl.Source --noproxy '*' -4 -s -o NUL --max-time 8 --write-out '%{http_code}' $Url
    $rc = $LASTEXITCODE
    Write-Output ('{0}: HTTP {1} curl={2}' -f $Name,$code,$rc)
}
Test-SbHttpStatus 'Yacd static UI' ("http://127.0.0.1:{0}/ui/" -f $PanelPort)
if ($Offline) { return }
foreach ($name in $names) {
    foreach ($type in @('A','AAAA')) {
        try {
            $results = @(Resolve-DnsName -DnsOnly -NoHostsFile -QuickTimeout -Name $name -Server ($TunDns.ToString()) -Type $type -ErrorAction Stop | Where-Object { $_.IPAddress })
            Write-Output ('{0} {1} answers={2}' -f $name,$type,$results.Count)
        } catch {
            Write-Output ('{0} {1} no answer or query failed' -f $name,$type)
        }
    }
}
Test-SbHttpStatus 'Baidu IPv4' 'https://www.baidu.com/'
Test-SbHttpStatus 'Google IPv4' 'https://www.google.com/generate_204'
