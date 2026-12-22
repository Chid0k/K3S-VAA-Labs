<#
.SYNOPSIS  Điều khiển K3s Security Lab.
.EXAMPLE   .\lab.ps1 up                  # build (nếu cần) và chạy cả 3 cụm + toolbox
.EXAMPLE   .\lab.ps1 up weak             # chỉ cụm weak
.EXAMPLE   .\lab.ps1 up hardened -HA     # hardened với 3 control-plane + load balancer
.EXAMPLE   .\lab.ps1 test                # kiểm tra toàn bộ lab
.EXAMPLE   .\lab.ps1 audit               # chạy mọi công cụ đánh giá, xuất vào .\reports
.EXAMPLE   .\lab.ps1 lesson 3            # khởi chạy cụm cần thiết và hướng dẫn từng bước bài 3
.EXAMPLE   .\lab.ps1 ctf list            # danh sách thử thách CTF (flag đã che)
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('init', 'build', 'up', 'stop', 'down', 'reset', 'status', 'kubeconfig', 'toolbox', 'shell', 'test', 'audit', 'vpn', 'nessus', 'ha-off', 'lesson', 'ctf', 'help')]
    [string]$Action = 'help',
    [Parameter(Position = 1)][string]$Target = 'all',
    [Parameter(Position = 2, ValueFromRemainingArguments = $true)][string[]]$Rest,
    [switch]$HA,
    [switch]$Force,
    [switch]$Auto
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$Root = $PSScriptRoot
Set-Location $Root
$Clusters = 'weak', 'default', 'hardened'
$ApiPort = @{ weak = 16443; default = 26443; hardened = 36443 }
$ApiIp = @{ weak = '172.30.50.11'; default = '172.30.50.21'; hardened = '172.30.50.31' }

function Invoke-Compose {
    # docker ghi tiến trình ra stderr; không để PowerShell 5.1 coi đó là lỗi
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    & docker compose @args
    $code = $LASTEXITCODE
    $ErrorActionPreference = $old
    if ($code -ne 0) { throw "docker compose $($args -join ' ') thất bại (exit $code)" }
}

function Get-ProfileArgs([string]$t) {
    $list = if ($t -eq 'all') { $Clusters } elseif ($Clusters -contains $t) { @($t) } else { throw "Cụm không hợp lệ: $t (weak|default|hardened|all)" }
    $p = @(); foreach ($c in $list) { $p += '--profile'; $p += $c }
    if ($HA) { if ($list -notcontains 'hardened') { throw '-HA chỉ áp dụng cho cụm hardened' }; $p += '--profile'; $p += 'ha' }
    return $p
}

function New-Secret([int]$n) {
    $bytes = New-Object byte[] 64
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    return (([Convert]::ToBase64String($bytes)) -replace '[^A-Za-z0-9]', '').Substring(0, $n)
}

function Initialize-Lab {
    foreach ($d in 'secrets', 'secrets\vpn', 'reports', 'kubeconfig\host', 'kubeconfig\internal') {
        New-Item -ItemType Directory -Force (Join-Path $Root $d) | Out-Null
    }
    if (-not (Test-Path '.env')) {
        @(
            "K3S_TOKEN_WEAK=weak-$(New-Secret 24)"
            "K3S_TOKEN_DEFAULT=default-$(New-Secret 24)"
            "K3S_TOKEN_HARDENED=$(New-Secret 40)"
            "LAB_AUDITOR_PASSWORD=Au-$(New-Secret 18)"
        ) | Set-Content -Path '.env' -Encoding ascii
        Write-Host 'Đã sinh .env (token cụm + mật khẩu auditor ngẫu nhiên)'
    }
    if (-not (Test-Path 'secrets\lab_key')) {
        # sinh khoá trong container để không phụ thuộc OpenSSH của Windows
        docker run --rm -v "${Root}\secrets:/s" alpine:3.22 sh -c "apk add -q --no-cache openssh-keygen && ssh-keygen -q -t rsa -b 3072 -m PEM -N '' -C k3slab-auditor -f /s/lab_key"
        if ($LASTEXITCODE -ne 0) { throw 'Không sinh được khoá SSH' }
        Write-Host 'Đã sinh khoá SSH secrets\lab_key (dùng cho Nessus credentialed scan)'
    }
}

function Export-Kubeconfig {
    foreach ($c in $Clusters) {
        $running = docker ps --filter "name=^$c-server$" --format '{{.Names}}'
        if (-not $running) { continue }
        $raw = (docker exec "$c-server" cat /etc/rancher/k3s/k3s.yaml) -join "`n"
        if (-not $raw) { Write-Warning "$c : chưa có kubeconfig"; continue }
        $raw = $raw -replace '(?m)(name|cluster|user|current-context): default$', "`$1: $c"
        $utf8 = New-Object Text.UTF8Encoding($false)
        [IO.File]::WriteAllText((Join-Path $Root "kubeconfig\host\$c.yaml"), ($raw -replace 'https://127\.0\.0\.1:6443', "https://127.0.0.1:$($ApiPort[$c])") + "`n", $utf8)
        [IO.File]::WriteAllText((Join-Path $Root "kubeconfig\internal\$c.yaml"), ($raw -replace 'https://127\.0\.0\.1:6443', "https://$($ApiIp[$c]):6443") + "`n", $utf8)
        Write-Host "kubeconfig: .\kubeconfig\host\$c.yaml"
        if ($c -eq 'hardened' -and (docker ps --filter 'name=^lab-apiserver-lb$' --format '{{.Names}}')) {
            [IO.File]::WriteAllText((Join-Path $Root 'kubeconfig\host\hardened-ha.yaml'), ($raw -replace 'https://127\.0\.0\.1:6443', 'https://127.0.0.1:46443') + "`n", $utf8)
            [IO.File]::WriteAllText((Join-Path $Root 'kubeconfig\internal\hardened-ha.yaml'), ($raw -replace 'https://127\.0\.0\.1:6443', 'https://172.30.50.30:6443') + "`n", $utf8)
            Write-Host 'kubeconfig qua load balancer: .\kubeconfig\host\hardened-ha.yaml'
        }
    }
}

function Wait-Healthy([string]$t, [int]$TimeoutSec = 420) {
    $list = if ($t -eq 'all') { $Clusters } else { @($t) }
    $names = @()
    foreach ($c in $list) { $names += "$c-server", "$c-agent" }
    if ($HA) { $names += 'hardened-server2', 'hardened-server3' }
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    do {
        $bad = @($names | Where-Object { (docker inspect -f '{{.State.Health.Status}}' $_) -ne 'healthy' })
        if ($bad.Count -eq 0) { Write-Host "Tất cả node healthy: $($names -join ', ')" -ForegroundColor Green; return }
        Write-Host "Đang chờ: $($bad -join ', ')"
        Start-Sleep 10
    } while ((Get-Date) -lt $deadline)
    throw "Quá thời gian chờ. Xem log: docker exec $($bad[0]) journalctl -u k3s -u k3s-agent -n 50"
}

function Invoke-Toolbox([string]$cmd) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    docker exec lab-toolbox bash -c $cmd
    $script:ToolboxExit = $LASTEXITCODE
    $ErrorActionPreference = $old
}

function Start-Clusters([string]$t) {
    Initialize-Lab
    # Đã từng bật HA: etcd có 3 member; thiếu 2 server phụ sẽ mất quorum và treo cụm
    if (($t -in 'all', 'hardened') -and -not $HA -and (docker volume ls -q --filter 'name=k3slab_hardened-server2-k3s')) {
        Write-Warning 'Cụm hardened đang ở chế độ HA -> tự bật -HA. Muốn tắt HA: .\lab.ps1 ha-off'
        $script:HA = $true
    }
    $p = Get-ProfileArgs $t
    Invoke-Compose @p up -d --build
    Wait-Healthy $t
    Export-Kubeconfig
}

function Start-Lesson([string]$n) {
    if ($n -eq 'all') {
        Get-ChildItem "$Root\scripts\toolbox\lessons\bai-*.sh" | ForEach-Object {
            Select-String -Path $_.FullName -Pattern '^title "(.*)"$' -Encoding UTF8 | ForEach-Object { "  $($_.Matches[0].Groups[1].Value)" }
        }
        return
    }
    $file = "$Root\scripts\toolbox\lessons\bai-{0:D2}.sh" -f [int]$n
    if (-not (Test-Path $file)) { throw "Không có bài $n" }
    # khởi chạy đúng các cụm bài học cần (dòng '# NEED:' trong script bài)
    $need = ((Select-String -Path $file -Pattern '^# NEED: (.*)$').Matches[0].Groups[1].Value) -split ' '
    $missing = @($need | Where-Object { -not (docker ps --filter "name=^$_-server$" --format '{{.Names}}') })
    if ($missing.Count -gt 0 -or -not (docker ps --filter 'name=^lab-toolbox$' --format '{{.Names}}')) {
        Write-Host "Khởi chạy cụm cho bài ${n}: $($need -join ', ')"
        foreach ($c in $need) { Start-Clusters $c }
    }
    else { Export-Kubeconfig *> $null }
    if ($Auto) { docker exec lab-toolbox bash /lab/lesson.sh $n --auto }
    else { docker exec -it lab-toolbox bash /lab/lesson.sh $n }
}

switch ($Action) {
    'init' { Initialize-Lab }
    'build' {
        Initialize-Lab
        $p = Get-ProfileArgs $Target
        Invoke-Compose @p --profile tools build
    }
    'up' {
        Start-Clusters $Target
        Write-Host "`nTiếp theo: .\lab.ps1 test   |   .\lab.ps1 lesson 1   |   .\lab.ps1 toolbox"
    }
    'lesson' { Start-Lesson $Target }
    'ctf' {
        Export-Kubeconfig *> $null
        $sub = if ($Target -eq 'all') { 'list' } else { $Target }
        docker exec lab-toolbox bash /lab/ctf.sh $sub @Rest
    }
    'stop' { Invoke-Compose --profile weak --profile default --profile hardened --profile ha --profile tools --profile vpn --profile nessus stop }
    'down' { Invoke-Compose --profile weak --profile default --profile hardened --profile ha --profile tools --profile vpn --profile nessus down }
    'reset' {
        if (-not $Force) {
            $a = Read-Host 'XOÁ toàn bộ container và dữ liệu cụm của lab (kể cả dữ liệu Nessus trong lab)? gõ YES'
            if ($a -ne 'YES') { Write-Host 'Đã huỷ.'; return }
        }
        Invoke-Compose --profile weak --profile default --profile hardened --profile ha --profile tools --profile vpn --profile nessus down -v --remove-orphans
        Remove-Item -Force -ErrorAction SilentlyContinue 'kubeconfig\host\*.yaml', 'kubeconfig\internal\*.yaml'
    }
    'status' {
        docker ps -a --filter 'label=com.docker.compose.project=k3slab' --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
        foreach ($c in $Clusters) {
            if (docker ps --filter "name=^$c-server$" --format '{{.Names}}') {
                Write-Host "`n== Cụm $c" -ForegroundColor Cyan
                docker exec "$c-server" k3s kubectl get nodes -o wide
                docker exec "$c-server" k3s kubectl get pods -A
            }
        }
    }
    'ha-off' {
        # Gỡ member khỏi etcd TRƯỚC (xoá node), rồi mới xoá container và volume
        docker exec hardened-server k3s kubectl delete node hardened-server2 hardened-server3
        if ($LASTEXITCODE -ne 0) { throw 'Không xoá được node. Cụm hardened phải đang chạy đủ quorum.' }
        Start-Sleep 15
        $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        docker rm -f hardened-server2 hardened-server3 lab-apiserver-lb
        docker volume rm k3slab_hardened-server2-k3s k3slab_hardened-server2-kubelet k3slab_hardened-server3-k3s k3slab_hardened-server3-kubelet
        $ErrorActionPreference = $old
        Remove-Item -Force -ErrorAction SilentlyContinue 'kubeconfig\host\hardened-ha.yaml', 'kubeconfig\internal\hardened-ha.yaml'
        Write-Host 'Đã tắt HA. Kiểm tra: .\lab.ps1 test'
    }
    'kubeconfig' { Export-Kubeconfig }
    'toolbox' { docker exec -it lab-toolbox bash }
    'shell' {
        if ($Target -eq 'all') { throw 'Chỉ định node, ví dụ: .\lab.ps1 shell weak-server' }
        docker exec -it $Target bash
    }
    'test' {
        Export-Kubeconfig
        Write-Host '== Kiểm tra phía Windows' -ForegroundColor Cyan
        $hostFail = 0
        foreach ($c in $Clusters) {
            if (-not (docker ps --filter "name=^$c-server$" --format '{{.Names}}')) { continue }
            $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
            $out = docker exec "$c-server" true; $r = Test-NetConnection 127.0.0.1 -Port $ApiPort[$c] -WarningAction SilentlyContinue
            $ErrorActionPreference = $old
            if ($r.TcpTestSucceeded) { Write-Host "  [PASS] API cụm $c mở tại 127.0.0.1:$($ApiPort[$c])" }
            else { Write-Host "  [FAIL] Không kết nối được 127.0.0.1:$($ApiPort[$c])" -ForegroundColor Red; $hostFail++ }
        }
        # chỉ được publish trên 127.0.0.1 -> không lộ lab yếu ra mạng LAN
        $exposed = @(docker ps --filter 'label=com.docker.compose.project=k3slab' --format '{{.Names}} {{.Ports}}' | Where-Object { $_ -match '0\.0\.0\.0|\[::\]' })
        if ($exposed.Count -eq 0) { Write-Host '  [PASS] Không cổng nào của lab publish ra ngoài 127.0.0.1' }
        else { Write-Host "  [FAIL] Cổng lộ ra mạng: $($exposed -join '; ')" -ForegroundColor Red; $hostFail++ }
        Invoke-Toolbox 'bash /lab/test-lab.sh'
        if ($hostFail -gt 0 -or $script:ToolboxExit -ne 0) { exit 1 }
    }
    'audit' {
        Export-Kubeconfig
        Invoke-Toolbox 'bash /lab/audit-all.sh'
    }
    'vpn' {
        Initialize-Lab
        Invoke-Compose --profile vpn up -d --build vpn
        Write-Host 'Import file secrets\vpn\windows-client.conf vào WireGuard for Windows rồi Activate.'
        Write-Host 'Sau đó Nessus trên Windows quét được dải 172.30.50.0/24.'
    }
    'nessus' {
        Invoke-Compose --profile nessus up -d nessus
        Write-Host 'Nessus trong lab: https://127.0.0.1:18834 (cần activation code; xem docs/nessus.md)'
    }
    default { Get-Help $PSCommandPath -Examples }
}
