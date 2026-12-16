# Run from Windows x64 with Go 1.26.10, Git and PowerShell 7.
param([string] $Cronet = '.tools/sing-box/sing-box-1.14.4-windows-amd64/libcronet.dll')
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot/../..").Path
Push-Location $root
try {
    if ((Get-FileHash $Cronet).Hash -ne '3217C6260FBCA5F16072E0B79735742F40109A63BB0FF88FD6B96DD6B54A2928') {
        throw 'Expected libcronet.dll from the upstream 1.14.4 Windows AMD64 archive'
    }
    $module = go mod download -json github.com/sagernet/sing-box@v1.14.4 | ConvertFrom-Json
    if ($LASTEXITCODE -or $module.Sum -ne 'h1:KV6J8v1zMUu7BZA93nD9HGMmQnNC46VTuYaKEHkP+gA=') {
        throw 'Unexpected upstream module'
    }
    $src = ".tools/retunl-$([guid]::NewGuid().ToString('N'))"
    $out = (New-Item -ItemType Directory -Force crates/app/core).FullName
    Copy-Item -LiteralPath $module.Dir -Destination $src -Recurse -Force
    (Get-Item "$src/route/network.go").IsReadOnly = $false
    git apply --directory=$src "$PSScriptRoot/network.patch"
    if ($LASTEXITCODE) { throw 'Network patch failed' }
    Copy-Item "$PSScriptRoot/retunl_path*.go" "$src/route"
    Copy-Item "$src/LICENSE" $out -Force
    Copy-Item "$src/common/windivert/assets/LICENSE.txt" "$out/COPYING.txt" -Force
    Copy-Item $Cronet $out -Force
    $env:CGO_ENABLED = '0'
    $tags = 'with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme,with_clash_api,with_tailscale,with_ccm,with_ocm,with_cloudflared,with_naive_outbound,with_purego,with_usbip,with_openvpn,with_openconnect,badlinkname,tfogo_checklinkname0'
    $ld = '-X github.com/sagernet/sing-box/constant.Version=1.14.4-retunl.1 -X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -checklinkname=0 -s -w -buildid='
    Push-Location $src
    try {
        go test -buildvcs=false -mod=readonly -trimpath -tags $tags -ldflags '-checklinkname=0' -count=1 -run TestRetunl ./route
        if ($LASTEXITCODE) { throw 'Route tests failed' }
        go build -buildvcs=false -mod=readonly -trimpath -tags $tags -ldflags $ld -o "$out/retunl-core.exe" ./cmd/sing-box
        if ($LASTEXITCODE) { throw 'Core build failed' }
    } finally { Pop-Location }
    tar.exe -czf .tools/ReTunl-core-1.14.4-retunl.1-source.tar.gz tools/retunl-core -C $src .
    if ($LASTEXITCODE) { throw 'Source archive failed' }
} finally { Pop-Location }
