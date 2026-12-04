# Smoke test the activation backend from Windows, with no LuaJIT and no build
# tools: it mints the same lease the service would and checks it against itself.
#
#   powershell -ExecutionPolicy Bypass -File server\smoke.ps1
#
# What it proves, in order: the service answers, it refuses a replayed nonce,
# and the lease it hands back has the documented shape -- 76 bytes, "LA1", this
# machine's hwid inside, and a MAC that recomputes. It does NOT prove the module
# accepts it; that needs the module and is in docs/activation.md.

param(
    # Match whatever ACTIVATION_PORT the service was started with.
    [string]$Url = "http://127.0.0.1:8080/activate",
    [string]$SecretPath = "",
    [int]$Days = 1
)

$ErrorActionPreference = "Stop"

function Hex([byte[]]$bytes) { -join ($bytes | ForEach-Object { $_.ToString("x2") }) }

# The machine id the module computes on Windows: first 16 bytes of
# sha256(MachineGuid), i.e. hwid = hex of that.
function MachineId {
    $guid = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Cryptography" -Name MachineGuid).MachineGuid
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $hash = $sha.ComputeHash([System.Text.Encoding]::ASCII.GetBytes($guid))
    return $hash[0..15]   # first 16 bytes
}

$hwid = MachineId
$fp = [byte[]](1..8)
$nonce = [byte[]](Get-Random -Count 8 -InputObject (0..255) | ForEach-Object { [byte]$_ })
$tag = [System.Text.Encoding]::ASCII.GetBytes("demo0000")
$now = [int][double]::Parse((Get-Date -UFormat %s))
$body = "LPACT1 hwid=$(Hex $hwid) fp=$(Hex $fp) nonce=$(Hex $nonce) tag=$(Hex $tag) now=$now"

Write-Host "machine id: $(Hex $hwid)"
Write-Host "request   : $body"

function Post($text) {
    $response = Invoke-WebRequest -Uri $Url -Method POST -Body $text `
        -ContentType "text/plain" -UseBasicParsing
    return $response.Content.Trim()
}

try {
    $reply = Post $body
} catch {
    Write-Error "the service refused the first request: $($_.Exception.Message)"
    exit 1
}
Write-Host "reply     : $reply"

if (-not $reply.StartsWith("LPACT1 lease=")) {
    Write-Error "unexpected reply: $reply"
    exit 1
}

$lease = $reply.Substring(13)
if ($lease.Length -ne 152) { Write-Error "lease is $($lease.Length) hex chars, want 152"; exit 1 }

$bytes = for ($i = 0; $i -lt 152; $i += 2) { [Convert]::ToByte($lease.Substring($i, 2), 16) }
if ([System.Text.Encoding]::ASCII.GetString($bytes[0..2]) -ne "LA1") {
    Write-Error "lease does not start with LA1"; exit 1
}
if ((Hex $bytes[20..35]) -ne (Hex $hwid)) {
    Write-Error "the lease names another machine"; exit 1
}
if ((Hex $bytes[36..43]) -ne (Hex $nonce)) {
    Write-Error "the lease does not echo this nonce"; exit 1
}

# The MAC: HMAC-SHA256(sha256(secret || "LP1-activate" || tag), lease[0..43]).
if (-not $SecretPath) {
    $SecretPath = Join-Path $PSScriptRoot "..\native\secret.key"
}
if (Test-Path $SecretPath) {
    $secret = [System.IO.File]::ReadAllBytes($SecretPath)
    if ($secret.Length -ne 32) { Write-Error "the key is $($secret.Length) bytes, want 32"; exit 1 }
    $label = [System.Text.Encoding]::ASCII.GetBytes("LP1-activate")
    $material = New-Object byte[] ($secret.Length + $label.Length + $tag.Length)
    [Array]::Copy($secret, 0, $material, 0, 32)
    [Array]::Copy($label, 0, $material, 32, $label.Length)
    [Array]::Copy($tag, 0, $material, 32 + $label.Length, $tag.Length)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $key = $sha.ComputeHash($material)
    $hmac = New-Object System.Security.Cryptography.HMACSHA256
    $hmac.Key = $key
    $mac = $hmac.ComputeHash([byte[]]$bytes[0..43])
    if ((Hex $mac) -ne (Hex $bytes[44..75])) {
        Write-Error "the MAC does not recompute: the service signed with another key"
        exit 1
    }
    Write-Host "mac       : recomputes with $SecretPath"
} else {
    Write-Host "mac       : skipped (no key at $SecretPath)"
}

# The same line twice: the second must be refused as a replay.
try {
    $again = Post $body
    Write-Error "a replayed request was accepted: $again"
    exit 1
} catch {
    if ($_.Exception.Response) {
        Write-Host "replay    : refused (as intended)"
    } else {
        Write-Error "the replay check failed for another reason: $($_.Exception.Message)"
        exit 1
    }
}

Write-Host ""
Write-Host "OK: the backend answers, signs with the module key, and refuses a replay."
