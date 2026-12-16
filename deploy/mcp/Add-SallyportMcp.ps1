# Registers the Sallyport MCP server (run over SSH on the Sallyport host) in Claude Desktop, or prints the entry for other MCP clients.
# Example: .\Add-SallyportMcp.ps1 -SshHost 192.0.2.10 -KeyComment my-key [-PrintConfig]
param(
    [Parameter(Mandatory)][string]$SshHost,
    [string]$SshUser      = 'root',
    [string]$KeyPath      = '',          # empty = find a key by $KeyComment, else the default ssh keys
    [string]$KeyComment   = '',          # .pub comment of the key to use
    [string[]]$KeySearch  = @("$env:USERPROFILE\.ssh"),
    [string]$ServerName   = 'sallyport',
    [string]$RemoteCmd    = '/usr/local/lib/sallyport/venv/bin/sallyport-mcp',
    [switch]$PrintConfig                  # print entries for other MCP clients instead of editing Claude Desktop
)

$ErrorActionPreference = 'Stop'

function Find-Key {
    foreach ($dir in $KeySearch) {
        if (-not (Test-Path $dir)) { continue }
        foreach ($pub in Get-ChildItem -Path $dir -Filter *.pub -Recurse -ErrorAction SilentlyContinue) {
            $parts = (Get-Content $pub.FullName -TotalCount 1) -split '\s+'
            if ($KeyComment -and $parts.Count -ge 3 -and $parts[-1] -eq $KeyComment) {
                $priv = $pub.FullName.Substring(0, $pub.FullName.Length - 4)
                if (Test-Path $priv) { return $priv }
            }
        }
    }
    if (-not $KeyComment) {
        foreach ($name in 'id_ed25519', 'id_ecdsa', 'id_rsa') {
            $p = Join-Path "$env:USERPROFILE\.ssh" $name
            if (Test-Path $p) { return $p }
        }
    }
    return $null
}

function Get-ClaudeConfigPath {
    $candidates = @(Get-ChildItem "$env:LOCALAPPDATA\Claude-Data" -Directory -Filter 'claude_*' -ErrorAction SilentlyContinue |
        ForEach-Object { Join-Path $_.FullName 'claude_desktop_config.json' })
    $candidates += Get-ChildItem "$env:LOCALAPPDATA\Packages" -Directory -Filter 'Claude_*' -ErrorAction SilentlyContinue |
        ForEach-Object { Join-Path $_.FullName 'LocalCache\Roaming\Claude\claude_desktop_config.json' }
    $candidates += "$env:APPDATA\Claude\claude_desktop_config.json"
    foreach ($c in $candidates) { if (Test-Path $c) { return $c } }
    return $candidates[-1]
}

try {
    if (-not (Get-Command ssh.exe -ErrorAction SilentlyContinue)) { throw 'ssh.exe not found; install the OpenSSH Client optional feature' }
    if (-not $KeyPath) { $KeyPath = Find-Key }
    if (-not $KeyPath -or -not (Test-Path $KeyPath)) { throw "No private key found (comment '$KeyComment' in $($KeySearch -join ', ')); set `$KeyPath" }
    Write-Host "Key: $KeyPath"

    $sshArgs = @('-i', $KeyPath, '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=accept-new', '-o', 'ServerAliveInterval=30', "$SshUser@$SshHost")
    $probe = & ssh.exe @sshArgs "test -x $RemoteCmd && echo ok" 2>&1
    if ($LASTEXITCODE -ne 0 -or "$probe" -notmatch 'ok') { throw "SSH test failed: $probe" }
    Write-Host "SSH to $SshUser@$SshHost works and $RemoteCmd exists"

    $entry = @{ command = 'ssh'; args = @($sshArgs + $RemoteCmd) }
    if ($PrintConfig) {
        $argList = @($entry.args | ForEach-Object { '"' + ($_ -replace '\\', '\\' -replace '"', '\"') + '"' }) -join ', '
        Write-Host "`n# Claude Desktop, Cursor, Windsurf, Gemini CLI: add under mcpServers"
        Write-Output (@{ mcpServers = @{ $ServerName = $entry } } | ConvertTo-Json -Depth 5)
        Write-Host "`n# VS Code (Copilot): add under servers in mcp.json"
        Write-Output (@{ servers = @{ $ServerName = @{ type = 'stdio'; command = 'ssh'; args = $entry.args } } } | ConvertTo-Json -Depth 5)
        Write-Host "`n# Codex: ~/.codex/config.toml"
        Write-Output "[mcp_servers.$ServerName]`ncommand = `"ssh`"`nargs = [$argList]"
        Write-Host "`n# Claude Code"
        Write-Output ("claude mcp add $ServerName --scope user -- ssh " + (($entry.args | ForEach-Object { if ($_ -match '\s') { "`"$_`"" } else { $_ } }) -join ' '))
        return
    }

    $cfgPath = Get-ClaudeConfigPath
    $dir = Split-Path $cfgPath
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
    $raw = ''
    if (Test-Path $cfgPath) {
        Copy-Item $cfgPath "$cfgPath.bak-$(Get-Date -Format yyyyMMdd-HHmmss)"
        $raw = Get-Content $cfgPath -Raw
    }
    if (-not $raw -or -not $raw.Trim()) { $raw = '{}' }
    # Hashtable parsing keeps keys that ConvertFrom-Json in PS 5.1 rejects (e.g. empty names)
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        $cfg = $raw | ConvertFrom-Json -AsHashtable
        if (-not $cfg.ContainsKey('mcpServers') -or $null -eq $cfg['mcpServers']) { $cfg['mcpServers'] = @{} }
        $cfg['mcpServers'][$ServerName] = $entry
        $out = $cfg | ConvertTo-Json -Depth 50
    }
    else {
        Add-Type -AssemblyName System.Web.Extensions
        $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
        $ser.MaxJsonLength = [int]::MaxValue
        $cfg = $ser.DeserializeObject($raw)
        if (-not $cfg.ContainsKey('mcpServers') -or $null -eq $cfg['mcpServers']) { $cfg['mcpServers'] = New-Object 'System.Collections.Generic.Dictionary[string,object]' }
        $cfg['mcpServers'][$ServerName] = $entry
        $out = $ser.Serialize($cfg)
    }
    [System.IO.File]::WriteAllText($cfgPath, $out, (New-Object System.Text.UTF8Encoding $false))
    Write-Host "Added '$ServerName' to $cfgPath. Fully quit Claude Desktop (tray icon > Quit) and start it again."
}
catch {
    Write-Error $_
    exit 1
}
