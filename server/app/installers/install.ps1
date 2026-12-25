# OpsReach 受控端安装脚本（Windows 10 1809+ / Server 2019+，需要管理员 PowerShell）
$ErrorActionPreference = 'Stop'
$server = '__SERVER__'; $sha = '__SHA_windows__'; $code = $env:OR_CODE
$zh = (Get-UICulture).Name -like 'zh*'; function T($c, $e) { if ($zh) { $c } else { $e } }
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Host (T '请用「以管理员身份运行」打开 PowerShell 再执行。' 'Open PowerShell with "Run as administrator" and try again.') -ForegroundColor Red; return }
if (-not $code -and -not (Test-Path (Join-Path $env:ProgramData 'OpsReach\agent.json'))) { Write-Host (T '缺少注册码，请从控制台「设备 → 添加设备」复制完整命令。' 'Enrolment code missing. Copy the full command from "Devices > Add device" in the console.') -ForegroundColor Red; return }
# 放在只有管理员能写的目录，校验之后不会被普通权限的程序调包
$dir = Join-Path $env:ProgramFiles 'OpsReach'; New-Item -ItemType Directory -Force $dir | Out-Null; $tmp = Join-Path $dir ('setup-' + [guid]::NewGuid().ToString('N') + '.exe')
try {
  Write-Host (T '下载受控端…' 'Downloading the agent...'); $ProgressPreference = 'SilentlyContinue'
  Invoke-WebRequest "$server/api/agent/download/windows" -OutFile $tmp -UseBasicParsing
  $fs = [IO.File]::OpenRead($tmp); try { $h = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($fs)) -replace '-' } finally { $fs.Dispose() }
  if ($h -ne $sha) { Write-Host (T '文件校验失败，已中止。' 'The file failed verification. Stopped.') -ForegroundColor Red; return }
  if ($code) { & $tmp setup --quiet --server $server --code $code } else { & $tmp setup --quiet }
  if ($LASTEXITCODE -ne 0) { return }
  Write-Host (T '完成。回到控制台查看设备状态。' 'Done. Check the device status in the console.') -ForegroundColor Green
} finally { Remove-Item $tmp -Force -ErrorAction SilentlyContinue; Remove-Item Env:OR_CODE -ErrorAction SilentlyContinue }
