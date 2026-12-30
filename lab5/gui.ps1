# Знімки вікон оснасток Windows
if (-not $env:GITHUB_ACTIONS) {
  $cs = Get-CimInstance Win32_ComputerSystem
  if ("$($cs.Manufacturer) $($cs.Model)" -notmatch 'Virtual|VMware|innotek|QEMU') { 'Лише для віртуальної машини: скрипт змінює політики безпеки.'; exit 1 }
  $env:GITHUB_WORKSPACE = 'C:\Lab5'; $env:RUNNER_TEMP = $env:TEMP
}
$out = "$env:GITHUB_WORKSPACE\lab5\out"
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type -TypeDefinition @'
using System; using System.Text; using System.Runtime.InteropServices;
public static class W {
  public struct R { public int L,T,Rt,B; }
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h,out R r);
  [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h,int x,int y,int w,int t,bool p);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern IntPtr FindWindow(string c,string t);
  [DllImport("shell32.dll",CharSet=CharSet.Unicode)] public static extern bool SHObjectProperties(IntPtr h,uint t,string n,string p);
}
'@
[W]::SetProcessDPIAware() | Out-Null
function Shot($name, $h) {
  $r = New-Object W+R; [W]::GetWindowRect($h, [ref]$r) | Out-Null
  $w = $r.Rt - $r.L; $t = $r.B - $r.T
  if ($w -le 0) { "$name : немає вікна" | Add-Content "$out\gui.txt"; return }
  $b = New-Object Drawing.Bitmap $w, $t
  [Drawing.Graphics]::FromImage($b).CopyFromScreen($r.L, $r.T, 0, 0, $b.Size)
  $b.Save("$out\$name.png")
}
function Mmc($name, $exe, $arg, $keys, $w = 1000, $h = 640, $wait = 8) {
  $p = if ($arg) { Start-Process $exe $arg -PassThru } else { Start-Process $exe -PassThru }
  Start-Sleep $wait
  $q = Get-Process mmc -ErrorAction SilentlyContinue | Where-Object MainWindowHandle | Select-Object -First 1
  if (-not $q) { "$name : mmc не відкрито" | Add-Content "$out\gui.txt"; return }
  $m = $q.MainWindowHandle
  [W]::MoveWindow($m, 5, 5, $w, $h, $true) | Out-Null
  [W]::SetForegroundWindow($m) | Out-Null; Start-Sleep 1
  foreach ($k in $keys) { [Windows.Forms.SendKeys]::SendWait($k); Start-Sleep -Milliseconds 900 }
  Start-Sleep 2; Shot $name $m
  Get-Process mmc -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 1
}
(New-Object -ComObject Shell.Application).MinimizeAll(); Start-Sleep 1
"screen: $([Windows.Forms.Screen]::PrimaryScreen.Bounds)" | Set-Content "$out\gui.txt"
Mmc 'g1_audit' 'mmc.exe' 'secpol.msc' @('l','{RIGHT}','{DOWN}')
Mmc 'g2_password' 'mmc.exe' 'secpol.msc' @('a','{RIGHT}','{DOWN}')
Mmc 'g3_lockout' 'mmc.exe' 'secpol.msc' @('a','{RIGHT}','{DOWN}','{DOWN}')
Mmc 'g4_options' 'mmc.exe' 'secpol.msc' @('l','{RIGHT}','{DOWN}','{DOWN}','{DOWN}')
Mmc 'g4_client' 'mmc.exe' 'secpol.msc' @('l','{RIGHT}','{DOWN}','{DOWN}','{DOWN}','{TAB}','Microsoft network c','{DOWN}','{DOWN}','{DOWN}','{DOWN}','^{ADD}')
Mmc 'g5_users' 'mmc.exe' 'lusrmgr.msc' @('{DOWN}','{TAB}','^{ADD}')
Mmc 'g6_groups' 'mmc.exe' 'lusrmgr.msc' @('{DOWN}','{DOWN}','{TAB}','{END}','^{ADD}')
foreach ($id in 4740,4719,4720,4656) {
  Mmc "g7_event_$id" 'eventvwr.exe' "/c:Security /f:`"*[System[(EventID=$id)]]`"" @() 1000 700 20
}
foreach ($i in 1..4) {
  $f = "07_Folder_0$i"
  [W]::SHObjectProperties([IntPtr]::Zero, 2, "D:\$f", 'Security') | Out-Null
  foreach ($n in 1..40) { [Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 100 }
  $h = [W]::FindWindow([NullString]::Value, "$f Properties"); [W]::SetForegroundWindow($h) | Out-Null
  foreach ($n in 1..10) { [Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 100 }
  Shot "g8_$f" $h
  [Windows.Forms.SendKeys]::SendWait('{ESC}')
}
