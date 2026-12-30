# ЛР5, варіант 7: аудит і керування доступом у Windows
if (-not $env:GITHUB_ACTIONS) {
  $cs = Get-CimInstance Win32_ComputerSystem
  if ("$($cs.Manufacturer) $($cs.Model)" -notmatch 'Virtual|VMware|innotek|QEMU') { 'Лише для віртуальної машини: скрипт змінює політики безпеки.'; exit 1 }
  $env:GITHUB_WORKSPACE = 'C:\Lab5'; $env:RUNNER_TEMP = $env:TEMP
}
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$OutputEncoding = [Text.Encoding]::UTF8
$out = "$env:GITHUB_WORKSPACE\lab5\out"; $tmp = $env:RUNNER_TEMP
Remove-Item $out -Recurse -ErrorAction SilentlyContinue
New-Item $out -ItemType Directory -Force | Out-Null

# Виконує команду та записує її разом із виводом у файл
function Show($file, [string]$cmd) {
  $r = try { (Invoke-Expression "$cmd 2>&1" | Out-String -Width 110).Trim() } catch { "ПОМИЛКА: $($_.Exception.Message)" }
  "PS> $cmd`n$r`n" | Add-Content "$out\$file.txt" -Encoding UTF8
}
function Policy($name, $body) {
  "[Unicode]`r`nUnicode=yes`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n$body" | Set-Content "$tmp\$name.inf" -Encoding Unicode
  secedit /configure /db "$tmp\$name.sdb" /cfg "$tmp\$name.inf" /quiet
  "secedit $name.inf: код $LASTEXITCODE" | Add-Content "$out\00_secedit.txt" -Encoding UTF8
}
# Події журналу Security від часу $from
function Ev($file, $title, $from, $ids, $match = '.', $n = 1) {
  Start-Sleep 3
  $e = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$ids; StartTime=$from} -ErrorAction SilentlyContinue | Where-Object { $_.Message -match $match })
  "### $title | ID $($ids -join ',') | знайдено: $($e.Count)" | Add-Content "$out\$file.txt" -Encoding UTF8
  foreach ($g in ($e | Group-Object Id)) { foreach ($x in ($g.Group | Select-Object -First $n)) {
    "[$($x.TimeCreated.ToString('s'))] ID $($x.Id) | $($x.TaskDisplayName) | $($x.KeywordsDisplayNames -join ',')`n$($x.Message)`n" | Add-Content "$out\$file.txt" -Encoding UTF8
  } }
}

Add-Type -TypeDefinition @'
using System; using System.IO; using System.Security.Principal; using System.Runtime.InteropServices; using System.ComponentModel;
public static class U {
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool LogonUser(string u,string d,string p,int t,int pr,out IntPtr h);
  public static string Logon(string u,string p,int type){ IntPtr h; if(LogonUser(u,".",p,type,0,out h)) return "вхід виконано"; int e=Marshal.GetLastWin32Error(); return "помилка "+e+": "+new Win32Exception(e).Message; }
  public static string Try(string u,string p,string dir,bool write){ IntPtr h;
    if(!LogonUser(u,".",p,2,0,out h)) return "logon "+Marshal.GetLastWin32Error();
    using(WindowsImpersonationContext c=WindowsIdentity.Impersonate(h)){
      try { if(write){ string f=Path.Combine(dir,u+".txt"); File.WriteAllText(f,"test"); } else Directory.GetFiles(dir); return "дозволено"; }
      catch(UnauthorizedAccessException){ return "відмовлено"; } } }
}
'@

wevtutil sl Security /ms:268435456
Show '01_system' 'Get-CimInstance Win32_OperatingSystem | Format-List Caption, Version, OSArchitecture'
Show '01_system' 'Get-LocalUser | Format-Table Name, Enabled, SID -AutoSize'
Show '02_audit_before' 'auditpol /get /category:*'

# 3. Політика аудиту: спочатку "Аудит зміни політики", потім решта (1 = успіх, 2 = відмова, 3 = обидва)
Policy 'audit1' "[Event Audit]`r`nAuditPolicyChange = 2"
Policy 'audit2' ("[Event Audit]`r`nAuditLogonEvents = 1`r`nAuditObjectAccess = 2`r`nAuditDSAccess = 3`r`nAuditPolicyChange = 2`r`n" +
  "AuditPrivilegeUse = 1`r`nAuditProcessTracking = 1`r`nAuditSystemEvents = 1`r`nAuditAccountLogon = 2`r`nAuditAccountManage = 1")
secedit /export /cfg "$tmp\e1.inf" /areas SECURITYPOLICY /quiet
Show '03_audit_basic' 'Get-Content $tmp\e1.inf | Select-String "^Audit"'
Show '03_audit_basic' 'auditpol /get /category:*'

# 3б. Розширений аудит "Зміна політики"
foreach ($g in '{0CCE922F-69AE-11D9-BED3-505054503030}','{0CCE9230-69AE-11D9-BED3-505054503030}','{0CCE9231-69AE-11D9-BED3-505054503030}') {
  auditpol /set /subcategory:"$g" /success:enable /failure:enable | Out-Null
}
Show '04_audit_adv' 'auditpol /get /category:"Policy Change"'

# 4-5. Групи та користувачі
$rnd = New-Object Security.Cryptography.RNGCryptoServiceProvider
function NewPass { $b = New-Object byte[] 6; $rnd.GetBytes($b); 'Aa7!' + (($b | ForEach-Object { $_.ToString('x2') }) -join '').Substring(0,9) }
$pw = @{}
$adm = (Get-LocalGroup -SID 'S-1-5-32-544').Name
$plan = [ordered]@{
  '07_Група адміністраторів' = '07_Адміністратор_01','07_Адміністратор_02'
  '07_Група розробників' = '07_Розробник_01','07_Розробник_02','07_Розробник_03'
  '07_Група досвідчених користувачів' = '07_Досвідчений_01','07_Досвідчений_02'
  '07_Група користувачів' = '07_Користувач_01','07_Користувач_02','07_Користувач_03'
}
$t = Get-Date
foreach ($g in $plan.Keys) {
  net localgroup "$g" /add | Out-Null
  foreach ($u in $plan[$g]) {
    $pw[$u] = NewPass
    net user "$u" $pw[$u] /add | Out-Null
    net localgroup "$g" "$u" /add | Out-Null
  }
}
$plan['07_Група адміністраторів'] | ForEach-Object { net localgroup "$adm" "$_" /add | Out-Null }
Show '05_users' 'Get-LocalGroup 07_* | ForEach-Object { [pscustomobject]@{Group=$_.Name; Members=((Get-LocalGroupMember $_).Name -replace ".*\\") -join ", "} } | Format-Table -Wrap'
Show '05_users' 'Get-LocalUser 07_* | Format-Table Name, Enabled, SID -AutoSize'
Show '05_users' 'net user 07_Користувач_01'
Ev '20_ev_accounts' 'Створення користувачів і груп' $t 4720,4731,4732 '07_'

# 5.2 Політика облікових записів
$t = Get-Date
Policy 'account' ("[System Access]`r`nPasswordHistorySize = 6`r`nMaximumPasswordAge = 29`r`nMinimumPasswordAge = 24`r`nMinimumPasswordLength = 7`r`n" +
  "PasswordComplexity = 0`r`nClearTextPassword = 1`r`nLockoutBadCount = 6`r`nResetLockoutCount = 40`r`nLockoutDuration = 40")
Show '06_password' 'net accounts'
secedit /export /cfg "$tmp\e2.inf" /areas SECURITYPOLICY /quiet
Show '06_password' 'Get-Content $tmp\e2.inf | Select-String "Password|Lockout"'
Ev '21_ev_policy' 'Зміна політики паролів (Authentication Policy Change)' $t 4739

# 5.3 Параметри безпеки: клієнт мережі Microsoft, облікові записи
$k = 'MACHINE\System\CurrentControlSet\Services\LanmanWorkstation\Parameters'
Policy 'options' ("[System Access]`r`nEnableGuestAccount = 0`r`nNewGuestName = `"07_Guest`"`r`n[Registry Values]`r`n" +
  "$k\RequireSecuritySignature=4,1`r`n$k\EnableSecuritySignature=4,1`r`n$k\EnablePlainTextPassword=4,0`r`n" +
  "MACHINE\System\CurrentControlSet\Control\Lsa\LimitBlankPasswordUse=4,1`r`n" +
  "MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\NoConnectedUser=4,3")
secedit /export /cfg "$tmp\e3.inf" /areas SECURITYPOLICY /quiet
Show '07_options' 'Get-Content $tmp\e3.inf | Select-String "LanmanWorkstation|LimitBlank|NoConnected|Guest|Administrator"'
Show '07_options' 'Get-SmbClientConfiguration | Format-List RequireSecuritySignature, EnableSecuritySignature'
Show '07_options' 'Get-LocalUser 07_Guest | Format-List Name, Enabled, SID'

# 5.4 Теки та NTFS-дозволи
if (-not (Test-Path D:\)) {
  "create vdisk file=C:\d.vhdx maximum=1024 type=expandable`nattach vdisk`ncreate partition primary`nformat fs=ntfs quick`nassign letter=D" | Set-Content "$tmp\dp.txt"; diskpart /s "$tmp\dp.txt" }
$dirs = @{}; $i = 0
foreach ($g in $plan.Keys) {
  $i++; $d = "D:\07_Folder_0$i"; $dirs[$g] = $d; New-Item $d -ItemType Directory -Force | Out-Null
  $r = if ($i -eq 1) { 'F' } else { 'M' }
  icacls $d /inheritance:r /grant "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "${g}:(OI)(CI)$r" | Out-Null
  $a = Get-Acl $d -Audit
  $all = New-Object Security.Principal.SecurityIdentifier 'S-1-1-0'
  $a.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule($all,'FullControl','ContainerInherit,ObjectInherit','None','Failure')))
  Set-Acl $d $a
}
Show '08_acl' '1..4 | ForEach-Object { $d = "D:\07_Folder_0$_"; (Get-Acl $d).Access | Select-Object @{n="Folder";e={Split-Path $d -Leaf}}, @{n="Identity";e={$_.IdentityReference.Value -replace ".*\\"}}, FileSystemRights, IsInherited } | Format-Table -AutoSize'
Show '08_acl' '(Get-Acl D:\07_Folder_02 -Audit).Audit | Format-List IdentityReference, FileSystemRights, AuditFlags'

# Матриця доступу: по одному користувачу з кожної групи
$t = Get-Date
$m = foreach ($g in $plan.Keys) { $u = $plan[$g][0]; $o = [ordered]@{User=$u}
  foreach ($h in $plan.Keys) { $o[(Split-Path $dirs[$h] -Leaf)] = [U]::Try($u,$pw[$u],$dirs[$h],$true) }; [pscustomobject]$o }
$m | Format-Table -AutoSize | Out-String -Width 160 | Set-Content "$out\09_access.txt" -Encoding UTF8
Ev '22_ev_object' 'Відмова в доступі до теки' $t 4656 'Folder_0'
Ev '22_ev_object' 'Успішний доступ (не аудитується)' $t 4663 'Folder_0'
Ev '23_ev_logon' 'Успішний вхід' $t 4624 '07_Розробник_01'

# 6. Досліди
# а) вхід, помилковий пароль і блокування
$t = Get-Date; $u = '07_Користувач_03'
$r = 1..7 | ForEach-Object { "Спроба ${_}: " + [U]::Logon($u,'wrong-pass',3) }
$r += "Правильний пароль: " + [U]::Logon($u,$pw[$u],3)
$r | Set-Content "$out\10_lockout.txt" -Encoding UTF8
Show '10_lockout' 'net user 07_Користувач_03 | Select-String "active"'
Ev '24_ev_lockout' 'Перевірка облікових даних, відмова' $t 4776 '07_'
Ev '24_ev_lockout' 'Невдалий вхід (аудит входу лише S)' $t 4625 '07_'
Ev '24_ev_lockout' 'Блокування' $t 4740 '07_'

# б) вимоги до пароля
Show '11_pwtest' 'net user 07_Тест abc12 /add'
Show '11_pwtest' 'net user 07_Тест abcdefg /add'
Show '11_pwtest' 'net user 07_Тест /delete'
$u = '07_Користувач_02'
"Зміна пароля самим користувачем: " + $(try { $x=[ADSI]"WinNT://./$u,user"; $x.psbase.Invoke('ChangePassword',$pw[$u],(NewPass)); 'змінено' } catch { $_.Exception.GetBaseException().Message }) | Add-Content "$out\11_pwtest.txt" -Encoding UTF8

# в) розширений аудит зміни політики
$t = Get-Date
auditpol /set /subcategory:"{0CCE921D-69AE-11D9-BED3-505054503030}" /success:enable | Out-Null
auditpol /set /subcategory:"{0CCE921D-69AE-11D9-BED3-505054503030}" /success:disable | Out-Null
Ev '21_ev_policy' 'Audit Policy Change' $t 4719 'File System'
$t = Get-Date
$sid = (Get-LocalGroup '07_Група розробників').SID.Value
secedit /export /cfg "$tmp\e4.inf" /areas USER_RIGHTS /quiet
$c = Get-Content "$tmp\e4.inf"
$body = "[Privilege Rights]`r`n" + (($c | Select-String '^(SeProfileSingleProcessPrivilege|SeBatchLogonRight) ' | ForEach-Object { "$_,*$sid" }) -join "`r`n")
Policy 'rights' $body
Ev '21_ev_policy' 'Authorization Policy Change' $t 4704 $sid
Ev '21_ev_policy' 'Authentication Policy Change' $t 4717 $sid
$t = Get-Date
icacls D:\07_Folder_02 /grant "07_Група користувачів:(OI)(CI)R" | Out-Null
Ev '21_ev_policy' 'Зміна дозволів теки' $t 4670 'Folder_02'
$a = Get-Acl D:\07_Folder_02 -Audit
$a.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule($all,'ChangePermissions','ContainerInherit,ObjectInherit','None','Success')))
Set-Acl D:\07_Folder_02 $a; $t = Get-Date
icacls D:\07_Folder_02 /remove "07_Група користувачів" | Out-Null
Ev '21_ev_policy' 'Зміна дозволів теки з SACL на успіх' $t 4670 'Folder_02'

# г) процеси, привілеї, система
$t = Get-Date
cmd /c "whoami /user" | Out-Null
Set-Date (Get-Date).AddSeconds(1) | Out-Null
sc.exe create Lab5Svc binPath= "C:\Windows\System32\cmd.exe" | Out-Null; sc.exe delete Lab5Svc | Out-Null
Ev '25_ev_other' 'Процеси' $t 4688 'whoami'
Ev '25_ev_other' 'Привілеї' $t 4673,4674
Ev '25_ev_other' 'Системні події' $t 4616,4697
Ev '25_ev_other' 'Служба каталогів' (Get-Date).AddHours(-1) 4661,4662
Get-WinEvent -FilterHashtable @{LogName='Security'; StartTime=(Get-Date).AddMinutes(-20)} | Group-Object Id | Sort-Object Count -Descending | Select-Object -First 20 Count, Name, @{n='Task';e={$_.Group[0].TaskDisplayName}} | Format-Table -AutoSize | Out-String | Set-Content "$out\26_summary.txt" -Encoding UTF8
