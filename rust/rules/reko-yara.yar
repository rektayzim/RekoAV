/*
 * RekoAV Lite — Built-in YARA-X Threat Detection Pack (v2.1)
 * High-specificity multi-indicator rules designed for minimal false positives.
 */

rule Ransomware_LockBit_Indicators {
    meta:
        category = "Ransomware"
        severity = "Critical"
        description = "LockBit ransomware family strings and ransom note indicators"
    strings:
        $a1 = "Restore-My-Files.txt" ascii wide nocase
        $a2 = "All your important files are stolen and encrypted" ascii wide nocase
        $a3 = "LockBit 3.0" ascii wide nocase
        $a4 = "LockBit Black" ascii wide nocase
        $b1 = "vssadmin" ascii wide nocase
        $b2 = "bcdedit" ascii wide nocase
    condition:
        (2 of ($a*)) or (1 of ($a*) and 1 of ($b*))
}

rule Ransomware_BlackCat_ALPHV_Indicators {
    meta:
        category = "Ransomware"
        severity = "Critical"
        description = "BlackCat / ALPHV ransomware indicators"
    strings:
        $s1 = "RECOVER-" ascii wide
        $s2 = "--access-token" ascii wide
        $s3 = "--no-prop-servers" ascii wide
        $s4 = "vssadmin.exe delete shadows /all /quiet" ascii wide nocase
        $s5 = "fsutil behavior set SymlinkEvaluation" ascii wide nocase
    condition:
        3 of them
}

rule Ransomware_Conti_Ryuk_ShadowWipe {
    meta:
        category = "Ransomware"
        severity = "Critical"
        description = "Multi-stage ransomware backup destruction and service killer"
    strings:
        $v1 = "vssadmin delete shadows" ascii wide nocase
        $v2 = "wmic shadowcopy delete" ascii wide nocase
        $v3 = "wbadmin delete catalog" ascii wide nocase
        $v4 = "recoveryenabled no" ascii wide nocase
        $s1 = "net stop vss" ascii wide nocase
        $s2 = "net stop sql" ascii wide nocase
        $s3 = "wevtutil cl" ascii wide nocase
    condition:
        (2 of ($v*)) or (1 of ($v*) and 2 of ($s*))
}

rule Ransomware_WannaCry_Strings {
    meta:
        category = "Ransomware"
        severity = "Critical"
        description = "WannaCry ransomware artifacts and killswitch domain"
    strings:
        $k1 = "iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com" ascii
        $k2 = "WNcry@2ol7" ascii
        $k3 = "WANACRY!" ascii
        $k4 = "@WanaDecryptor@.exe" ascii wide
        $k5 = "tasksche.exe" ascii wide
    condition:
        2 of them
}

rule Ransomware_Generic_Note_And_Crypto {
    meta:
        category = "Ransomware"
        severity = "Critical"
        description = "Ransom demand instructions combined with encryption / shadow deletion"
    strings:
        $n1 = "YOUR FILES HAVE BEEN ENCRYPTED" ascii wide nocase
        $n2 = "TO DECRYPT YOUR FILES" ascii wide nocase
        $n3 = "ALL YOUR FILES ARE ENCRYPTED" ascii wide nocase
        $n4 = "DECRYPTION KEY" ascii wide nocase
        $c1 = "CryptEncrypt" ascii
        $c2 = "BCryptEncrypt" ascii
        $c3 = "vssadmin" ascii wide nocase
        $c4 = "bitcoin" ascii wide nocase
    condition:
        (2 of ($n*)) or (1 of ($n*) and 2 of ($c*))
}

rule Stealer_RedLine_Indicators {
    meta:
        category = "Spyware"
        severity = "Critical"
        description = "RedLine infostealer credential and crypto wallet harvesting markers"
    strings:
        $s1 = "RedLine.SharedModels" ascii wide
        $s2 = "ScanningArgs" ascii wide
        $s3 = "ScanChromeBrowsersPaths" ascii wide
        $s4 = "ScanGeckoBrowsersPaths" ascii wide
        $s5 = "GetBrowsers" ascii wide
        $s6 = "WalletRule" ascii wide
        $s7 = "NordVpn" ascii wide
    condition:
        3 of them
}

rule Stealer_LummaC2_Indicators {
    meta:
        category = "Spyware"
        severity = "Critical"
        description = "LummaC2 stealer browser and extension exfiltration indicators"
    strings:
        $a1 = "LummaC2" ascii wide nocase
        $a2 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii wide
        $a3 = "bfnaelmomeimhlpmgjnjophhpkkoljpa" ascii wide
        $a4 = "Local Extension Settings" ascii wide
        $a5 = "Login Data" ascii wide
        $a6 = "CryptUnprotectData" ascii
    condition:
        $a1 or (4 of ($a2, $a3, $a4, $a5, $a6))
}

rule Stealer_Raccoon_Vidar_BrowserVault {
    meta:
        category = "Spyware"
        severity = "Critical"
        description = "Browser credential database theft with Telegram/Discord exfiltration"
    strings:
        $b1 = "\\Google\\Chrome\\User Data\\Default\\Login Data" ascii wide nocase
        $b2 = "\\Microsoft\\Edge\\User Data\\Default\\Login Data" ascii wide nocase
        $b3 = "logins.json" ascii wide
        $b4 = "key4.db" ascii wide
        $b5 = "CryptUnprotectData" ascii
        $e1 = "api.telegram.org/bot" ascii wide nocase
        $e2 = "discord.com/api/webhooks/" ascii wide nocase
        $e3 = "discordapp.com/api/webhooks/" ascii wide nocase
    condition:
        (2 of ($b*)) and (1 of ($e*))
}

rule Stealer_Discord_Token_Grabber {
    meta:
        category = "Spyware"
        severity = "High"
        description = "Discord token grabber extracting Local Storage leveldb tokens"
    strings:
        $d1 = "dQw4w9WgXcQ:" ascii wide
        $d2 = "\\discord\\Local Storage\\leveldb" ascii wide nocase
        $d3 = "discordcanary" ascii wide nocase
        $d4 = "discordptb" ascii wide nocase
        $w1 = "discord.com/api/webhooks/" ascii wide nocase
        $w2 = "api.telegram.org/bot" ascii wide nocase
        $w3 = "discordapp.com/api/webhooks/" ascii wide nocase
    condition:
        (2 of ($d*)) and (1 of ($w*))
}

rule Stealer_Crypto_Wallet_Exfil {
    meta:
        category = "Spyware"
        severity = "High"
        description = "Cryptocurrency desktop wallet harvester (Exodus, Electrum, Atomic, Metamask)"
    strings:
        $w1 = "\\Exodus\\exodus.wallet" ascii wide nocase
        $w2 = "\\Electrum\\wallets" ascii wide nocase
        $w3 = "\\atomic\\Local Storage\\leveldb" ascii wide nocase
        $w4 = "\\Ethereum\\keystore" ascii wide nocase
        $w5 = "wallet.dat" ascii wide nocase
        $e1 = "api.telegram.org/bot" ascii wide nocase
        $e2 = "discord.com/api/webhooks/" ascii wide nocase
        $e3 = "multipart/form-data" ascii wide nocase
    condition:
        (3 of ($w*)) and (1 of ($e*))
}

rule RAT_AsyncRAT_Indicators {
    meta:
        category = "Backdoor"
        severity = "Critical"
        description = "AsyncRAT remote access trojan configuration and client strings"
    strings:
        $s1 = "AsyncClient" ascii wide
        $s2 = "AsyncMutex_" ascii wide
        $s3 = "Pastebin" ascii wide
        $s4 = "Anti_Analysis" ascii wide
        $s5 = "CheckRemoteDebuggerPresent" ascii
        $s6 = "HWID" ascii wide
        $s7 = "SendSync" ascii wide
    condition:
        ($s1 and $s2) or (4 of them)
}

rule RAT_Remcos_Indicators {
    meta:
        category = "Backdoor"
        severity = "Critical"
        description = "Remcos RAT surveillance and remote control markers"
    strings:
        $s1 = "Remcos_Mutex_Inj" ascii wide
        $s2 = "Breaking-Security.Net" ascii wide
        $s3 = "Remcos v" ascii wide
        $s4 = "Watchdog" ascii wide
        $s5 = "Keylogger" ascii wide nocase
        $s6 = "Offline Keylogger" ascii wide nocase
    condition:
        (1 of ($s1, $s2, $s3)) and (1 of ($s4, $s5, $s6))
}

rule RAT_NjRAT_Bladabindi {
    meta:
        category = "Backdoor"
        severity = "Critical"
        description = "NjRAT / Bladabindi command protocol and persistence strings"
    strings:
        $s1 = "netsh firewall add allowedprogram" ascii wide nocase
        $s2 = "cmd.exe /c ping 0 -n 2 & del" ascii wide nocase
        $s3 = "SEE_MASK_NOZONECHECKS" ascii wide
        $s4 = "|'|'|" ascii wide
        $s5 = "njq8" ascii wide
    condition:
        3 of them
}

rule RAT_AgentTesla_Keylogger {
    meta:
        category = "Spyware"
        severity = "Critical"
        description = "AgentTesla keylogger and SMTP/FTP credential exfiltration strings"
    strings:
        $s1 = "smtp.gmail.com" ascii wide nocase
        $s2 = "GetKeyboardState" ascii
        $s3 = "SetWindowsHookEx" ascii
        $s4 = "GetClipboardData" ascii
        $s5 = "SmtpClient" ascii wide
        $s6 = "PasswordDeriveBytes" ascii wide
        $s7 = "Opera\\Opera Stable\\Login Data" ascii wide nocase
    condition:
        5 of them
}

rule C2_CobaltStrike_Beacon_Indicators {
    meta:
        category = "Backdoor"
        severity = "Critical"
        description = "Cobalt Strike Beacon staging and reflective loader indicators"
    strings:
        $s1 = "%s as %s\\%s: %d" ascii
        $s2 = "beacon.dll" ascii nocase
        $s3 = "beacon.x64.dll" ascii nocase
        $s4 = "ReflectiveLoader" ascii
        $s5 = "\\\\.\\pipe\\MSSE-%d-server" ascii
        $s6 = "\\\\.\\pipe\\postex_" ascii
        $s7 = "Started service %s on %s" ascii
    condition:
        2 of them
}

rule C2_Metasploit_Meterpreter_Indicators {
    meta:
        category = "Backdoor"
        severity = "Critical"
        description = "Metasploit Meterpreter payload and reflective DLL markers"
    strings:
        $s1 = "metsrv.dll" ascii wide nocase
        $s2 = "ext_server_stdapi" ascii
        $s3 = "ext_server_priv" ascii
        $s4 = "ReflectiveLoader" ascii
        $s5 = "stdapi_sys_process_execute" ascii
    condition:
        2 of them
}

rule C2_Sliver_Implant_Indicators {
    meta:
        category = "Backdoor"
        severity = "Critical"
        description = "Sliver C2 Go implant internal package paths"
    strings:
        $s1 = "github.com/bishopfox/sliver/implant" ascii
        $s2 = "sliverpb.Register" ascii
        $s3 = "sliverpb.BeaconRegister" ascii
        $s4 = "sliverpb.ExecuteAssemblyReq" ascii
    condition:
        2 of them
}

rule CredDump_Mimikatz_Sekurlsa {
    meta:
        category = "Spyware"
        severity = "Critical"
        description = "Mimikatz credential dumping tool strings"
    strings:
        $s1 = "sekurlsa::logonpasswords" ascii wide nocase
        $s2 = "lsadump::sam" ascii wide nocase
        $s3 = "kerberos::golden" ascii wide nocase
        $s4 = "gentilkiwi" ascii wide nocase
        $s5 = "privilege::debug" ascii wide nocase
        $s6 = "mimidrv.sys" ascii wide nocase
    condition:
        2 of them
}

rule CredDump_LaZagne_MultiBrowser {
    meta:
        category = "Spyware"
        severity = "High"
        description = "LaZagne password recovery framework signatures"
    strings:
        $s1 = "lazagne.softwares" ascii
        $s2 = "runLaZagne" ascii
        $s3 = "creddump7" ascii
        $s4 = "hashdump" ascii
    condition:
        2 of them
}

rule CredDump_LSASS_MiniDump_Abuse {
    meta:
        category = "Spyware"
        severity = "Critical"
        description = "LSASS process memory dumping technique (comsvcs.dll / MiniDumpWriteDump)"
    strings:
        $a1 = "comsvcs.dll" ascii wide nocase
        $a2 = "MiniDump" ascii wide nocase
        $a3 = "lsass" ascii wide nocase
        $b1 = "MiniDumpWriteDump" ascii
        $b2 = "SeDebugPrivilege" ascii wide
        $b3 = "OpenProcess" ascii
    condition:
        ($a1 and $a2 and $a3) or ($b1 and $b2 and $b3 and $a3)
}

rule Evasion_AMSI_ETW_Patch {
    meta:
        category = "Exploit"
        severity = "Critical"
        description = "AMSI or ETW in-memory security telemetry patching"
    strings:
        $amsi1 = "AmsiScanBuffer" ascii wide
        $amsi2 = "AmsiOpenSession" ascii wide
        $etw1 = "EtwEventWrite" ascii wide
        $vp = "VirtualProtect" ascii wide
        $patch1 = { B8 57 00 07 80 C3 }
        $patch2 = { 31 C0 C3 }
        $amsi_ps1 = "amsiInitFailed" ascii wide nocase
        $amsi_ps2 = "AmsiUtils" ascii wide nocase
    condition:
        ($amsi_ps1 and $amsi_ps2) or
        (($amsi1 or $amsi2) and $vp and $patch1) or
        ($etw1 and $vp and $patch2)
}

rule Injection_Reflective_Process_Hollowing {
    meta:
        category = "Trojan"
        severity = "High"
        description = "Process hollowing / reflective memory injection API chain"
    strings:
        $a1 = "NtUnmapViewOfSection" ascii
        $a2 = "ZwUnmapViewOfSection" ascii
        $b1 = "VirtualAllocEx" ascii
        $b2 = "WriteProcessMemory" ascii
        $b3 = "SetThreadContext" ascii
        $b4 = "ResumeThread" ascii
    condition:
        (1 of ($a*)) and $b1 and $b2 and ($b3 or $b4)
}

rule Injection_Classic_APC_Queue {
    meta:
        category = "Trojan"
        severity = "High"
        description = "Early Bird / QueueUserAPC remote shellcode injection API chain"
    strings:
        $a1 = "VirtualAllocEx" ascii
        $a2 = "WriteProcessMemory" ascii
        $a3 = "QueueUserAPC" ascii
        $a4 = "ResumeThread" ascii
        $a5 = "CreateProcessA" ascii
        $a6 = "CreateProcessW" ascii
    condition:
        $a1 and $a2 and $a3 and $a4 and (1 of ($a5, $a6))
}

rule Privilege_UAC_Bypass_Fodhelper {
    meta:
        category = "Exploit"
        severity = "High"
        description = "Windows UAC bypass via ms-settings / fodhelper / eventvwr registry hijack"
    strings:
        $r1 = "Software\\Classes\\ms-settings\\Shell\\Open\\command" ascii wide nocase
        $r2 = "Software\\Classes\\mscfile\\shell\\open\\command" ascii wide nocase
        $r3 = "DelegateExecute" ascii wide
        $e1 = "fodhelper.exe" ascii wide nocase
        $e2 = "computerdefaults.exe" ascii wide nocase
        $e3 = "eventvwr.exe" ascii wide nocase
    condition:
        (1 of ($r1, $r2)) and ($r3 or 1 of ($e*))
}

rule Dropper_PowerShell_Hidden_Cradle {
    meta:
        category = "Trojan"
        severity = "High"
        description = "Hidden PowerShell download-and-execute cradle script"
    strings:
        $h1 = "-WindowStyle Hidden" ascii wide nocase
        $h2 = "-w hidden" ascii wide nocase
        $h3 = "-ep bypass" ascii wide nocase
        $h4 = "-ExecutionPolicy Bypass" ascii wide nocase
        $d1 = "DownloadString(" ascii wide nocase
        $d2 = "DownloadFile(" ascii wide nocase
        $d3 = "Invoke-WebRequest" ascii wide nocase
        $x1 = "Invoke-Expression" ascii wide nocase
        $x2 = "IEX(" ascii wide nocase
        $x3 = "IEX (" ascii wide nocase
    condition:
        (1 of ($h*)) and (1 of ($d*)) and (1 of ($x*))
}

rule Dropper_MSHTA_VBScript_Shell {
    meta:
        category = "Trojan"
        severity = "High"
        description = "HTA / VBScript shell execution with network download"
    strings:
        $s1 = "WScript.Shell" ascii wide nocase
        $s2 = "MSXML2.XMLHTTP" ascii wide nocase
        $s3 = "ADODB.Stream" ascii wide nocase
        $s4 = "SaveToFile" ascii wide nocase
        $s5 = "CreateObject" ascii wide nocase
    condition:
        4 of them
}

rule Miner_XMRig_Stratum_Config {
    meta:
        category = "PUA"
        severity = "Medium"
        description = "Hidden cryptocurrency miner (XMRig / RandomX Stratum pool) configuration"
    strings:
        $m1 = "stratum+tcp://" ascii wide nocase
        $m2 = "stratum+ssl://" ascii wide nocase
        $m3 = "donate-level" ascii wide
        $m4 = "rx/0" ascii wide
        $m5 = "xmrig" ascii wide nocase
        $m6 = "cryptonight" ascii wide nocase
    condition:
        (1 of ($m1, $m2)) and (2 of ($m3, $m4, $m5, $m6))
}

rule WebShell_PHP_ASPX_Backdoor {
    meta:
        category = "Backdoor"
        severity = "High"
        description = "PHP or ASPX web shell remote command execution backdoor"
    strings:
        $p1 = "eval(base64_decode($_POST" ascii nocase
        $p2 = "eval(base64_decode($_REQUEST" ascii nocase
        $p3 = "system($_GET[" ascii nocase
        $p4 = "shell_exec($_POST[" ascii nocase
        $a1 = "ProcessStartInfo(\"cmd.exe\"" ascii nocase
        $a2 = "Request.Form[" ascii nocase
        $a3 = "RedirectStandardOutput" ascii nocase
    condition:
        (1 of ($p*)) or ($a1 and $a2 and $a3)
}

rule Persistence_Schtasks_Hidden_Payload {
    meta:
        category = "Trojan"
        severity = "High"
        description = "Scheduled task persistence executing encoded PowerShell or MSHTA"
    strings:
        $t1 = "schtasks" ascii wide nocase
        $t2 = "/create" ascii wide nocase
        $p1 = "-EncodedCommand" ascii wide nocase
        $p2 = "mshta http" ascii wide nocase
        $p3 = "wscript" ascii wide nocase
        $p4 = "powershell" ascii wide nocase
        $p5 = "/sc onlogon" ascii wide nocase
        $p6 = "/sc minute" ascii wide nocase
    condition:
        $t1 and $t2 and (1 of ($p1, $p2, $p3, $p4)) and (1 of ($p5, $p6, $p1, $p2))
}

rule ReverseShell_PowerShell_TcpClient {
    meta:
        category = "Backdoor"
        severity = "Critical"
        description = "Interactive PowerShell reverse TCP shell script"
    strings:
        $s1 = "System.Net.Sockets.TCPClient" ascii wide nocase
        $s2 = "GetStream()" ascii wide nocase
        $s3 = "iex " ascii wide nocase
        $s4 = "Invoke-Expression" ascii wide nocase
        $s5 = "ASCIIEncoding" ascii wide nocase
    condition:
        $s1 and $s2 and (1 of ($s3, $s4, $s5))
}
