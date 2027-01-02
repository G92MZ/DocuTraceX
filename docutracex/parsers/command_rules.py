"""What a Windows command line does, whoever launches it: PowerShell, a batch file, VBScript, JScript, Python, a shortcut or
an installer.

The same ``reg add``, ``certutil`` or ``vssadmin`` means the same in all of them, so these rules are written once and
:mod:`script_rules` applies them to every language that can start a command. Each one is
``(id, severity, ATT&CK, tag, label, regex)``; the tag says what it is for in an attack (see ``script_rules.TAGS``).

How the severity is chosen:

- **high**: it has hardly any legitimate use as written (dumping LSASS, deleting the shadow copies, ``mshta http://…``);
- **medium**: administrators and installers do it too (a scheduled task, ``curl -o``, a firewall rule);
- **low**: context — what a command queries, that a tool is mentioned."""

from __future__ import annotations

_Q = r"[\"'`,+()\s]"                                    # what can stand between a program and its arguments, in any language


def _x(names: str) -> str:
    """The program, with or without path, extension and quotes, and at least one separator after it."""
    return rf"(?<![\w-])(?:{names})(?:\.exe|\.com)?{_Q}+"


_HKLM = r"(?:HKLM|HKEY_LOCAL_MACHINE)(?::|64)?"
_S = r"[\\/]+"                                          # a path separator, doubled or not
# folders where a user can write: legitimate programs are seldom started from there by a command line
_LOOSE = (r"(?:%(?:temp|tmp|appdata|localappdata|public|programdata|userprofile)%|\$env:(?:temp|tmp|appdata|localappdata|public|"
          rf"programdata|userprofile)|{_S}(?:temp|appdata|programdata|perflogs){_S}|{_S}users{_S}public{_S})")
_HOSTS = r"(?:powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|cmd(?:\.exe)?\s+/[ck]|bitsadmin|certutil|msbuild|installutil)"
# writing to the registry, in the ways each language does it
_REGSET = (r"(?:\breg(?:\.exe)?[\"']*\s+add\b|\bRegWrite\b|\b(?:New|Set)-ItemProperty\b|\bNew-Item\b|\bSetValue(?:Ex)?\w*\b|"
           r"\bSet(?:String|DWORD|ExpandedString)Value\b|\bsp\s|\[Microsoft\.Win32\.Registry)")
_AV_SERVICES = (r"(?:WinDefend|WdNisSvc|WdFilter|WdBoot|Sense|SecurityHealthService|wscsvc|MsSense|Sysmon(?:64|Drv)?|EventLog|"
                r"MBAMService|McAfee\w*|ekrn|avp|SepMasterService|McShield|CSFalconService|SentinelAgent|CylanceSvc|SAVService|TmCCSF|bdservicehost)")
_AV_PROCESSES = (r"(?:MsMpEng|MsSense|SecurityHealth\w*|NisSrv|avastui|avgui|avp|ekrn|egui|bdagent|mbam\w*|mcshield|ccSvcHst|SophosUI|"
                 r"SentinelAgent|CSFalcon\w*|cb|CylanceUI|sysmon(?:64)?)")

DEFENDER_OFF = (r"\bSet-MpPreference\b[^\n]{0,200}-(?:Disable\w+|MAPSReporting|SubmitSamplesConsent|\w+ThreatDefaultAction|"
                r"PUAProtection|EnableControlledFolderAccess|EnableNetworkProtection)|"
                r"\b(?:Add|Set)-MpPreference\b[^\n]{0,200}-Exclusion\w+|\b(?:MSFT_MpPreference|PS_MpPreference)\b|"
                rf"{_REGSET}[^\n]{{0,200}}Windows Defender[^\n]{{0,200}}(?:Disable\w+|TamperProtection|Exclusions|SpynetReporting|"
                r"SubmitSamplesConsent)|MpCmdRun[^\n]{0,30}-RemoveDefinitions|DisableRealtimeMonitoring|DisableIOAVProtection|"
                r"DisableBehaviorMonitoring|Uninstall-WindowsFeature[^\n]{0,60}Defender|"
                r"/Disable-Feature\b[^\n]{0,40}Windows-Defender|\bsysmon(?:64)?(?:\.exe)?\s+-u\b|\bschtasks\b[^\n]{0,40}/(?:delete|change)\b"
                r"[^\n]{0,80}Windows Defender|"
                rf"(?:\bsc(?:\.exe)?\s+(?:stop|delete|config)|\bnet1?\s+stop|\bStop-Service\b[^\n]{{0,20}}|"
                rf"\bSet-Service\b[^\n]{{0,40}})\s*[\"']?{_AV_SERVICES}\b|"
                rf"(?:\btaskkill\b[^\n]{{0,80}}|\bStop-Process\b[^\n]{{0,60}}){_AV_PROCESSES}\b")

RULES: list[tuple[str, str, str, str, str, str]] = [
    # ---- credentials ---------------------------------------------------------------------------------------------------
    ("cmd_lsass_dump", "high", "T1003.001", "cred", "dumps the memory of LSASS (passwords and hashes)",
     r"\bprocdump(?:64)?\b[^\n]{0,80}\blsass|\blsass(?:\.exe)?\b[^\n]{0,80}\.dmp\b|comsvcs(?:\.dll)?[\s,\"']+(?:MiniDump|#\+?0*24)|"
     r"\b(?:nanodump|dumpert|handlekatz|safetydump|sharpdump)\b|\bOut-Minidump\b|\bMiniDumpWriteDump\b[^\n]{0,200}lsass"),
    ("cmd_registry_hives", "high", "T1003.002", "cred", "copies the SAM / SECURITY hives (local password hashes)",
     rf"\breg(?:\.exe)?[\"']*\s+(?:save|export)\s+[\"']?{_HKLM}\\+(?:SAM|SECURITY)\b|"
     rf"(?:HarddiskVolumeShadowCopy[^\s\"']*|system32){_S}config{_S}(?:SAM|SECURITY)\b"),
    ("cmd_ntds", "high", "T1003.003", "cred", "takes the Active Directory database (ntds.dit)",
     r"\bntds\.dit\b|\bntdsutil\b[^\n]{0,160}\b(?:ifm|ntds|dsrm)\b"),
    ("cmd_shadow_copy", "medium", "T1003.003", "cred", "creates or reads a volume shadow copy (a way to locked files)",
     r"\bvssadmin(?:\.exe)?\s+create\s+shadow|\bshadowcopy\s+call\s+create|\bdiskshadow(?:\.exe)?\s+[/-]s\b|"
     r"GLOBALROOT\\+Device\\+HarddiskVolumeShadowCopy|win32_shadowcopy[^\n]{0,60}\.Create\b|"
     r"\besentutl(?:\.exe)?\b[^\n]{0,60}/vss\b"),
    ("cmd_credential_tool", "high", "T1003", "cred", "names a credential-theft tool or one of its commands",
     r"\bmimikatz\b|\bsekurlsa::|\blsadump::|\bkerberos::|\bprivilege::debug\b|\bInvoke-(?:Mimikatz|Kerberoast|NinjaCopy|"
     r"DCSync|SMBExec|WMIExec|TheHash|DomainPasswordSpray|MSOLSpray|InternalMonologue)\b|\blazagne\b|\bpypykatz\b|\bgsecdump\b|"
     r"\brubeus(?:\.exe)?\b|\bsharp(?:dpapi|chrome|web|roast|secdump)\b|\bkerbrute\b|\bsecretsdump\b|\bcrackmapexec\b|"
     r"\bGet-ADReplAccount\b|\bpwdump\d*\b|\bpetitpotam\b|\bAADInternals\b|\bmicroburst\b|\bGet-GPPPassword\b|"
     r"\b(?:juicy|god|rogue|sweet|efs)potato\w*\b|\bprintspoofer\b|\bpowersploit\b|\bpowerup\.ps1\b|\bkekeo\b"),
    ("cmd_kerberoast", "high", "T1558.003", "cred", "asks for service tickets to crack them (Kerberoasting)",
     r"\bKerberosRequestorSecurityToken\b"),
    ("cmd_network_provider", "high", "T1556.008", "cred", "adds a network provider: it receives the passwords typed at sign-in",
     rf"{_REGSET}[^\n]{{0,200}}\\+(?:NetworkProvider\\+Order\b|\w+\\+NetworkProvider\b)"),
    ("cmd_saved_credentials", "medium", "T1552", "cred", "lists saved passwords (Credential Manager, Wi-Fi, GPP, unattended setup)",
     r"\bcmdkey(?:\.exe)?\s+/list|\bvaultcmd(?:\.exe)?\s+/list|\bwlan\s+show\s+profiles?\b[^\n]{0,80}key\s*=\s*clear|"
     r"\bfindstr\b[^\n]{0,80}\bcpassword\b|\breg(?:\.exe)?\s+query\b[^\n]{0,120}(?:/f\s+password\b|SimonTatham\\+PuTTY|"
     rf"WinSCP|RealVNC|TightVNC)|(?:Panther|sysprep){_S}(?:Unattend{_S})?(?:unattend|autounattend|sysprep)\.(?:xml|inf)|"
     r"Microsoft\\+(?:Credentials|Vault|Protect)\\|\.kdbx\b|ConsoleHost_history\.txt|"
     r"\bappcmd(?:\.exe)?\b[^\n]{0,60}\bapppool\b[^\n]{0,60}(?:/text|/@t|/config)"),
    ("cmd_browser_data", "high", "T1555.003", "cred", "reaches for the passwords or cookies browsers keep",
     rf"(?:Chrome|Edge|Brave-Browser|Chromium|Opera(?: Stable)?|Vivaldi|YandexBrowser|User Data)[^\n]{{0,80}}{_S}(?:Login Data|"
     r"Local State|Web Data|Cookies)\b|\b(?:logins\.json|key[34]\.db|signons\.sqlite)\b|\bmoz_logins\b|"
     r"\bSELECT\b[^\n]{0,80}\bpassword_value\b|\bencrypted_value\b[^\n]{0,80}\bcookies\b"),
    ("cmd_wallets", "high", "T1005", "cred", "reaches for cryptocurrency wallets",
     r"\bwallet\.dat\b|\bnkbihfbeogaeaoehlefnkodbefgpgknn\b|\bbfnaelmomeimhlpmgjnjophhpkkoljpa\b|"
     rf"{_S}(?:Exodus{_S}exodus\.wallet|Electrum{_S}wallets|Ledger Live|atomic{_S}Local Storage|Coinomi{_S}Coinomi{_S}wallets)"),
    ("cmd_wdigest", "high", "T1112", "cred", "makes Windows keep or accept weaker credentials (WDigest, LSA protection, Restricted Admin)",
     rf"{_REGSET}[^\n]{{0,240}}(?:UseLogonCredential[^\n]{{0,40}}\b1\b|DisableRestrictedAdmin[^\n]{{0,40}}\b0\b|"
     r"RunAsPPL[^\n]{0,40}\b0\b|LmCompatibilityLevel[^\n]{0,40}\b[0-2]\b)"),

    # ---- defences, logs and recovery -----------------------------------------------------------------------------------
    ("cmd_defender_off", "high", "T1685", "evade", "turns off or excludes from the antivirus", DEFENDER_OFF),
    ("cmd_firewall_off", "high", "T1686.003", "evade", "turns the firewall off",
     r"\bnetsh\b[^\n]{0,60}\b(?:advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+(?:mode\s*=\s*)?disable)|"
     r"\bSet-NetFirewallProfile\b[^\n]{0,120}-Enabled\s+[\"']?\$?False|"
     rf"{_REGSET}[^\n]{{0,200}}(?:FirewallPolicy|WindowsFirewall)\\+\w+Profile[^\n]{{0,60}}EnableFirewall[^\n]{{0,40}}\b0\b"),
    ("cmd_firewall_rule", "medium", "T1686.003", "evade", "opens the firewall for a program or port",
     r"\bnetsh\b[^\n]{0,40}\bfirewall\b[^\n]{0,60}\badd\s+(?:rule|allowedprogram|portopening)\b|\bNew-NetFirewallRule\b"),
    ("cmd_logging_off", "high", "T1685.001", "evade", "turns off the event log, auditing or script logging",
     r"\bauditpol(?:\.exe)?\b[^\n]{0,20}/(?:clear|remove)|\bauditpol\b[^\n]{0,160}/success:disable|"
     r"\bwevtutil(?:\.exe)?\s+(?:sl|set-log)\b[^\n]{0,120}/e(?:nabled)?:false|\blogman(?:\.exe)?\s+(?:stop|delete|update)\b[^\n]{0,80}EventLog|"
     rf"{_REGSET}[^\n]{{0,240}}(?:EnableScriptBlockLogging|EnableModuleLogging|EnableTranscripting|AmsiEnable|"
     r"ProcessCreationIncludeCmdLine_Enabled|ETWEnabled|Autologger\\+(?:EventLog|Defender)[^\n]{0,120}\b(?:Start|Enabled)|"
     r"WINEVT\\+Channels\\+[^\n]{0,120}\bEnabled)\b[^\n]{0,40}\b0\b|\bfltmc(?:\.exe)?\s+unload\b"),
    ("cmd_clear_security_log", "high", "T1685.005", "evade", "wipes the event logs",
     r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|\bfor\b[^\n]{0,60}\bwevtutil\b[^\n]{0,60}\b(?:cl|clear-log)\b|"
     r"\bClear-EventLog\b[^\n]{0,60}\bSecurity\b|\bfsutil(?:\.exe)?\s+usn\s+deletejournal\b"),
    ("cmd_recovery_off", "high", "T1490", "impact", "destroys backups or recovery options (ransomware)",
     r"\bvssadmin(?:\.exe)?\s+(?:delete\s+shadows|resize\s+shadowstorage)|\bshadowcopy\b[^\n]{0,80}\bdelete\b|"
     r"win32_shadowcopy[^\n]{0,120}\b(?:Delete|Remove-WmiObject|Remove-CimInstance|rwmi)\b|\bbcdedit\b[^\n]{0,80}"
     r"(?:recoveryenabled\s+(?:no|off)|bootstatuspolicy\s+ignoreallfailures)|\bwbadmin(?:\.exe)?\s+(?:delete|disable)\b|"
     r"\breagentc(?:\.exe)?\s+/disable|\bschtasks\b[^\n]{0,60}/change\b[^\n]{0,80}SystemRestore[^\n]{0,40}/disable|"
     rf"{_REGSET}[^\n]{{0,200}}SystemRestore[^\n]{{0,60}}Disable(?:SR|Config)|\bDisable-ComputerRestore\b"),
    ("cmd_unsigned_drivers", "high", "T1553.006", "evade", "lets Windows load unsigned drivers",
     r"\bbcdedit\b[^\n]{0,60}\b(?:testsigning\s+on|nointegritychecks\s+(?:on|1)|loadoptions\s+\w*DISABLE_INTEGRITY)"),
    ("cmd_policy_lock", "medium", "T1112", "evade", "hides things from the user or takes tools away from them (registry policies)",
     rf"{_REGSET}[^\n]{{0,240}}\b(?:DisableRegistryTools|DisableTaskMgr|DisableCMD|DisableLockWorkstation|DisableChangePassword|NoRun|"
     r"NoControlPanel|NoFolderOptions|NoDesktop|NoViewContextMenu|NoClose|NoFind|NoLogOff|DisallowRun|RestrictRun|HideFileExt|ShowSuperHidden|"
     r"DisableNotificationCenter|DisableNotifications|Notification_Suppress|DisableEnhancedNotifications|DontShowUI|"
     r"Symlink\w+Evaluation|EnableSmartScreen|SmartScreenEnabled|SaveZoneInformation|MicrosoftRedirectionProgram)\b"),
    ("cmd_safe_mode", "high", "T1688", "evade", "prepares a start in Safe Mode, where security products do not load",
     rf"\bbcdedit\b[^\n]{{0,80}}\bsafeboot\b|{_REGSET}[^\n]{{0,120}}SafeBoot\\+(?:Minimal|Network)\\"),
    ("cmd_uac_bypass", "high", "T1548.002", "evade", "gets administrator rights without the UAC prompt, or turns UAC off",
     r"\\(?:ms-settings|mscfile|Folder|exefile|Launcher\.SystemSettings)\\+shell\\+(?:open|runas)\\+command\b|"
     rf"{_REGSET}[^\n]{{0,240}}(?:EnableLUA|ConsentPromptBehaviorAdmin|PromptOnSecureDesktop)[^\n]{{0,60}}\b0\b|"
     rf"{_REGSET}[^\n]{{0,120}}\bUACDisableNotify\b|"
     r"\bakagi(?:32|64)?\b|[A-Z]:\\+Windows \\+System32|\bSilentCleanup\b|"
     r"\bCurVer\b[^\n]{0,80}\bms-settings\b"),
    ("cmd_hidden_user", "high", "T1564.002", "evade", "hides an account from the sign-in screen",
     r"SpecialAccounts\\+UserList"),
    ("cmd_attrib_hide", "medium", "T1564.001", "evade", "hides files (attrib +h / +s, alternate streams)",
     r"\battrib(?:\.exe)?\s+(?:[+-][rash]\s+)*\+[hs]\b|\$index_allocation\b|"
     r"(?<![=\-])>\s*[\"']?(?:[a-z]:)?[^\s:\"'|<>?(){}=;,&]+\.\w{1,5}:[a-z][\w-]*(?:\.\w{1,5})?|"
     r"\b(?:Set|Add)-Content\b[^\n]{0,160}-Stream\b(?![^\n]{0,20}Zone\.Identifier)|\.Attributes\s*(?:\+?=|-bor)[^\n]{0,60}\bHidden\b"),
    ("cmd_mark_of_web", "medium", "T1553.005", "evade", "removes the mark of downloaded files or opens a disk image to avoid it",
     r"\bUnblock-File\b|\bZone\.Identifier\b|\bMount-DiskImage\b"),
    ("cmd_renamed_binary", "high", "T1036.003", "evade", "copies a Windows interpreter under another name",
     rf"\b(?:copy|xcopy|robocopy|Copy-Item|cp|CopyFile)\b[^\n]{{0,40}}(?:%(?:windir|systemroot)%|[a-z]:{_S}windows|\$env:\w+)[^\n]{{0,12}}"
     rf"(?:system32|syswow64){_S}(?:WindowsPowerShell{_S}v1\.0{_S})?(?:cmd|powershell|rundll32|regsvr32|mshta|certutil|wscript|cscript|"
     r"curl|bitsadmin)\.exe"),
    ("cmd_permissions", "medium", "T1222.001", "evade", "takes ownership of files or opens them to everyone",
     r"\bicacls\b[^\n]{0,160}/grant[^\n]{0,30}(?:Everyone|\*S-1-1-0|Todos|Users|\*S-1-5-32-545)\b|\btakeown(?:\.exe)?\s+/f\b|"
     r"\bcacls\b[^\n]{0,120}\s/p\s"),
    ("cmd_self_delete", "medium", "T1070.004", "evade", "deletes itself after running",
     r"\b(?:ping|timeout|choice|waitfor)\b[^\n]{0,120}&\s*(?:del|erase|rd|rmdir)\b|\b(?:del|erase)\b[^\n&]{0,30}%~(?:f|dpnx)?0|"
     r"\bRemove-Item\b[^\n]{0,60}\$(?:MyInvocation\.MyCommand\.(?:Path|Definition)|PSCommandPath)|"
     r"\bDeleteFile\s*\(?\s*WScript\.ScriptFullName"),

    # ---- persistence and accounts --------------------------------------------------------------------------------------
    ("cmd_autostart", "high", "T1547", "persist", "registers an autostart that few programs use (Winlogon, IFEO, AppInit, logon script…)",
     rf"{_REGSET}[^\n]{{0,240}}(?:\\+Winlogon\b[^\n]{{0,60}}\b(?:Shell|Userinit|Notify|Taskman)\b|"
     r"Image File Execution Options\\+[^\n]{0,80}\b(?:Debugger|GlobalFlag|VerifierDlls)\b|SilentProcessExit|AppInit_DLLs|AppCertDlls|"
     r"UserInitMprLogonScript|SCRNSAVE\.EXE|Installed Components\\+[^\n]{0,80}StubPath|Print\\+Monitors\\|Command Processor[^\n]{0,40}"
     r"AutoRun|BootExecute|BootVerificationProgram|COR_PROFILER|Office test\\+Special|Accessibility\\+ATs\\|"
     r"\\+Lsa\b[^\n]{0,60}(?:Security|Authentication|Notification) Packages|Wds\\+rdpwd|Terminal Server(?: Client)?\\+(?:Default\\+)?AddIns|ClxDllPath|"
     r"Windows Error Reporting\\+Hangs|\bSTARTUP-PATH\b|\bAutodialDLL\b|\bLsaDbExtPt\b|AppCompatFlags\\+(?:Custom|InstalledSDB)|User Shell Folders\b[^\n]{0,80}\bStartup\b|Outlook\\+WebView|Provisioning\\+Commands)"),
    ("cmd_open_command", "medium", "T1546.001", "persist", "changes the program that opens a type of file or a menu entry",
     rf"{_REGSET}[^\n]{{0,200}}\\+shell\\+[^\\\n]{{1,60}}\\+command\b|\bassoc\s+\.(?:hta|js|vbs|exe|bat|ps1)\s*="),
    ("cmd_root_cert", "medium", "T1553.004", "evade", "adds a certificate the computer will trust",
     r"\bcertutil(?:\.exe)?\b[^\n]{0,60}[-/]addstore\b[^\n]{0,40}\broot\b|\bImport-(?:Pfx)?Certificate\b[^\n]{0,200}\\+Root\b|"
     r"\bcertmgr(?:\.exe)?\b[^\n]{0,80}/add\b[^\n]{0,80}\broot\b"),
    ("cmd_shim", "medium", "T1546.011", "persist", "installs an application shim", r"\bsdbinst(?:\.exe)?[\"']*\s+[^\n]{0,200}\.sdb\b"),
    ("cmd_web_root", "medium", "T1505.003", "persist", "writes into the folder of a web server",
     rf"(?:\b(?:copy|xcopy|robocopy|move|Copy-Item|Out-File|Set-Content|curl|wget)\b|>)[^\n]{{0,240}}(?:inetpub{_S}wwwroot|{_S}htdocs{_S}|/var/www/)"),
    ("cmd_accessibility", "high", "T1546.008", "persist", "swaps an accessibility program for a shell (a console at the sign-in screen)",
     r"(?:\b(?:copy|move|ren|takeown|mklink|icacls|Copy-Item)\b|Image File Execution Options)[^\n]{0,160}\b(?:sethc|utilman|osk|"
     r"magnify|narrator|displayswitch|atbroker)\.exe"),
    ("cmd_com_hijack", "high", "T1546.015", "persist", "registers a COM server for the user (COM hijacking)",
     rf"{_REGSET}[^\n]{{0,60}}(?:HKCU|HKEY_CURRENT_USER):?\\+Software\\+Classes\\+(?:WOW6432Node\\+)?CLSID\\+[^\n]{{0,80}}"
     r"(?:InprocServer32|LocalServer32|TreatAs|ScriptletURL)"),
    ("cmd_startup_folder", "high", "T1547.001", "persist", "puts a file in the Startup folder",
     rf"(?:\b(?:copy|xcopy|move|robocopy|Copy-Item|Move-Item|CopyFile|CopyHere|Set-Content|Out-File|SaveToFile|CreateTextFile|"
     rf"CreateShortcut|DownloadFile|Invoke-WebRequest|curl)\b|>)[^\n]{{0,240}}(?:Start Menu{_S}Programs{_S}Startup{_S}|"
     r"shell:startup|SpecialFolders\s*\(\s*[\"'](?:AllUsers)?Startup|GetFolderPath\s*\(\s*[\"']Startup)"),
    ("cmd_task_loose", "high", "T1053.005", "persist", "scheduled task that runs a script host or a file from a user-writable folder",
     rf"\bschtasks(?:\.exe)?[\"']*\s+[^\n]{{0,60}}/create\b[^\n]{{0,400}}(?:{_HOSTS}|{_LOOSE}|https?://)|"
     rf"\bNew-ScheduledTaskAction\b[^\n]{{0,300}}(?:{_HOSTS}|{_LOOSE})"),
    ("cmd_task", "medium", "T1053.005", "persist", "creates a scheduled task",
     r"\bschtasks(?:\.exe)?[\"']*\s+[^\n]{0,60}/create\b|\bRegister-ScheduledTask\b|\bat(?:\.exe)?\s+\d{1,2}:\d{2}\s"),
    ("cmd_service_loose", "high", "T1543.003", "persist", "service that runs a script host or a file from a user-writable folder",
     rf"\bsc(?:\.exe)?[\"']*\s+(?:\\\\\S+\s+)?(?:create|config)\b[^\n]{{0,120}}binpath\s*=[^\n]{{0,160}}(?:{_HOSTS}|{_LOOSE}|cmd\.exe|"
     rf"%comspec%)|\bNew-Service\b[^\n]{{0,240}}(?:{_HOSTS}|{_LOOSE})"),
    ("cmd_service", "medium", "T1543.003", "persist", "creates a service",
     r"\bsc(?:\.exe)?[\"']*\s+(?:\\\\\S+\s+)?create\s+[^\n]{0,120}binpath\s*=|"
     rf"{_REGSET}[^\n]{{0,160}}\\+Services\\+[^\n]{{0,120}}\b(?:ImagePath|ServiceDll)\b"),
    ("cmd_service_hidden", "high", "T1564", "evade", "changes the permissions of a service so that it cannot be seen or stopped",
     r"\bsc(?:\.exe)?[\"']*\s+(?:\\\\\S+\s+)?sdset\s"),
    ("cmd_bits_job", "high", "T1197", "persist", "BITS job that runs a program when it ends",
     r"\bbitsadmin(?:\.exe)?\b[^\n]{0,120}/SetNotifyCmdLine|\bSet-BitsTransfer\b[^\n]{0,120}-NotifyCmdLine"),
    ("cmd_admin_account", "high", "T1136.001", "persist", "adds an account to the administrators or remote-desktop users",
     r"\bnet1?(?:\.exe)?\s+(?:localgroup|group)\s+[\"']?(?:admini\w*|domain admins|remote desktop users|usuarios de escritorio remoto)"
     r"[\"']?\s+[^\n]{0,80}/add|\bAdd-LocalGroupMember\b[^\n]{0,80}\b(?:Admini\w+|Remote Desktop Users|S-1-5-32-544)\b"),
    ("cmd_new_account", "medium", "T1136.001", "persist", "creates or activates an account",
     r"\bnet1?(?:\.exe)?\s+user\s+[^\n]{0,80}(?:/add\b|/active:yes)|\bNew-LocalUser\b|\bNew-ADUser\b"),

    # ---- remote access, movement and way out ---------------------------------------------------------------------------
    ("cmd_rdp_open", "medium", "T1021.001", "lateral", "opens Remote Desktop",
     rf"{_REGSET}[^\n]{{0,200}}(?:fDenyTSConnections|UserAuthentication|fSingleSessionPerUser|fAllowToGetHelp)\b|"
     r"\brdtoggle\b[^\n]{0,60}SetAllowTSConnections|\btscon(?:\.exe)?\s+\d+\s+/dest"),
    ("cmd_remote_tool", "high", "T1219", "lateral", "installs a remote-access program for unattended use",
     r"\banydesk(?:\.exe)?\b[^\n]{0,120}--(?:install|set-password|start-with-win)|\bteamviewer\w*\b[^\n]{0,80}\bassign\b|"
     r"\brustdesk(?:\.exe)?\b[^\n]{0,80}--(?:password|silent-install|config)|\bmsiexec\b[^\n]{0,200}(?:screenconnect|atera|splashtop|"
     r"ninjarmm|tacticalrmm|connectwisecontrol|IntegratorLogin)"),
    ("cmd_remote_exec", "high", "T1021.002", "lateral", "runs commands on another computer",
     r"\b(?:psexec(?:64|svc)?|paexec|remcom)(?:\.exe)?[\"']*\s+[^\n]{0,40}\\\\\S|\bwmic(?:\.exe)?\b[^\n]{0,40}/node:|"
     r"\bwinrs(?:\.exe)?\s+[/-]r(?:emote)?:|\bschtasks\b[^\n]{0,40}/s\s+(?!ystem)[^\n]{0,200}/create|MMC20\.Application|"
     r"\bGetTypeFromProgID\s*\([^\n)]{3,60},\s*[^\n)]{2,60}\)|\bevil-winrm\b|\bInvoke-(?:SMBExec|PsExec|DCOM)\b"),
    ("cmd_admin_share", "medium", "T1021.002", "lateral", "uses an administrative share of another computer",
     r"\\\\[\w.%$*-]+\\+(?:ADMIN|IPC|[A-Z])\$(?=[\\\s\"']|$)"),
    ("cmd_tunnel", "high", "T1572", "lateral", "opens a tunnel out of the network",
     r"\bnetsh\b[^\n]{0,40}\bportproxy\s+add\b|\bngrok(?:\.exe)?\s+(?:tcp|http|start|authtoken|config)\b|"
     r"\bchisel(?:\.exe)?\s+(?:client|server)\b|\bfrpc(?:\.exe)?\s+-c\b|\bligolo\b|\bplink(?:\.exe)?\b[^\n]{0,160}\s-R\s|"
     r"\bssh(?:\.exe)?\s+[^\n]{0,120}\s?-R\s+\S*\d+:|\bcloudflared(?:\.exe)?\s+[^\n]{0,60}\b(?:tunnel|access)\b"),
    ("cmd_ssh_password", "medium", "T1021.004", "lateral", "signs in by SSH with the password in the command (plink / pscp)",
     r"\b(?:plink|pscp|psftp|kitty)(?:\.exe)?[\"']*\s+[^\n]{0,160}\s-pw\s"),
    ("cmd_browser_control", "medium", "T1185", "cred", "starts a browser hidden, under remote control or with an added extension",
     r"--remote-debugging-(?:port|pipe)\b|--load-extension=|\b(?:chrome|msedge|brave)(?:\.exe)?\b[^\n]{0,200}--headless\b[^\n]{0,200}https?:"),
    ("cmd_exfil", "high", "T1567", "exfil", "sends files out (curl upload, rclone, scripted FTP)",
     r"\bcurl(?:\.exe)?\b[^\n]{0,240}\s(?:-T\s|--upload-file\b|-F\s*[\"']?\w+=@|--form\s+[\"']?\w+=@|(?:-d|--data(?:-binary)?)\s+[\"']?@)|"
     r"\brclone(?:\.exe)?\s+(?:copy|sync|move|config)\b|\bftp(?:\.exe)?\s+[^\n]{0,20}-s:|\bmegacmd\b|\bmega-put\b"),
    ("cmd_messenger_api", "high", "T1567.004", "exfil", "talks to a Telegram bot or a Discord webhook",
     r"api\.telegram\.org/bot|\bdiscord(?:app)?\.com/api/webhooks/"),
    ("cmd_dns_note", "medium", "T1102.001", "fetch", "reads the text records (TXT) of a domain through a web service, where some malware keeps the address of its server",
     r"\bdns_records\?type=TXT\b(?![^\n]{0,80}_acme)|\b(?:dns\.google/resolve|cloudflare-dns\.com/dns-query|1\.1\.1\.1/dns-query|dns\.quad9\.net\S{0,20}/dns-query)\?[^\s\"']{0,200}type=(?:TXT|16)\b"),
    ("cmd_paste_site", "medium", "T1102", "fetch", "takes data from a paste or raw-code site",
     r"\b(?:pastebin\.com/raw|paste\.ee/r|hastebin\.\w+/raw|rentry\.co/\S+/raw|ghostbin\.\w+|textbin\.net/raw|pastefy\.\w+/\S+/raw|"
     r"controlc\.com|transfer\.sh|file\.io|temp\.sh|catbox\.moe|0x0\.st|gofile\.io)\b"),
    ("cmd_archive_password", "medium", "T1560.001", "exfil", "packs files under a password",
     r"\b(?:rar|winrar|7z[ar]?|7-zip)(?:\.exe)?[\"']*\s+a\b[^\n]{0,240}\s-(?:hp|p)[^\s-]\S*"),

    # ---- downloads and execution through Windows' own programs ---------------------------------------------------------
    ("cmd_lolbin_download", "high", "T1105", "fetch", "downloads with a Windows program that is not meant for it",
     r"\bcertutil(?:\.exe)?\b[^\n]{0,80}[-/](?:urlcache|verifyctl|URL\b)|\bbitsadmin(?:\.exe)?\b[^\n]{0,160}/(?:transfer|addfile)|"
     r"\bMpCmdRun(?:\.exe)?\b[^\n]{0,80}-DownloadFile|\bcertreq(?:\.exe)?\b[^\n]{0,60}-Post\b[^\n]{0,80}https?:|"
     r"\bdesktopimgdownldr\b[^\n]{0,80}/lockscreenurl|\bfinger(?:\.exe)?\s+\S+@|\bIMEWDBLD(?:\.exe)?\b[^\n]{0,20}https?:|"
     r"\bhh(?:\.exe)?\s+https?:|\bsqlcmd\b[^\n]{0,20}-i\s+https?:|\bGfxDownloadWrapper\b|\bconfigsecuritypolicy\b[^\n]{0,40}https?:|"
     r"\bmsiexec(?:\.exe)?[\"']*\s+[^\n]{0,60}(?:/|-)(?:i|package|q\w*)\b[^\n]{0,60}https?:|\breplace(?:\.exe)?\s+\\\\"),
    ("cmd_download", "medium", "T1105", "fetch", "downloads a file (curl / wget / scp)",
     r"\bcurl(?:\.exe)?\b[^\n]{0,300}\s(?:-[a-zA-Z]*[oO]\b|--output\b|--remote-name\b)|\bwget(?:\.exe)?\s+[^\n]{0,60}(?:https?:|-O\b|\$|%)|"
     r"\b(?:pscp|scp|sftp)(?:\.exe)?\s+\S+@"),
    ("cmd_decode", "high", "T1140", "decode", "decodes a file with certutil",
     r"\bcertutil(?:\.exe)?\b[^\n]{0,40}[-/](?:decode|decodehex)\b"),
    ("cmd_lolbin_proxy", "high", "T1218", "run", "runs code through a signed Windows program",
     # rundll32 / regsvr32 / mshta with something that is not an ordinary DLL call
     r"\brundll32(?:\.exe)?[\"']*\s+[^\n]{0,40}(?:javascript:|vbscript:|url\.dll\s*,\s*(?:FileProtocolHandler|OpenURL)\b[^\n]{0,160}\.(?:exe|hta|jse?|vbs|bat|cmd|ps1|scr|pif)\b|"
     r"(?:ie)?advpack\.dll\s*,|syssetup\.dll\s*,|pcwutl\.dll\s*,|zipfldr\.dll\s*,\s*RouteTheCall|shell32\.dll\s*,\s*ShellExec_RunDLL|"
     r"setupapi\.dll\s*,\s*InstallHinfSection|dfshim\.dll\s*,\s*ShOpenVerbApplication|\\\\[\w.@-]+\\)|"
     rf"\brundll32(?:\.exe)?[\"']*\s+[^\n]{{0,60}}(?:{_LOOSE}|\.(?:dat|tmp|log|png|jpe?g|gif|txt|bin|cfg|ini)[\"']?\s*,|,\s*#\d)|"
     rf"\bregsvr32(?:\.exe)?[\"']*\s+[^\n]{{0,80}}(?:/i:\s*[\"']?(?:https?:|\\\\|\S+\.sct)|scrobj\.dll|{_LOOSE}|\.(?:dat|tmp|log|png|jpe?g|gif|txt|bin)\b)|"
     rf"\bmshta(?:\.exe)?[\"']*\s+[\"']?\s*(?:https?:|javascript:|vbscript:|about:|\\\\|{_LOOSE})|"
     # the rest of the family
     r"\binstallutil(?:\.exe)?\b[^\n]{0,80}/(?:logfile=|U\b)|\bodbcconf(?:\.exe)?\b[^\n]{0,60}(?:REGSVR|[-/][af]\b)|"
     r"\bcmstp(?:\.exe)?\b[^\n]{0,30}/(?:s|ni|au)\b|\bmavinject(?:\.exe)?\b[^\n]{0,40}/INJECTRUNNING|\bpcalua(?:\.exe)?\s+-a\b|"
     r"\bforfiles(?:\.exe)?\b[^\n]{0,160}/c\s+[\"']?[^\n]{0,20}(?:cmd|powershell|mshta|calc|rundll32|0x)|\bSyncAppvPublishingServer\b|"
     r"\bInfDefaultInstall(?:\.exe)?\s|\bwuauclt(?:\.exe)?\b[^\n]{0,40}/UpdateDeploymentProvider|\bRegister-CimProvider(?:\.exe)?\b[^\n]{0,20}-Path|"
     r"\bscriptrunner(?:\.exe)?\b[^\n]{0,20}-appvscript|\bconhost(?:\.exe)?[\"']*\s+(?:--headless\b|[\"']?\w+\.exe)|"
     r"\bwmic(?:\.exe)?\b[^\n]{0,160}/format:\s*[\"']?(?:https?:|\\\\|\S+\.xsl)|\bmsxsl(?:\.exe)?[\"']*\s|\bhh(?:\.exe)?\s+-decompile\b|\bpubprn\.vbs\b[^\n]{0,60}script:|"
     r"\bms-msdt:|\bmsdt(?:\.exe)?\b[^\n]{0,120}IT_BrowseForFile|\bgpscript(?:\.exe)?\s+/(?:logon|startup)|"
     r"\bcontrol(?:\.exe)?[\"']*\s+[^\n]{0,120}\.cpl\b(?=[^\n]{0,4}$)|\bcertoc(?:\.exe)?\b[^\n]{0,20}-LoadDLL|"
     r"\bDOTNET_STARTUP_HOOKS\s*=|\bie4uinit(?:\.exe)?\s+-BaseSettings|\bmicrosoft\.workflow\.compiler\b|"
     r"\bwlrmdr(?:\.exe)?\b[^\n]{0,80}\s-u\b|\bmofcomp(?:\.exe)?[\"']*\s+[^\n]{0,160}\.mof\b"),
    ("cmd_wmi_process", "high", "T1047", "run", "starts a process through WMI",
     r"\bwmic(?:\.exe)?\b[^\n]{0,80}\bprocess\s+call\s+[\"']?create\b|Win32_Process\b[^\n]{0,120}\bCreate\b|"
     r"\bManagement(?:Class|Path)\s*\(\s*[\"']Win32_Process\b|Win32_Product\b[^\n]{0,120}\bInstall\b|"
     r"\bInvoke-(?:Cim|Wmi)Method\b[^\n]{0,160}Win32_Process\b"),
    ("cmd_compile", "medium", "T1027.004", "run", "compiles code on the computer (csc, jsc, vbc, msbuild with a project)",
     r"\b(?:csc|jsc|vbc)(?:\.exe)?[\"']*\s+[^\n]{0,80}(?:/|-)(?:out|target|t)[:\s]|\bmsbuild(?:\.exe)?[\"']*\s+[^\n]{0,120}\.(?:xml|csproj|proj|targets)\b"),
    ("cmd_ps_payload", "high", "T1059.001", "run", "starts PowerShell with a hidden window, an encoded command or a download",
     r"(?<!completion )\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,400}(?:\s-e(?:c|nc\w*)?\s+[\"']?[A-Za-z0-9+/=]{16,}|FromBase64String|DownloadString|"
     r"DownloadFile|DownloadData|\biex\b|Invoke-Expression|\b(?:iwr|irm)\b\s*[\"'(]?\s*(?:-Uri\s+)?[\"']?(?:https?:|\w+\.\w)|"
     r"\s-w(?:in\w*)?\s+[\"']?(?:h\w*|1)\b)"),
    ("cmd_clickfix", "high", "T1204.004", "run", "command dressed up as a human check to be pasted (ClickFix)",
     r"(?:powershell|pwsh|mshta|cmd(?:\.exe)?\s+/c|msiexec|curl|rundll32|wscript|conhost)\b[^\n]{0,1500}(?:#|\brem\b|&&?\s*echo|<!--|::)\s*"
     r"[^\n]{0,60}(?:not a robot|no soy un robot|re?-?captcha|human verif\w*|verif\w+ (?:id|code|hash|complete)|cloudflare|"
     r"ray[ -]?id|security check)"),
    ("cmd_filefix", "high", "T1204.004", "run", "command that ends in the path of a document, the only part the address bar of the Explorer shows (FileFix)",
     r"\b(?:powershell|pwsh|mshta|cmd(?:\.exe)?\s+/c|msiexec|curl|rundll32|conhost)\b[^\n]{1,3000}?(?:#|;|&)\s*(?:rem\s+)?[\"']?(?:[A-Z]:\\|\\\\)[^\n\"'|<>*?]{3,240}\.(?:docx?|xlsx?|pptx?|pdf|txt|csv|zip|msg)[\"' \t]*$"),
    ("cmd_node_options", "high", "T1574", "persist", "makes every program of Node load a code that is in the address itself or in a loose file (NODE_OPTIONS)",
     rf"\bNODE_OPTIONS\b[^\n]{{0,40}}?(?:=|,|\s)\s*[\"'`]?[^\n]{{0,200}}?--(?:import|require|loader|experimental-loader)[\s=]+[\"']?(?:data:|https?:|{_LOOSE}|/tmp/|/var/tmp/|/dev/shm/)"),
    ("cmd_driver", "medium", "T1543.003", "evade", "installs a kernel driver (a vulnerable one turns off security products)",
     r"\bsc(?:\.exe)?[\"']*\s+create\b[^\n]{0,200}\btype\s*=\s*[\"']?kernel|\bpnputil(?:\.exe)?\b[^\n]{0,20}[/-](?:add-driver|i\b)"),

    # ---- discovery and collection --------------------------------------------------------------------------------------
    ("cmd_ad_recon", "high", "T1087.002", "recon", "maps the domain with an attacker's tool (AdFind, BloodHound, PowerView)",
     r"\badfind(?:\.exe)?[\"']*\s+-|\badfind\.exe\b|\b(?:sharp|soap|azure)?bloodhound\b|\bsharphound\b|\bsoaphound\b|\bpowerview\b|"
     r"\bsharpview\b|\bInvoke-(?:ShareFinder|UserHunter|ACLScanner|BloodHound)\b|\bGet-Domain(?:Trust|Computer|Controller|User)\b|"
     r"\btrustdmp\b|\badidnsdump\b|\btrufflesnout\b"),
    ("cmd_domain_query", "medium", "T1482", "recon", "asks about the domain, its trusts or its service accounts",
     r"\bnltest(?:\.exe)?\s+/(?:dclist|domain_trusts|all_trusts|trusted_domains|dsgetdc)|\bdsquery(?:\.exe)?\s|\bsetspn(?:\.exe)?\b[^\n]{0,60}-[QT]\b|"
     r"\b(?:csvde|ldifde)(?:\.exe)?\s+-f\b|\bnet1?(?:\.exe)?\s+(?:group|user|accounts)\b[^\n]{0,80}/dom\w*"),
    ("cmd_sniff", "medium", "T1040", "recon", "captures network traffic",
     r"\bnetsh\b[^\n]{0,20}\btrace\s+start\b|\bpktmon(?:\.exe)?\s+(?:start|filter\s+add)|\b(?:tshark|windump|dumpcap)(?:\.exe)?[\"']*\s+-i\b|"
     r"\bNew-NetEventSession\b"),
    ("cmd_port_scan", "medium", "T1046", "recon", "scans the network",
     r"\bnmap(?:\.exe)?\s+[-\d]|\bmasscan\b|\brustscan\b|\badvanced_(?:ip|port)_scanner\b|\bfor\s+/l\b[^\n]{0,60}\bping\b"),
    ("cmd_recon", "low", "T1082", "recon", "asks about the computer, the user or the network",
     r"\bwhoami\b|\bsysteminfo\b|\bipconfig\s+/all\b|\bnet1?(?:\.exe)?\s+(?:view|user|group|localgroup|accounts|share|session|start|config)\b|"
     r"\bquery\s+user\b|\bqwinsta\b|\btasklist\b|\barp\s+-a\b|\broute\s+print\b|\bnetstat\s+-\w|\bnltest\b|\bgpresult\b|\bhostname(?:\.exe)?\s*$|"
     r"\bschtasks\b[^\n]{0,20}/query|\bdriverquery\b|\bwmic(?:\.exe)?\b[^\n]{0,60}\bget\b|\breg(?:\.exe)?\s+query\b"),

    # ---- damage --------------------------------------------------------------------------------------------------------
    ("cmd_wipe", "high", "T1485", "impact", "wipes a disk, the free space or whole folders of the user",
     rf"\bformat(?:\.com)?\s+[a-z]:(?=\s|$)[^\n]{{0,60}}/[yqx]|\bcipher(?:\.exe)?\s+/w|\bdiskpart\b[^\n]{{0,40}}/s\b|"
     r"\b(?:rd|rmdir)\s+(?:/[sq]\s+){1,2}[\"']?(?:[a-z]:\\?[\"']?(?=\s|$|&)|%(?:userprofile|systemdrive|systemroot|windir)%[\"']?(?=\s|$|&))|"
     r"\b(?:del|erase)\s+(?:/[sfqa]\S*\s+){1,4}[\"']?(?:[a-z]:\\\*|%(?:userprofile|systemdrive|systemroot)%\\\*)|"
     r"\bClear-Disk\b|\\\\\.\\PhysicalDrive\d[^\n]{0,80}\b(?:Write|WriteFile)\b"),
    ("cmd_ransom_note", "high", "T1486", "impact", "leaves a ransom note",
     r"\b(?:your|all (?:of )?your|sus|tus)\s+(?:\w+\s+){0,3}(?:files|archivos|data|network)\s+(?:\w+\s+){0,3}(?:encrypted|cifrad\w+|locked)\b|"
     r"\b(?:HOW_TO_DECRYPT|DECRYPT_(?:FILES|INSTRUCTIONS)|RESTORE[-_]FILES|README_FOR_DECRYPT|YOUR_FILES)\b"),
    ("cmd_kill_services", "medium", "T1489", "impact", "stops databases or backup services (what ransomware does before encrypting)",
     r"(?:\bnet1?(?:\.exe)?\s+stop|\bsc(?:\.exe)?\s+(?:stop|config)|\btaskkill\b[^\n]{0,40}/im|\bStop-Service\b[^\n]{0,20})\s*[\"']?"
     r"(?:mssql\w*|sqlserver\w*|sqlwriter|mysql\w*|oracle\w*|veeam\w*|backupexec\w*|vss|sqlagent\w*|msexchange\w*|acronis\w*|wbengine|qbdb\w*)"),
]


# The same for Unix: shell scripts, and whatever launches a shell on Linux or macOS.
UNIX_RULES: list[tuple[str, str, str, str, str, str]] = [
    ("sh_download_run", "high", "T1059.004", "run", "downloads a script and runs it without looking at it",
     r"\b(?:curl|wget|fetch)\b[^\n|;]{0,300}\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:/(?:usr/)?bin/)?(?:env\s+)?(?:ba|z|da|k)?sh\b(?!\w)|"
     r"\b(?:ba|z|da)?sh\s+(?:-c\s+)?[\"']?(?:<\(|\$\(|`)\s*(?:curl|wget)\b|\beval\s+[\"']?(?:\$\(|`)\s*(?:curl|wget)\b|"
     r"\b(?:curl|wget)\b[^\n|;]{0,300}\|\s*(?:sudo\s+)?(?:python|perl|ruby|php|node|osascript)[\d.]*\b"),
    ("sh_download", "medium", "T1105", "fetch", "downloads a file",
     r"\bcurl\s+[^\n]{0,300}(?:https?|ftp)://|\bcurl\s+-\w|\bwget\s+[^\n]{0,300}(?:https?|ftp)://|\bwget\s+-\w"),
    ("sh_raw_ip_download", "high", "T1105", "fetch", "downloads from a bare IP address",
     r"\b(?:curl|wget|tftp|ftpget)\b[^\n]{0,200}(?:https?|ftp|tftp)://(?!127\.|10\.|192\.168\.|0\.0\.0\.0)\d{1,3}(?:\.\d{1,3}){3}\b"),
    ("sh_reverse_shell", "high", "T1059.004", "run", "opens a shell for a remote computer (reverse shell)",
     r"/dev/(?:tcp|udp)/[^\s/]+/\S+|\bn(?:c|cat|etcat)\b[^\n]{0,80}\s-\w*[ec]\s+(?:/bin/)?\w*sh\b|\bmkfifo\b[^\n]{0,200}\|\s*n(?:c|cat)\b|"
     r"\bsocat\b[^\n]{0,120}\bexec:|\bpty\.spawn\s*\(\s*[\"'](?:/bin/)?\w*sh\b|"
     r"\bsocket\b[^\n]{0,400}\bdup2\b|\bfsockopen\b[^\n]{0,200}\b(?:exec|proc_open|shell_exec)\b"),
    ("sh_decode_run", "high", "T1027", "decode", "decodes hidden text and runs it",
     r"\b(?:base64\s+(?:-d|-D|--decode)|openssl\s+(?:enc|base64)\b[^\n|]{0,60}\s-d|xxd\s+-r|gunzip|zcat|gzip\s+-\w*d\w*)\b[^\n|]{0,80}"
     r"\|\s*(?:sudo\s+)?(?:(?:ba|z|da)?sh|python[\d.]*|perl|osascript)\b|"
     r"\b(?:eval|exec|(?:ba|z)?sh\s+-c)\s+[\"']?(?:\$\(|`)[^\n]{0,4000}\b(?:base64\s+(?:-d|-D|--decode)|xxd\s+-r)"),
    ("sh_decode", "medium", "T1140", "decode", "decodes hidden text (base64, hex)",
     r"\bbase64\s+(?:-d|-D|--decode)\b|\bxxd\s+-r\b|\bb64decode\b|\bopenssl\s+(?:enc|base64)\b[^\n|]{0,80}\s-d\b"),
    ("sh_cron", "medium", "T1053.003", "persist", "scheduled job (cron)",
     r"\bcrontab\s+(?:-(?!l\b)|/|\S+\.)|\|\s*crontab\b|(?:>>?|\btee\b)[^\n]{0,40}/(?:etc/cron\S*|var/spool/cron\S*)"),
    ("sh_service", "medium", "T1543.002", "persist", "service or agent that starts by itself (systemd, launchd, rc)",
     r"\bsystemctl\s+(?:--\w+\s+)*enable\b|(?:>>?|\btee\b|\bcp\b|\bmv\b)[^\n]{0,120}/(?:etc/systemd/system|lib/systemd/system|"
     r"Library/Launch(?:Agents|Daemons)|Library/StartupItems|etc/emond\.d|etc/init\.d|usr/local/etc/rc\.d|etc/rc\.(?:local|common))|\blaunchctl\s+(?:load|bootstrap|submit)\b|\bcom\.apple\.loginwindow\s+LoginHook\b|\bupdate-rc\.d\b"),
    ("sh_shell_profile", "medium", "T1546.004", "persist", "adds commands to the shell's start files",
     r"(?:>>|\btee\s+-a)\s*[\"']?(?:~|\$HOME|/root|/home/\S+|/etc)/\.?(?:bashrc|bash_profile|bash_logout|profile(?:\.d/\S+)?|shrc|zshrc|zprofile|zshenv|zlogin)\b"),
    ("sh_kernel_module", "high", "T1547.006", "persist", "loads a kernel module from a file (rootkit)",
     r"\binsmod\s+[^\n]{0,200}\.ko\b|\bkextload\s+[^\n]{0,200}\.kext\b|\bdiamorphine\b|\breptile_\w+"),
    ("sh_ssh_keys", "high", "T1098.004", "persist", "adds a key to the ones allowed to sign in by SSH",
     r"(?:>>?|\btee\b)[^\n]{0,60}authorized_keys\b"),
    ("sh_preload", "high", "T1574.006", "persist", "loads a library into every program (ld.so.preload)",
     r"(?:>>?|\btee\b|\bcp\b)[^\n]{0,60}/etc/ld\.so\.preload\b|\blaunchctl\s+setenv\s+DYLD_INSERT_LIBRARIES\b"),
    ("sh_new_root", "high", "T1136.001", "persist", "creates an account with root rights or writes to passwd / sudoers",
     r"\buseradd\b[^\n]{0,120}-(?:o\b|u\s*0\b)|(?:>>?|\btee\s+(?:-a\s+)?)\s*[\"']?/etc/(?:passwd|shadow|sudoers(?:\.d/\S+)?)\b|\bNOPASSWD\s*:\s*ALL\b|"
     r"\bdscl\b[^\n]{0,60}-(?:append|create)\b[^\n]{0,80}\b(?:admin|UniqueID)\b|\bsysadminctl\b[^\n]{0,160}(?:-addUser\b[^\n]{0,160}-admin\b|"
     r"-guestAccount\s+on)|\bdsenableroot\b|\bdseditgroup\b[^\n]{0,120}-t\s+user\s+admin\b"),
    ("sh_remote_desktop", "medium", "T1021.005", "lateral", "opens the remote control of macOS",
     r"ARDAgent\.app\S*/kickstart\b[^\n]{0,120}-activate|\bcom\.apple\.screensharing\b|\bsystemsetup\s+-setremotelogin\s+on"),
    ("sh_suid", "high", "T1548.001", "persist", "gives a program the rights of its owner (setuid)",
     r"\bchmod\s+(?:-\w+\s+)*(?:[ug]*\+s\b|[46][0-7]{3}\b)|\bsetcap\s+cap_setuid"),
    ("sh_hidden_exec", "medium", "T1564.001", "run", "runs a file from a temporary or hidden folder",
     r"\bchmod\s+(?:-\w+\s+)*(?:\+x|[0-7]*7[0-7]{2}|a\+x|u\+x)\s+[\"']?(?:/tmp|/var/tmp|/dev/shm|/private/tmp|\./\.|~/\.|\$TMPDIR)\S*|"
     r"(?:^|[;&|]\s*)(?:nohup\s+|sudo\s+)?[\"']?(?:/tmp|/var/tmp|/dev/shm|/private/tmp)/[\w.-]+[\"']?(?:\s|$)"),
    ("sh_history_off", "high", "T1070.003", "evade", "stops the shell from keeping its history, or deletes it",
     r"\bunset\s+HISTFILE\b|\bHISTFILE\s*=\s*/dev/null|\bHIST(?:FILE)?SIZE\s*=\s*0\b|\bhistory\s+-c\b|\bset\s+\+o\s+history\b|"
     r"(?:\brm\b|\bln\b|\bshred\b|\btruncate\b|>)[^\n]{0,60}\.(?:bash|zsh)_history\b"),
    ("sh_logs_wiped", "high", "T1685.006", "evade", "deletes the system logs",
     r"(?:\brm\b|\bshred\b|\btruncate\b|\bcat\s+/dev/null\s*>|^\s*>|\becho\s+(?:-n\s+)?[\"']{0,2}\s*>)[^\n]{0,60}/var/log/(?:\*|auth|secure|syslog|"
     r"messages|wtmp|btmp|lastlog|audit|system\.log)|\bjournalctl\b[^\n]{0,60}--vacuum-(?:time|size)=[01]\w?\b|\blog\s+erase\s+--all\b"),
    ("sh_security_off", "high", "T1685", "evade", "turns off the system's protections (SELinux, AppArmor, firewall, Gatekeeper, agents)",
     r"\bsetenforce\s+(?:0|permissive)\b|\bSELINUX\s*=\s*disabled\b|\b(?:ufw\s+disable|iptables\s+-F|nft\s+flush)\b|"
     r"\bsystemctl\s+(?:stop|disable|mask)\s+[^\n]{0,60}\b(?:firewalld|auditd|rsyslog|apparmor|falcon-sensor|crowdstrike|clamav\S*|"
     r"aliyun|cbdaemon|mdatp|wazuh-agent|sysmon)\b|\bspctl\s+--(?:master|global)-disable\b|\bcsrutil\s+disable\b|"
     r"\bxattr\s+-\w*[cd]\w*\s+(?:-r\s+)?(?:com\.apple\.quarantine|[\"'$/~])|\bauditctl\s+(?:-e\s*0|-D)\b|\btccutil\s+reset\b"),
    ("sh_immutable", "medium", "T1222.002", "evade", "hides its files or makes them impossible to delete (chattr +i, chflags)",
     r"\bchattr\s+(?:-\w+\s+)*\+\w*i|\bchflags\s+(?:-\w+\s+)*(?:hidden|[su]immutable|[su]chg)\b"),
    ("sh_hide_process", "high", "T1564", "evade", "hides a process by mounting over its /proc folder",
     r"\bmount\s+[^\n]{0,80}(?:--bind|-o\s+\S*bind)\b[^\n]{0,120}\s/proc/"),
    ("sh_timestomp", "medium", "T1070.006", "evade", "gives a file the date of another one or an old one", r"\btouch\s+(?:-\w+\s+)*-\w*[rtd]\b|\bSetFile\s+-[md]\b"),
    ("sh_credentials", "high", "T1003.008", "cred", "reads the password files, SSH keys or cloud credentials",
     r"\b(?:cat|cp|tar|curl|scp|base64|less|head|unshadow|zip)\b[^\n]{0,80}(?:/etc/shadow\b|/etc/master\.passwd\b|\.ssh/(?:id_\w+|\*)|"
     r"\.aws/credentials\b|\.config/gcloud\b|\.azure/|\.kube/config\b|\.docker/config\.json\b|\.netrc\b|/proc/\S+/environ\b)|"
     r"\b(?:curl|wget)\b[^\n]{0,240}(?:169\.254\.169\.254|metadata\.google\.internal)/\S*(?:iam|user-data|identity|token)"),
    ("sh_process_memory", "high", "T1003.007", "cred", "reads the memory of other processes (passwords in clear)",
     r"/proc/[\"'$({]*\w[^\s/]*/mem\b|\bgcore\s+(?:-\w+\s+(?:/\S+\s+)?)*\$?\w|\bmimipenguin\b"),
    ("sh_mac_data", "high", "T1005", "cred", "reaches for the notes, messages, cookies or browser data of a Mac",
     r"\bNoteStore\.sqlite\b|\bgroup\.com\.apple\.notes\b|Library/Messages/chat\.db\b|\bCookies\.binarycookies\b|"
     r"Application Support/(?:Google/Chrome|BraveSoftware|Firefox|Microsoft Edge|Exodus|Electrum|Ledger Live|Telegram Desktop)[^\n]{0,80}"
     r"(?:Login Data|Cookies|Web Data|wallet|tdata|Profiles|Local Extension Settings)"),
    ("sh_input_capture", "high", "T1056.001", "cred", "records what is typed in the shell, or changes how passwords are checked (PAM)",
     r"\btrap\s+[\"'][^\n]{0,200}\bBASH_COMMAND\b[^\n]{0,200}\bDEBUG\b|\bpam_exec\.so\b[^\n]{0,80}\bexpose_authtok\b|\bpam_tty_audit\b[^\n]{0,40}log_passwd|"
     r"(?:>>?|\btee\b|\bcp\b|\bsed\s+-i)[^\n]{0,120}/etc/pam\.d/"),
    ("sh_cloud_access", "medium", "T1098.001", "persist", "creates accounts or keys in a cloud (AWS, Google Cloud, Azure)",
     r"\baws\s+iam\s+(?:create-(?:user|access-key|login-profile)|attach-\w+-policy|add-user-to-group|put-user-policy)\b|"
     r"\bgcloud\s+iam\s+(?:service-accounts\s+(?:keys\s+)?create|roles\s+create)\b|\baz\s+(?:ad\s+(?:sp|user|app)\s+create|role\s+assignment\s+create)\b"),
    ("sh_keychain", "high", "T1555.001", "cred", "reads the macOS keychain or asks for the password in a dialog",
     r"\bsecurity\s+(?:find-generic-password|find-internet-password|dump-keychain|unlock-keychain|export)\b|login\.keychain(?:-db)?\b|"
     r"\bdisplay\s+dialog\b[^\n]{0,600}\bhidden\s+answer\b|\bdscl\s+(?:\.|/Local/Default)\s+-authonly\b"),
    ("sh_miner", "high", "T1496", "impact", "cryptocurrency miner",
     r"\bstratum\+(?:tcp|ssl|tls)://|\bxmrig\b|\bminerd\b|\bcpuminer\b|\b(?:pool\.)?(?:minexmr|supportxmr|nanopool|moneroocean|c3pool|"
     r"hashvault|2miners)\.\w+|--donate-level\b|\brandomx\b"),
    ("sh_kill_rivals", "medium", "T1489", "impact", "kills other processes by name (miners remove their rivals this way)",
     r"\bpkill\s+-(?:9|f|KILL)\b|\bps\b[^\n]{0,60}\|\s*grep\b[^\n]{0,200}\|\s*xargs\b[^\n]{0,40}\bkill\b"),
    ("sh_container_escape", "high", "T1611", "lateral", "gets out of a container or takes over the host",
     r"\bnsenter\b[^\n]{0,40}(?:-t|--target)[\s=]*1\b|/var/run/docker\.sock\b|\bdocker\b[^\n]{0,120}(?:--privileged|-v\s+/:/)|"
     r">\s*\S*/release_agent\b|\bchroot\s+/(?:host|mnt)\b"),
    ("sh_wipe", "high", "T1485", "impact", "wipes the disk or the whole system",
     r"\brm\s+(?:-\w+\s+)*-\w*(?:rf|fr)\w*\s+(?:--no-preserve-root\s+)?[\"']?(?:/(?:\*|\s|$|;)|~/?(?:\s|$|;)|\$HOME/?[\"']?(?:\s|$|;)|/(?:home|etc|boot|usr|var)/?\*?(?:\s|$|;))|"
     r"\bdd\s+[^\n]{0,80}\bof=/dev/(?:sd|hd|nvme|disk|vd|mapper)\w*|\bmkfs(?:\.\w+)?\s+(?:-\w+\s+)*/dev/|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}|"
     r"\bvim-cmd\s+vmsvc/(?:power\.off|snapshot\.removeall)|\besxcli\s+vm\s+process\s+kill\b|\btmutil\s+(?:disable|delete)"),
    ("sh_exfil", "high", "T1048", "exfil", "sends files out (curl upload, rclone, netcat)",
     r"\bcurl\b[^\n]{0,240}\s(?:-T\s|--upload-file\b|-F\s*[\"']?\w+=@|--form\s+[\"']?\w+=@|(?:-d|--data(?:-binary)?)\s+[\"']?@)|"
     r"\btar\b[^\n]{0,200}\|\s*(?:curl|nc|ncat|ssh|openssl)\b|\brclone\s+(?:copy|sync|move)\b|\bwget\b[^\n]{0,200}--post-file\b"),
    ("sh_dns_exfil", "medium", "T1048.003", "exfil", "puts data in the name of a DNS query",
     r"\b(?:dig|nslookup|host)\s+[^\n]{0,120}\$[({]"),
    ("sh_proxy", "medium", "T1090", "lateral", "sends the traffic through a proxy or Tor",
     r"\bnetworksetup\s+-set(?:secure)?webproxy\b|\b(?:systemctl|service)\s+(?:start\s+tor|tor\s+start)\b|\btorsocks\s"),
    ("sh_tunnel", "high", "T1572", "lateral", "opens a tunnel out of the network",
     r"\bngrok\s+(?:tcp|http|authtoken)\b|\bchisel\s+(?:client|server)\b|\bfrpc\s+-c\b|\bssh\s+[^\n]{0,120}\s?-R\s*\S*\d+:|"
     r"\bcloudflared\s+[^\n]{0,60}\b(?:tunnel|access)\b"),
    ("sh_messenger_api", "high", "T1567.004", "exfil", "talks to a Telegram bot or a Discord webhook",
     r"api\.telegram\.org/bot|\bdiscord(?:app)?\.com/api/webhooks/"),
    ("sh_screen_clip", "medium", "T1113", "recon", "captures the screen or the clipboard",
     r"\bscreencapture\s+[-/~$]|\bpbpaste\b|\bxclip\s+-o|\bxwd\s+-root\b|\bimport\s+-window\s+root\b"),
    ("sh_vm_check", "medium", "T1497.001", "evade", "checks whether it runs in a virtual machine",
     r"\bsystem_profiler\b[^\n]{0,80}\|\s*(?:e|f)?grep\b|\bsystemd-detect-virt\b|\bioreg\b[^\n]{0,80}(?:Virtual|VMware|Parallels|QEMU)|"
     r"\bdmidecode\b[^\n]{0,80}\|\s*grep\b|/sys/class/dmi/id/(?:product_name|sys_vendor)"),
    ("sh_recon", "low", "T1082", "recon", "asks about the computer, the user or the network",
     r"\buname\s+-a\b|\bwhoami\b|/etc/(?:passwd|os-release|issue|resolv\.conf)\b|\bifconfig\b|\bip\s+(?:a|addr|route)\b|\bnetstat\s+-\w|"
     r"\bss\s+-\w|\blast\b\s*(?:-|\||$)|\bsw_vers\b|\bsystem_profiler\b|\blscpu\b|\bcat\s+/proc/(?:cpuinfo|version|meminfo)\b|"
     r"\b(?:ipinfo\.io|ifconfig\.me|icanhazip\.com|api\.ipify\.org|ip-api\.com)\b"),
]
