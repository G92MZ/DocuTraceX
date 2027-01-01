"""Shared behaviour-rule catalogue for scripting languages.

One catalogue for every scripting engine (JavaScript/JScript, PowerShell, VBScript, batch/cmd, Python, Java). Each rule maps a
*behaviour* to the concrete syntax its variants use in each language, with a severity and a MITRE ATT&CK technique. The rules run
over the code the parsers have already **deobfuscated**, so patterns that obfuscation used to hide are visible.

Three kinds of rule:

- the ones of each language (this module);
- what a **command line** does, the same whoever launches it (:mod:`command_rules`: ``cmd_*`` for Windows, ``sh_*`` for Unix);
- **combinations**: things that are ordinary one by one and stop being so in the same script (``_COMBOS``: a download that is
  run, decoded data that becomes code, a file built in the page and saved without asking).

Severity. *High* is for what hardly any legitimate script does. What administrators, installers and web pages do every day
(``CreateObject``, ``fetch``, ``Invoke-WebRequest``) is *medium* or *low*: it gives context and counts for
:func:`risk_escalation`, which raises the script when several steps of an attack are together. The severities were set by
measuring how often each rule fires on thousands of ordinary scripts (``docs/detection-rules.md``).

Every parser calls :func:`scan` with its language code and gets ``rule``/``severity``/``label``/``line_no``/``line`` plus
``attack``; the ATT&CK id is also appended to the label so it reaches the finding detail and the UI. Nothing is executed."""

from __future__ import annotations

import bisect
import re
from typing import Any

from . import litscan
from .command_rules import RULES as _COMMANDS
from .command_rules import UNIX_RULES as _UNIX

# Language codes. GEN: the languages of the generic engine (shell, AutoIt, AutoHotkey, Ruby, Perl, PHP, Lua, AppleScript…).
JS, PS, VBS, BAT, VBA, PY, JAVA, GEN = "js", "ps", "vbs", "bat", "vba", "py", "java", "gen"

_HITS_PER_RULE = 6

# What each rule is for in an attack: ``risk_escalation`` looks at how many different steps are together.
TAGS = {"fetch": "download", "run": "execution", "decode": "decoding", "drop": "file drop", "persist": "persistence",
        "evade": "defence evasion", "inject": "injection", "cred": "credential theft", "lateral": "remote access",
        "exfil": "exfiltration", "impact": "damage", "recon": "discovery", "": ""}

_NET_HOST = (r"Microsoft\.NET\\+Framework(?:64)?\\+[^'\"\s]*\\+(?:MSBuild|RegAsm|RegSvcs|InstallUtil|AppLaunch|aspnet_compiler|"
             r"vbc|jsc|csc|AddInProcess(?:32)?|CasPol)\.exe")
_INJECT_API = (r"\b(?:VirtualAlloc(?:Ex)?|VirtualProtect(?:Ex)?|CreateThread|CreateRemoteThread(?:Ex)?|WriteProcessMemory|RtlMoveMemory|"
               r"NtAllocateVirtualMemory|NtWriteVirtualMemory|NtProtectVirtualMemory|NtCreateThreadEx|QueueUserAPC|SetThreadContext|"
               r"PROC_THREAD_ATTRIBUTE_PARENT_PROCESS|NtUnmapViewOfSection|NtMapViewOfSection|ZwUnmapViewOfSection|CallWindowProc[AW]?|EnumSystemLocales[AW]?|"
               r"UuidFromString[AW]?)\b")
_VM = (r"\b(?:VMware|VirtualBox|VBOX(?:Service|Tray|Guest\w*|_\w+)?|QEMU|innotek|vmtoolsd|vmsrvc|xenservice|prl_(?:cc|tools)|"
       r"SbieDll|wine_get_unix_file_name)\b")
_ANALYSIS = r"\b(?:wireshark|procmon(?:64)?|procexp(?:64)?|processhacker|ollydbg|x(?:32|64)dbg|windbg|dnspy|fiddler|ida(?:q|64)?\.exe|autoruns)\b"

# (rule_id, {langs}, severity, attack, tag, label, regex) — regex matched per line, case-insensitive.
_RULES: list[tuple[str, set[str], str, str, str, str, str]] = [
    # ---- JavaScript / JScript ----------------------------------------------------------------------------------------
    ("js_eval", {JS}, "low", "T1059.007", "", "eval() of dynamic code", r"(?<![.\w])eval\s*\("),
    ("js_function_ctor", {JS}, "low", "T1059.007", "", "Function constructor",
     r"\bnew\s+Function\s*\(|(?<![.\w])Function\s*\(\s*['\"]"),
    ("js_document_write", {JS}, "low", "T1059.007", "", "document.write", r"document\.write(?:ln)?\s*\("),
    # the objects of the browser's old XMLHTTP fallback are left to js_download: any other is Windows Script Host
    ("js_activex", {JS}, "medium", "T1059.007", "", "creates COM objects (ActiveXObject / WScript.CreateObject)",
     r"\bnew\s+ActiveXObject\s*\(\s*(?!['\"](?:Microsoft\.XMLHTTP|Msxml2\.XMLHTTP|Msxml2\.DOMDocument|Microsoft\.XMLDOM|ShockwaveFlash|"
     r"AgControl|htmlfile))|\bWScript\.CreateObject\s*\("),
    ("js_wscript_shell", {JS}, "high", "T1059.007", "run", "runs commands (WScript.Shell / ShellExecute)",
     r"WScript\.Shell\b|Shell\.Application\b|\.ShellExecute\s*\(|"
     r"\.(?:Run|Exec)\s*\(\s*['\"][^'\"]{0,40}(?:cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|msiexec|certutil|\.exe|%\w+%)"),
    ("js_download", {JS}, "medium", "T1105", "fetch", "network request with a Windows object (XMLHTTP / WinHttp)",
     r"MSXML2\.ServerXMLHTTP|WinHttp\.WinHttpRequest|(?:MSXML2|Microsoft)\.XMLHTTP"),
    ("js_web_request", {JS}, "low", "T1071.001", "", "network request of the page (fetch / XMLHttpRequest / WebSocket)",
     r"(?<![.\w])fetch\s*\(|\bnew\s+XMLHttpRequest\b|\bnew\s+WebSocket\s*\(|\bnavigator\.sendBeacon\s*\("),
    ("js_lolbin", {JS}, "medium", "T1218", "run", "names a Windows shell or script host",
     r"\bpowershell\b|\bcmd(?:\.exe)?\s*/c|\bmshta\b|\bregsvr32\b|\brundll32\b|\bcertutil\b|\bbitsadmin\b|\bwmic\b|\bschtasks\b"),
    ("js_child_process", {JS}, "medium", "T1059.007", "run", "starts programs from Node.js (child_process)",
     r"require\s*\(\s*['\"](?:node:)?child_process['\"]\s*\)|\bfrom\s+['\"](?:node:)?child_process['\"]"),
    ("js_regwrite", {JS, VBS}, "medium", "T1112", "", "writes the registry (RegWrite)", r"\.RegWrite\b"),
    ("js_file_write", {JS}, "medium", "T1105", "drop", "writes files (ADODB.Stream / FileSystemObject)",
     r"ADODB\.Stream|Scripting\.FileSystemObject|\.SaveToFile\s*\(|\.CreateTextFile\s*\("),
    ("js_blob", {JS}, "low", "T1027.006", "", "builds a file in the browser (Blob)",
     r"new\s+Blob\s*\(|createObjectURL|msSaveOrOpenBlob|msSaveBlob"),
    ("js_unescape", {JS}, "low", "T1140", "", "unescape() / percent-decoding",
     r"\bunescape\s*\(|\bdecodeURIComponent\s*\(\s*['\"]%"),
    ("js_atob", {JS}, "low", "T1140", "", "base64 decoding (atob)", r"(?<![.\w])atob\s*\(|\bwindow\.atob\s*\("),
    ("js_fromcharcode", {JS}, "low", "T1140", "", "String.fromCharCode", r"String\.fromCharCode\b"),
    ("js_heap_spray", {JS}, "high", "T1203", "inject", "heap-spray / shellcode pattern",
     r"%u0c0c%u0c0c|(?:%u9090){2}|(?:\\u0c0c){2}|(?:\\u9090){2}|\bnop\s*sled\b"),
    ("js_redirect", {JS}, "low", "T1204.001", "", "navigates / redirects",
     r"(?:window\.|document\.|top\.|self\.|(?<![.\w]))location(?:\.href)?\s*=(?!=)|location\.(?:replace|assign)\s*\(|window\.open\s*\("),
    ("js_devtools", {JS}, "medium", "T1622", "evade", "stops the page from being inspected (F12, right button, debugger loop)",
     r"\bkeyCode\s*={2,3}\s*123\b|\.key\s*={2,3}\s*['\"]F12['\"]|(?:setInterval|setTimeout)\s*\([^\n]{0,80}\bdebugger\b|"
     r"\bconstructor\s*\(\s*['\"]debugger['\"]\s*\)|oncontextmenu\s*=\s*['\"]?return\s+false|"
     r"addEventListener\s*\(\s*['\"]contextmenu['\"][^\n]{0,80}preventDefault"),
    ("js_wallet_drain", {JS}, "high", "T1657", "cred", "asks a crypto wallet to approve transfers",
     r"\b(?:eth_sendTransaction|eth_signTypedData(?:_v[34])?|setApprovalForAll|increaseAllowance|signAllTransactions)\b[^\n]{0,4000}"
     r"\b(?:drain\w*|seaport|permit2?)\b"),
    # ---- Windows Script Host (JScript + VBScript) --------------------------------------------------------------------
    ("wsh_run_key", {JS, VBS}, "high", "T1547.001", "persist", "Run-key persistence (registry)",
     r"CurrentVersion\\+(?:Policies\\+Explorer\\+)?Run(?:Once|Services)?\b"),
    ("wsh_task_object", {JS, VBS}, "medium", "T1053.005", "persist", "creates a scheduled task (Schedule.Service)", r"Schedule\.Service\b"),
    ("wsh_wmi", {JS, VBS}, "low", "T1047", "", "asks WMI (winmgmts)", r"winmgmts:"),
    ("wsh_dotnet_load", {JS, VBS}, "high", "T1620", "inject", "loads .NET in memory (DotNetToJScript)",
     r"DotNetToJScript|System\.Runtime\.Serialization\.Formatters\.Binary\.BinaryFormatter|System\.Security\.Cryptography\.FromBase64Transform|"
     r"\bDynamicInvoke\b"),
    ("wsh_sleep", {JS, VBS}, "medium", "T1497.003", "evade", "long sleep (sandbox evasion)",
     r"WScript\.Sleep\s*\(?\s*\d{5,}"),
    ("wsh_script_moniker", {JS, VBS}, "high", "T1218", "run", "runs a remote scriptlet (script: moniker)",
     r"GetObject\s*\(\s*['\"]script:"),
    ("wsh_b64_xml", {JS, VBS}, "medium", "T1140", "decode", "decodes base64 with an XML element",
     r"bin\.base64|\bnodeTypedValue\b|bin\.hex"),
    ("wsh_discovery", {JS, VBS}, "low", "T1082", "recon", "host discovery",
     r"Win32_OperatingSystem|Win32_ComputerSystem|\.ComputerName|ExpandEnvironmentStrings"),
    # ---- VBScript ----------------------------------------------------------------------------------------------------
    ("vbs_activex", {VBS}, "low", "T1059.005", "", "creates or uses a COM object", r"CreateObject\s*\(|GetObject\s*\("),
    ("vbs_exec", {VBS}, "high", "T1059.005", "run", "executes a dynamic string",
     r"(?:^|:|\bThen\s|\bElse\s)\s*Execute(?:Global)?\s*[(\s]\s*(?!\)|=)\S|(?<![.\w'\"])Eval\s*\("),
    ("vbs_shell", {VBS}, "medium", "T1059.005", "run", "runs commands (WScript.Shell / ShellExecute)",
     r"WScript\.Shell\b|Shell\.Application\b|\.ShellExecute\b"),
    ("vbs_download", {VBS}, "medium", "T1105", "fetch", "network request",
     r"MSXML2\.(?:Server)?XMLHTTP|WinHttp\.WinHttpRequest|Microsoft\.XMLHTTP"),
    ("vbs_lolbin", {VBS}, "medium", "T1218", "run", "invokes a Windows shell or script host",
     r"\bpowershell\b|\bcmd(?:\.exe)?\s*/c|\bmshta\b|\bregsvr32\b|\brundll32\b|\bcertutil\b|\bbitsadmin\b|\bwmic\b|\bschtasks\b"),
    ("vbs_file", {VBS}, "medium", "T1105", "drop", "writes files",
     r"ADODB\.Stream|\.SaveToFile\b|\.CreateTextFile\s*\(|\.OpenTextFile\s*\([^\n)]{1,200},\s*[28]\b"),
    ("vbs_obfusc", {VBS}, "medium", "T1027", "decode", "obfuscation primitives (many Chr, StrReverse, hex)",
     r"StrReverse\s*\(|(?:Chr[WB]?\$?\s*\([^)]{1,40}\)\s*&?\s*){4}|(?:&H[0-9a-f]{2}\W{1,4}){6}"),
    ("vbs_antivm", {VBS}, "medium", "T1497.001", "evade", "VM / sandbox detection", _VM),
    # ---- PowerShell --------------------------------------------------------------------------------------------------
    ("ps_iex", {PS}, "medium", "T1059.001", "run", "executes a string as code (Invoke-Expression)",
     r"\bInvoke-Expression\b|(?<![\w.-])iex\b|\$ExecutionContext\.InvokeCommand\.(?:InvokeScript|NewScriptBlock)|"
     r"\$env:comspec\[|\$(?:pshome|shellid)\[\d+\]"),
    ("ps_exec", {PS}, "low", "T1059.001", "run", "starts programs (Start-Process / Invoke-Item)",
     r"\bStart-Process\b|\bInvoke-Item\b|(?<![\w.-])saps\b|\[(?:System\.)?Diagnostics\.Process\]::Start"),
    ("ps_scriptblock", {PS}, "medium", "T1059.001", "run", "builds code at run time ([scriptblock]::Create)",
     r"\[(?:System\.Management\.Automation\.)?ScriptBlock\]::Create"),
    ("ps_download", {PS}, "medium", "T1105", "fetch", "downloads / connects out",
     r"\bDownload(?:String|File|Data)(?:Async)?\b|\bInvoke-WebRequest\b|(?<![\w.-])(?:iwr|irm)\b|\bInvoke-RestMethod\b|\bNet\.WebClient\b|"
     r"\bNet\.Http(?:WebRequest|\.HttpClient)\b|\bNet\.WebRequest\b"),
    ("ps_socket", {PS}, "medium", "T1095", "fetch", "raw network connection (TcpClient / UdpClient)",
     r"\bNet\.Sockets\.(?:TcpClient|UdpClient|TcpListener|Socket|NetworkStream)\b"),
    ("ps_bits", {PS}, "medium", "T1197", "fetch", "BITS transfer", r"\bStart-BitsTransfer\b"),
    ("ps_lolbin", {PS}, "medium", "T1218", "run", "invokes a Windows program that can run other code",
     r"\b(?:rundll32|regsvr32|mshta|certutil|bitsadmin|wmic|installutil|regasm|regsvcs|cmstp|forfiles)\b"),
    ("ps_run_key", {PS}, "high", "T1547.001", "persist", "Run-key persistence (registry)",
     r"\b(?:New|Set)-ItemProperty\b[^\n]{0,240}CurrentVersion\\+(?:Policies\\+Explorer\\+)?Run(?:Once)?\b|"
     r"\b(?:reg(?:\.exe)?\s+add|SetValue)\b[^\n]{0,240}CurrentVersion\\+Run(?:Once)?\b|CurrentVersion\\+Run(?:Once)?\\?['\"]\s*$"),
    ("ps_persist", {PS}, "medium", "T1053.005", "persist", "persistence (scheduled task / registry Run key)",
     r"\bRegister-ScheduledTask\b|\bNew-ScheduledTask(?:Action|Trigger)?\b|Schedule\.Service|\.RegisterTask(?:Definition)?\s*\(|"
     r"<LogonTrigger>|<BootTrigger>|CurrentVersion\\+Run\b|\bPS_ScheduledTask\b"),
    ("ps_wmi_persist", {PS}, "high", "T1546.003", "persist", "WMI event-subscription persistence",
     r"__EventFilter|CommandLineEventConsumer|ActiveScriptEventConsumer|__FilterToConsumerBinding"),
    ("ps_profile", {PS}, "medium", "T1546.013", "persist", "writes the PowerShell profile (runs at every start)",
     r"\b(?:Add|Set)-Content\b[^\n]{0,80}\$profile\b|>>?\s*\$profile\b|\bOut-File\b[^\n]{0,80}\$profile\b"),
    ("ps_service", {PS}, "medium", "T1543.003", "persist", "creates a service",
     r"\bNew-Service\b|Win32_Service\b[^\n]{0,80}\bCreate\b"),
    ("ps_hidden", {PS}, "medium", "T1564.003", "evade", "hidden window or execution policy bypassed",
     r"-w(?:in\w*)?\s+['\"]?(?:hid\w*|1)\b|-WindowStyle\s*=?\s*['\"]?Hidden|\bWindowStyle\s*=\s*['\"]?Hidden|"
     r"-(?:ep|exec\w*)\s+(?:bypass|unrestricted)|\bSet-ExecutionPolicy\b[^\n]{0,40}\b(?:bypass|unrestricted)\b|"
     r"\bShowWindow(?:Async)?\s*\([^\n]{1,60},\s*0\s*\)"),
    ("ps_encoded", {PS}, "medium", "T1027", "decode", "decodes base64 or runs an encoded command",
     r"(?:^|\s)-e(?:c|nc\w*)?\s+['\"]?[A-Za-z0-9+/=]{16,}|FromBase64String|FromBase64CharArray|::FromHexString"),
    ("ps_compressed", {PS}, "medium", "T1027.015", "decode", "decompresses data in memory (GZip / Deflate)",
     r"\b(?:IO\.Compression\.)?(?:Gzip|Deflate)Stream\b"),
    ("ps_xor", {PS}, "medium", "T1027.013", "decode", "decrypts data with XOR or AES",
     r"-bxor\s*(?:\$|0x|\d)|\b(?:AesManaged|AesCryptoServiceProvider|RijndaelManaged|TripleDES\w*)\b|\[(?:System\.)?Security\.Cryptography\."
     r"(?:Aes|Rijndael)\]::Create"),
    ("ps_amsi", {PS}, "high", "T1685", "evade", "AMSI bypass",
     r"amsiUtils|amsiInitFailed|AmsiScan(?:Buffer|String)|amsiContext|amsiSession|\[Ref\]\.Assembly[^\n]{0,200}(?:Amsi|GetField)|"
     r"\bamsi\.dll\b"),
    ("ps_etw_patch", {PS}, "high", "T1685", "evade", "stops the logging of PowerShell (ETW, script-block logging)",
     r"EtwEventWrite|EtwpCreateEtwThread|\bPSEtwLogProvider\b|\betwProvider\b|cachedGroupPolicySettings|signaturesToLog|"
     r"\bLogPipelineExecutionDetails\s*=\s*\$false"),
    ("ps_downgrade", {PS}, "medium", "T1689", "evade", "asks for PowerShell 2, which has no logging",
     r"\bpowershell(?:\.exe)?\b[^\n]{0,80}\s-v(?:er\w*)?\s+2\b"),
    ("ps_clear_logs", {PS}, "medium", "T1685.005", "evade", "clears event logs or the PowerShell history",
     r"\bClear-EventLog\b|\bRemove-EventLog\b|Remove-Item[^\n]{0,120}\.evtx|\bClear-History\b|-HistorySaveStyle\s+SaveNothing|-AddToHistoryHandler\b|"
     r"Remove-Item[^\n]{0,80}(?:HistorySavePath|ConsoleHost_history)|::ClearSession\b"),
    ("ps_timestomp", {PS}, "medium", "T1070.006", "evade", "changes the dates of a file",
     r"\.(?:CreationTime|LastWriteTime|LastAccessTime)(?:Utc)?\s*=\s*(?!=)|::Set(?:Creation|LastWrite|LastAccess)Time"),
    ("ps_obfusc", {PS}, "medium", "T1027", "decode", "obfuscated code (characters, backticks, shuffled format strings)",
     r"(?:\[char\]\s*(?:\(\s*)?(?:0x)?[0-9a-f]{2,3}[^\n]{0,12}){3}|(?:\w`\w[^\n`]{0,12}){4}|"
     r"\{[1-9]\}[^\n'\"]{0,40}\{0\}[^\n'\"]{0,200}['\"]\s*-f\b|(?:['\"]\s*\+\s*['\"][^'\"\n]{0,6}){5}|-split\s*['\"][^'\"]{1,4}['\"][^\n]{0,80}"
     r"\[char\]|\[array\]::Reverse|\[-1\s*\.\.\s*-"),
    ("ps_sleep", {PS}, "medium", "T1497.003", "evade", "long sleep (sandbox evasion)",
     r"Start-Sleep\s+(?:-s\w*\s+)?(?:[6-9]\d\d|\d{4,})\b|Start-Sleep\s+-m\w*\s+\d{6,}"),
    ("ps_antivm", {PS}, "medium", "T1497.001", "evade", "VM / sandbox / analysis-tool detection", _VM + "|" + _ANALYSIS),
    ("ps_shellcode", {PS, VBS}, "high", "T1055", "inject", "memory-injection API", _INJECT_API),
    ("ps_dynamic_api", {PS}, "high", "T1106", "inject", "finds Windows functions by itself (GetProcAddress by reflection, delegates)",
     r"GetDelegateForFunctionPointer|\bUnsafeNativeMethods\b|\bDefineDynamicAssembly\b[^\n]{0,400}\bDefinePInvokeMethod\b|"
     r"\bGetProcAddress\b[^\n]{0,120}\bInvoke\b"),
    ("ps_reflection_load", {PS}, "high", "T1620", "inject", "loads a .NET program from memory",
     r"\[(?:System\.)?Reflection\.Assembly\]::Load\s*\(|Load\(\s*\[(?:System\.)?Convert\]::FromBase64String|"
     r"\[(?:System\.)?AppDomain\]::CurrentDomain\.Load\s*\(|ReturnType\s*-eq\s*\[(?:System\.)?Reflection\.Assembly\]|\.EntryPoint\.Invoke\s*\("),
    ("ps_hollow_host", {PS, JS, VBS}, "high", "T1055.012", "inject", "targets a .NET host binary for injection (process hollowing)", _NET_HOST),
    ("ps_addtype", {PS}, "low", "T1059.001", "", "compiles code in the script (Add-Type / DllImport)",
     r"\bAdd-Type\b[^\n]{0,80}-(?:TypeDefinition|MemberDefinition)|\bDllImport\b"),
    ("ps_remoting", {PS}, "medium", "T1021.006", "lateral", "runs commands on other computers (PowerShell remoting)",
     r"\bInvoke-Command\b[^\n]{0,120}-ComputerName|\b(?:New|Enter)-PSSession\b|\bEnable-PSRemoting\b|TrustedHosts\b"),
    ("ps_discovery", {PS}, "low", "T1082", "recon", "host / domain discovery",
     r"\bwhoami\b|\bsysteminfo\b|\bipconfig\b|\bGet-(?:WmiObject|CimInstance)\b|\bnet\s+(?:user|group|view)\b|\bGet-AD(?:User|Computer|Group\w*|Domain\w*)\b|"
     r"\bGet-NetTCPConnection\b|\bGet-LocalGroupMember\b|\badsisearcher\b"),
    ("ps_public_ip", {PS, BAT, VBS, PY}, "medium", "T1016", "recon", "asks a website for the public address or the country",
     r"\b(?:ipinfo\.io|ip-api\.com|api\.ipify\.org|ifconfig\.me|icanhazip\.com|checkip\.(?:amazonaws\.com|dyndns\.org)|ipapi\.co|"
     r"geolocation-db\.com|myexternalip\.com|wtfismyip\.com)\b"),
    ("ps_cred_access", {PS}, "high", "T1003", "cred", "reads protected credentials (DPAPI, the vault, LSASS)",
     r"\[(?:System\.)?Security\.Cryptography\.ProtectedData\]::Unprotect|Windows\.Security\.Credentials\.PasswordVault|\bCredEnumerate\b|"
     r"\bsekurlsa\b|\bMiniDumpWriteDump\b|\bGet-Process\b[^\n]{0,20}\blsass\b"),
    ("ps_cred_prompt", {PS}, "medium", "T1056.002", "cred", "asks the user for their password (Get-Credential / PromptForCredential)",
     r"PromptForCredential|\bCredUIPromptFor\w+|\bUserConsentVerifier\b"),
    ("ps_keylog", {PS, JS, VBS}, "high", "T1056.001", "cred", "keylogging API",
     r"GetAsyncKeyState|GetKeyboardState|SetWindowsHookEx|Get-Keystrokes"),
    ("ps_screenshot", {PS, PY}, "medium", "T1113", "recon", "takes screenshots",
     r"\bCopyFromScreen\b|\bImageGrab\.grab\b|\bpyautogui\.screenshot\b|\bmss\.mss\s*\("),
    ("ps_clipboard", {PS, PY}, "medium", "T1115", "recon", "reads or replaces the clipboard",
     r"\bGet-Clipboard\b|Forms\.Clipboard\]::(?:Get|Set)\w+|\bpyperclip\.(?:paste|copy)\b|\bGetClipboardData\b"),
    ("ps_mailbox", {PS}, "medium", "T1114.003", "exfil", "changes who can read a mailbox, or forwards and hides its mail (Exchange / Microsoft 365)",
     r"\b(?:New|Set)-InboxRule\b|\bAdd-MailboxPermission\b|\bForwarding(?:Smtp)?Address\b|\bNew-TransportRule\b|\bNew-MailboxExportRequest\b|"
     r"\bSearch-Mailbox\b[^\n]{0,120}-(?:TargetMailbox|DeleteContent)\b"),
    ("ps_cloud_access", {PS}, "medium", "T1098", "persist", "gives an account or application rights in Azure / Entra ID",
     r"\bNew-AzureADServicePrincipal\w*Credential\b|\bNew-AzureADApplication\w*Credential\b|\bAdd-(?:MsolRoleMember|AzureADDirectoryRoleMember)\b|"
     r"\bNew-(?:AzRoleAssignment|AzADAppCredential|AzADSpCredential|AzureADUser|MsolUser)\b|\bNew-MgServicePrincipalAppRoleAssignment\b|"
     r"\bAdd-Mg(?:Application|ServicePrincipal)(?:Password|Key)\b|\bNew-AzureADServiceAppRoleAssignment\b"),
    ("ps_mail_exfil", {PS}, "medium", "T1048.003", "exfil", "sends mail from the script",
     r"\bSend-MailMessage\b|\bNet\.Mail\.SmtpClient\b"),
    ("ps_dns", {PS}, "medium", "T1071.004", "exfil", "DNS query built by the script / TXT records",
     r"Resolve-DnsName\b[^\n]{0,80}(?:-Type\s+TXT|\$)|nslookup\s+(?:-(?:q|type|querytype)\w*=txt|\S{40,})"),
    # ---- batch -------------------------------------------------------------------------------------------------------
    ("bat_powershell", {BAT}, "medium", "T1059.001", "run", "spawns PowerShell", r"\bpowershell\b|\bpwsh\b"),
    ("bat_lolbin", {BAT}, "low", "T1218", "", "invokes a Windows program that can run other code",
     r"\b(?:mshta|regsvr32|rundll32|certutil|wmic|bitsadmin|forfiles|cscript|wscript|msiexec|installutil)\b"),
    ("bat_run_key", {BAT, PY}, "high", "T1547.001", "persist", "Run-key persistence (registry)",
     r"\breg(?:\.exe)?[\"']*\s+add\b[^\n]{0,160}\\+Run(?:Once(?:Ex)?|Services)?\b"),
    ("bat_download", {BAT}, "low", "T1105", "fetch", "names a download tool (curl / wget)", r"\bcurl(?:\.exe)?\s+\S|\bwget(?:\.exe)?\s+\S"),
    ("bat_obfusc", {BAT}, "medium", "T1027", "decode", "obfuscated batch (carets, characters taken out of variables)",
     r"(?:\^[a-z0-9]){4}|(?:\w\^\w[^\n^]{0,6}){4}|(?:%\w+:~-?\d+(?:,-?\d+)?%[^\n%]{0,3}){3}|(?:![\w]+:~-?\d+(?:,-?\d+)?![^\n!]{0,3}){3}|"
     r"(?:%[^\s%:=]{1,12}%){6}"),
    ("bat_hidden_start", {BAT}, "medium", "T1564.003", "evade", "relaunches itself minimised or hidden",
     r"\bstart\s+(?:\"[^\"]*\"\s+)?/min\b[^\n]{0,120}(?:%~|\bcmd\b|\bpowershell\b)"),
    ("bat_delete_tree", {BAT}, "low", "T1070.004", "", "deletes files or folders without asking",
     r"\b(?:del|erase)\s+(?:/[sfqa]\S*\s+)+|\b(?:rd|rmdir)\s+(?:/[sq]\s+)+"),
    ("bat_kill", {BAT}, "low", "T1489", "", "ends processes or services", r"\btaskkill\s+/|\bnet\s+stop\b|\bsc\s+stop\b"),

    # ---- PDF-embedded JavaScript (Reader) ----------------------------------
    ("pdf_js_export_launch", {JS}, "high", "T1203", "run", "PDF: extracts and launches an attachment",
     r"exportDataObject\s*\([^)]*nLaunch"),
    ("pdf_js_launch_url", {JS}, "medium", "T1204.002", "", "PDF: opens a URL / submits data",
     r"app\.launchURL|this\.getURL|submitForm"),
    ("pdf_js_exploit_api", {JS}, "high", "T1203", "inject", "PDF: API used by known Reader exploits",
     r"util\.printf|getAnnots\s*\(|Collab\.(?:collectEmailInfo|getIcon)|media\.newPlayer|spell\.customDictionaryOpen"),

    # ---- Python (.py / .pyc, incl. unpacked PyInstaller) -------------------------------------------------------------
    # Matched on deobfuscated / decompiled source and on the dotted-call listing reconstructed from .pyc bytecode.
    ("py_exec", {PY}, "medium", "T1059.006", "run", "executes dynamic code (eval/exec)",
     r"(?<![.\w])(?<!def )(?:eval|exec|execfile)\s*\(\s*(?!\))|\bcompile\s*\([^)\n]*,\s*['\"][^'\"\n]*['\"]\s*,\s*['\"]exec['\"]"),
    ("py_subprocess", {PY}, "medium", "T1059.006", "run", "spawns a process (subprocess/os)",
     r"\bsubprocess\.(?:Popen|call|run|check_output|check_call|getoutput)\b|\bos\.(?:system|popen|startfile|exec[lv]\w*|spawn\w*)\b"),
    ("py_hidden_window", {PY}, "low", "T1564.003", "evade", "starts programs without a window",
     r"\bCREATE_NO_WINDOW\b|\b0x0?8000000\b|\bSW_HIDE\b|\bShowWindow\s*\([^\n]{0,80},\s*0\s*\)"),
    ("py_shell_true", {PY}, "low", "T1059", "", "shell=True (shell command execution)", r"shell\s*=\s*True"),
    ("py_lolbin", {PY}, "medium", "T1218", "run", "names a Windows shell or script host",
     r"\b(?:powershell|pwsh|cmd\.exe|mshta|rundll32|regsvr32|certutil|bitsadmin|wscript|cscript|msiexec)\b"),
    ("py_download", {PY}, "low", "T1105", "fetch", "downloads / connects out",
     r"\burlopen\s*\(|\burlretrieve\s*\(|\brequests\.(?:get|post|request|Session)\b|\bhttp\.client\.HTTPS?Connection\b|"
     r"\bhttpx\.(?:get|post|Client)|\baiohttp\.ClientSession\b|\bwget\.download\b"),
    ("py_socket", {PY}, "low", "T1095", "fetch", "raw socket", r"\bsocket\.socket\s*\(|\bsocket\.create_connection\s*\("),
    ("py_run_key", {PY}, "high", "T1547.001", "persist", "Run-key persistence (registry)", r"CurrentVersion\\{1,2}Run(?:Once)?\b"),
    ("py_persist_registry", {PY}, "low", "T1112", "", "reads or writes the registry",
     r"\b_?winreg\.(?:SetValue|CreateKey|OpenKey|ConnectRegistry)\w*"),
    ("py_persist_os", {PY}, "medium", "T1547", "persist", "persistence (startup folder / task / cron / launch agent)",
     r"\bschtasks\b|\bcrontab\b|Start Menu\\{1,2}Programs\\{1,2}Startup|\bLaunchAgents\b|/etc/rc\.local"),
    ("py_b64", {PY}, "low", "T1140", "decode", "base64 / hex decoding",
     r"\bbase64\.(?:b(?:16|32|64|85)decode|a85decode|urlsafe_b64decode)\b|\bbinascii\.(?:a2b_\w+|unhexlify)\b|\bbytes\.fromhex\s*\("),
    ("py_packed_code", {PY}, "medium", "T1027", "decode", "loads serialised code (marshal)",
     r"\bmarshal\.loads\b|\btypes\.CodeType\b"),
    ("py_pickle", {PY}, "low", "T1027", "", "loads serialised objects (pickle runs code when it loads)",
     r"\b(?:pickle|cPickle|dill)\.loads?\b"),
    ("py_decompress", {PY}, "low", "T1140", "decode", "decompresses data", r"\b(?:zlib|lzma|bz2|gzip)\.decompress\b"),
    ("py_dynamic_import", {PY}, "low", "T1027", "", "dynamic import / attribute resolution",
     r"(?<![.\w])__import__\s*\(\s*(?!name\b)|\bgetattr\s*\(\s*__import__"),
    ("py_inject", {PY}, "high", "T1055", "inject", "memory-injection API through ctypes",
     _INJECT_API.replace("CreateThread|", "", 1) + r"|\b(?:kernel32|k32|windll)\w*\.CreateThread\b|\bCreateThread\s*\(\s*[^)\s]"),
    ("py_ctypes", {PY}, "low", "T1106", "", "calls the Windows API (ctypes)", r"\bctypes\.(?:windll|WinDLL|oledll)\b|\bwindll\."),
    ("py_shellcode", {PY}, "high", "T1055", "inject", "embedded shellcode (\\x escapes)",
     r"['\"](?:\\xfc\\x(?:48|e8|ba)|\\x(?:48\\x31|31\\xc0|90\\x90\\x90))(?:\\x[0-9a-fA-F]{2}|[\x20-\x7e]){20,}"),
    ("py_discovery", {PY}, "low", "T1082", "recon", "host / user discovery",
     r"\bplatform\.(?:system|node|uname|release)\b|\bsocket\.gethostname\b|\bos\.getlogin\b|\bgetpass\.getuser\b|\buuid\.getnode\b"),
    ("py_credentials", {PY}, "high", "T1555", "cred", "reads protected credentials (DPAPI / browser stores)",
     r"\bwin32crypt\b|CryptUnprotectData|\bmoz_cookies\b|\bPK11SDR_Decrypt\b"),
    ("py_keylog", {PY}, "high", "T1056.001", "cred", "records what is typed",
     r"\bpynput\.keyboard\b|\bfrom\s+pynput\b|\bkeyboard\.(?:on_press|on_release|hook|read_event)\s*\(|\bpyHook\b|\bSetWindowsHookEx\w*|\bGetAsyncKeyState\b"),
    ("py_clr", {PY}, "medium", "T1620", "inject", "in-memory .NET load (pythonnet/CLR)",
     r"^\s*import\s+clr\b|\bpythonnet\b|System\.Reflection\.Assembly"),
    ("py_antivm", {PY}, "medium", "T1497.001", "evade", "VM / sandbox / debugger / analysis-tool detection",
     _VM + "|" + _ANALYSIS + r"|\bIsDebuggerPresent\b|\bGetSystemFirmwareTable\b|\bcpu_count\s*\([^)]*\)\s*<"),
    ("py_sleep", {PY}, "low", "T1497.003", "", "long sleep", r"\btime\.sleep\s*\(\s*(?:[1-9]\d{2,}|\d+\s*\*\s*60)"),
    ("py_obfuscator", {PY}, "medium", "T1027", "decode", "protected with a Python obfuscator",
     r"\b(?:__pyarmor__|pyarmor_runtime(?:_\d+)?|__pyc_encrypt|_{4,}\s*=\s*eval|Hyperion|BlankOBF|Kramer|pyobfuscate)\b"),
    ("py_encrypt_files", {PY}, "medium", "T1486", "", "walks the disk and encrypts",
     r"\b(?:Fernet|AES\.new|ChaCha20\w*)\b[^\n]{0,400}\bos\.(?:walk|listdir)\b"),

    # ---- Java (.class constant pool / decompiled source / JSP) -------------------------------------------------------
    # Matched on decompiled source (CFR), on the slash-separated class/method refs mined from the .class constant pool, and on
    # JSP scriptlet text.
    ("java_exec", {JAVA}, "medium", "T1059", "run", "runs OS commands (Runtime/ProcessBuilder)",
     r"\bRuntime\b[./\s]{0,8}(?:getRuntime[./\s(]{0,6})?[./\s]{0,8}exec\b|getRuntime\s*\(\s*\)\s*\.?\s*exec|"
     r"\bProcessBuilder\b(?=\s*\(|\.(?:<init>|start)\b)|java[./]lang[./]ProcessImpl"),
    ("java_script_engine", {JAVA}, "high", "T1059.007", "run", "dynamic script eval (ScriptEngine/Nashorn)",
     r"ScriptEngineManager|getEngineByName|\bNashornScriptEngine\w*"),
    ("java_defineclass", {JAVA}, "high", "T1620", "inject", "in-memory class loading (defineClass)",
     r"\bdefine(?:Hidden|Anonymous)?Class\b"),
    ("java_classloader", {JAVA}, "medium", "T1129", "", "loads classes itself (URLClassLoader / Unsafe)",
     r"\bURLClassLoader\b|sun[./]misc[./]Unsafe"),
    ("java_reflection", {JAVA}, "low", "T1620", "", "reflection (Class.forName / setAccessible)",
     r"Class\.forName|\.getDeclaredMethod\b|\.setAccessible\b"),
    ("java_download", {JAVA}, "medium", "T1105", "fetch", "network download / connection",
     r"java[./]net[./](?:HttpURLConnection|URLConnection)|\bopenConnection\b|\bopenStream\b|java[./]net[./]http[./]HttpClient"),
    ("java_socket", {JAVA}, "medium", "T1095", "fetch", "raw socket",
     r"java[./]net[./]Socket\b|\bServerSocket\b|\bSocketChannel\b"),
    ("java_jndi", {JAVA}, "high", "T1190", "run", "JNDI lookup of a remote object (Log4Shell / injection)",
     r"\$\{jndi:|\b(?:ldaps?|rmi|iiop|corba(?:name|loc))://[\w.\[]"),
    ("java_naming", {JAVA}, "low", "T1190", "", "uses JNDI (InitialContext)", r"javax[./]naming[./]|\bInitialContext\b"),
    ("java_deserialization", {JAVA}, "high", "T1190", "run", "known deserialization gadget",
     r"\bInvokerTransformer\b|\bTemplatesImpl\b|\bBadAttributeValueExpException\b|\bysoserial\b|\bChainedTransformer\b"),
    ("java_objectinput", {JAVA}, "low", "T1190", "", "reads serialised objects", r"\bObjectInputStream\b|\breadUnshared\b"),
    ("java_crypto", {JAVA}, "low", "T1027", "decode", "crypto (payload decryption)",
     r"javax[./]crypto|\bSecretKeySpec\b|\bIvParameterSpec\b"),
    ("java_base64", {JAVA}, "low", "T1140", "decode", "base64 decoding",
     r"java[./]util[./]Base64|Base64\.(?:get\w*Decoder|decode)|BASE64Decoder|\bparseBase64Binary\b"),
    ("java_agent", {JAVA}, "medium", "T1574", "persist", "Java agent (premain/Instrumentation)",
     r"\bpremain\b|\bagentmain\b|Launcher-Agent-Class"),
    ("java_native_load", {JAVA}, "medium", "T1129", "", "loads native code (System.load/JNI)",
     r"System\.load(?:Library)?\s*\(|\bRegisterNatives\b"),
    ("java_disable_security", {JAVA}, "medium", "T1685", "evade", "disables the SecurityManager or the certificate checks",
     r"setSecurityManager\s*\(\s*null|\bsetDefaultHostnameVerifier\b|\bsetDefaultSSLSocketFactory\b"),
    ("java_webshell_input", {JAVA}, "medium", "T1505.003", "", "reads attacker input (JSP/servlet)",
     r"request\.get(?:Parameter|Header|InputStream|Reader|QueryString)\b|getParameterValues"),
    ("java_jsp_scriptlet", {JAVA}, "low", "T1505.003", "", "JSP scriptlet / expression",
     r"<%[=@!]?\s|<jsp:|pageContext\b"),
    ("java_file_write", {JAVA}, "low", "T1105", "drop", "writes files (FileOutputStream)",
     r"\bFileOutputStream\b|\bRandomAccessFile\b"),
    ("java_robot", {JAVA}, "medium", "T1113", "recon", "controls the mouse and keyboard or captures the screen (Robot)",
     r"java[./]awt[./]Robot|\bcreateScreenCapture\b"),
    ("java_persist", {JAVA}, "high", "T1547.001", "persist", "Run-key or startup persistence",
     r"CurrentVersion\\+Run\b|Start Menu\\+Programs\\+Startup|\bLaunchAgents\b"),
    ("java_defender", {JAVA}, "high", "T1685", "evade", "turns off or excludes from the antivirus",
     r"Add-MpPreference|Set-MpPreference|\bExclusionPath\b"),
    ("java_steal", {JAVA}, "high", "T1555", "cred", "reaches for browser passwords, game or chat sessions",
     r"\bLogin Data\b|\bLocal Storage[/\\]+leveldb\b|\blauncher_accounts\.json\b|\bCrypt32Util\b|\bcryptUnprotectData\b|"
     r"discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot"),
]


# Combinations: things that one by one are ordinary. Every pattern has to be in the script; ``near`` = within that many characters
# of the first one (0: anywhere).
_COMBOS: list[tuple[str, set[str], str, str, str, str, int, list[str]]] = [
    ("js_html_smuggling", {JS}, "high", "T1027.006", "drop", "builds a file from data inside the page and saves it (HTML smuggling)", 0,
     [r"new\s+Blob\s*\(|createObjectURL|msSaveOrOpenBlob|msSaveBlob",
      r"\batob\s*\(|\bUint8Array\b|fromCharCode|charCodeAt|\bfetch\s*\(\s*['\"`]data:",
      r"\.download\s*=|['\"]download['\"]|msSaveOrOpenBlob|msSaveBlob|\.click\s*\(|\blocation(?:\.href)?\s*=",
      r"[A-Za-z0-9+/]{200,}|(?:0x[0-9a-f]{1,2},\s*){40}|(?:\d{1,3},\s*){60}|\bdata:application/|(?:[0-9a-f]{2}){150}"]),
    ("js_clickfix", {JS}, "high", "T1204.004", "run", "copies a command to the clipboard for the user to paste (ClickFix)", 0,
     [r"clipboard\.writeText|execCommand\s*\(\s*['\"]copy|clipboardData\.setData|ClipboardItem\s*\(",
      r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,400}(?:\s[-/](?:w\w*\s+[\\\"']*(?:h|1)|e(?:nc?|c)?\w*\s+[\\\"']*[\w+/=]{16})|Download(?:String|File)|FromBase64String|-nop\b)|\bmshta\b|"
      r"\bcmd(?:\.exe)?\s*/c|\bmsiexec\b[^\n]{0,40}/|\brundll32\b|\bosascript\b|\bbase64\s+(?:-d|-D|--decode)\b|\bxattr\s+-|\bfinger(?:\.exe)?\s+\S+@"]),
    ("js_copies_installer", {JS}, "medium", "T1204.004", "run", "copies to the clipboard a command that downloads a script and runs it: installers do it, and ClickFix too", 0,
     [r"clipboard\.writeText|execCommand\s*\(\s*['\"]copy|clipboardData\.setData|ClipboardItem\s*\(",
      r"\b(?:curl|wget)\b[^\n]{0,300}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\b(?:ba|z)?sh\s+-c\s+[\\\"']*\$\(\s*curl\b|\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n]{0,300}\|\s*(?:iex|Invoke-Expression)\b"]),
    ("js_credential_exfil", {JS}, "high", "T1056.003", "exfil", "takes what is typed as a password and sends it itself", 400,
     [r"(?:password|passwd|contrase\w+|passcode|clave)\w*['\"\])]*\s*(?:\)\s*)?\.(?:value|val\s*\()|\bFormData\s*\([^\n]{0,200}password",
      r"(?<![.\w])fetch\s*\(|XMLHttpRequest|\$\.(?:post|ajax)|\baxios\b|sendBeacon"]),
    ("js_chain_payload", {JS}, "high", "T1102.001", "fetch", "asks a contract of a blockchain for an address or a code, and uses it (EtherHiding)", 2500,
     [r"['\"]eth_call['\"]|\beth_call\s*\(", r"\bdata['\"]?\s*:\s*['\"]0x[0-9a-f]{8}|['\"]0x[0-9a-f]{8}['\"]", r"['\"]0x[0-9a-f]{40}['\"]",
      r"\.src\s*=|setAttribute\s*\(\s*['\"]src|\beval\s*\(|\b(?-i:Function)\s*\(|document\.write|\.innerHTML\s*=|insertAdjacentHTML|\blocation(?:\.href)?\s*=|location\.(?:replace|assign)\s*\(|\bimport\s*\(|child_process|clipboard"]),
    ("js_chain_library", {JS}, "high", "T1102.001", "fetch", "asks a blockchain, with a library or a public service, for an address or a code, and uses it (EtherHiding)", 2500,
     [r"\b(?:JsonRpcProvider|HttpProvider|Web3)\s*\(\s*['\"`]https?://(?!127\.|localhost)|['\"]getSignaturesForAddress['\"]|\bapi\.trongrid\.io/v1/|\.aptoslabs\.com/v1/accounts/",
      r"(?<![.\w$])eval\s*\(|\b(?-i:Function)\s*\(\s*(?!['\"`]return this)[\w$'\"`]|createElement\s*\(\s*['\"`]script['\"`]|\bdocument\.write\s*\(|"
      r"\b(?:window|document|self|top|parent)\.location(?:\.href)?\s{0,20}=(?!\s{0,20}[='\"`])|\blocation\.(?:replace|assign)\s{0,20}\((?!\s{0,20}['\"`])"]),
    ("js_jxa_dropper", {JS}, "high", "T1059.007", "run", "downloads something on a Mac and runs it (JavaScript for Automation)", 0,
     [r"\bObjC\.(?:import|unwrap|bindFunction)\b|\$\.NS[A-Z]\w+|\bApplication\.currentApplication\b",
      r"\bNSURLSession\b|\bNSURLDownload\b|\bNSURLConnection\b|(?:data|string)WithContentsOfURL|initWithContentsOfURL|\bcurl\s",
      r"\bNSTask\b|\bdoShellScript\b|\$\.(?:system|popen|execv\w*|posix_spawn)\b|\blaunchedTaskWith|\bopenApplicationAtURL|\blaunchApplication|\bopenURL\b|\bcodesign\b|\bsetAttributesOfItemAtPath"]),
    ("js_wsh_dropper", {JS, VBS}, "high", "T1105", "drop", "downloads a file and saves it to the disk", 0,
     [r"MSXML2\.(?:Server)?XMLHTTP|Microsoft\.XMLHTTP|WinHttp\.WinHttpRequest", r"ADODB\.Stream|\.SaveToFile\b|\.CreateTextFile\b"]),
    ("ps_download_run", {PS}, "high", "T1059.001", "run", "runs what it downloads without saving it", 300,
     [r"\bInvoke-Expression\b|(?<![\w.-])iex\b|\[scriptblock\]::Create|Reflection\.Assembly\]::Load\s*\(",
      r"\bDownload(?:String|Data)\b|\bInvoke-WebRequest\b|(?<![\w.-])(?:iwr|irm|curl)\b|\bInvoke-RestMethod\b|\bOpenRead\b|\bResolve-DnsName\b"]),
    ("ps_decode_run", {PS}, "high", "T1027", "run", "decodes hidden data and runs it as code", 400,
     [r"\bInvoke-Expression\b|(?<![\w.-])iex\b|\[scriptblock\]::Create|Reflection\.Assembly\]::Load\s*\(|\.EntryPoint\b",
      r"FromBase64String|(?:Gzip|Deflate)Stream|-bxor|FromHexString|\[char\[?\]?\]\s*\(?\$?\w+"]),
    ("ps_reverse_shell", {PS}, "high", "T1059.001", "lateral", "gives a remote computer a shell (reverse shell)", 0,
     [r"Net\.Sockets\.(?:TcpClient|Socket|NetworkStream)|\bSslStream\b", r"\.GetStream\s*\(|\bSslStream\b",
      r"\bInvoke-Expression\b|(?<![\w.-])iex\b|cmd(?:\.exe)?['\"]|\[scriptblock\]::Create|\bRedirectStandard(?:Input|Output)\b"]),
    ("py_decode_exec", {PY}, "high", "T1027", "run", "decodes hidden data and runs it as code", 400,
     [r"(?<![.\w])(?:exec|eval)\s*\(",
      r"\bb(?:16|32|64|85)decode\b|\ba85decode\b|\bdecompress\s*\(|\bmarshal\.loads\b|\bfromhex\b|\bunhexlify\b|\bFernet\b|\.decrypt\s*\("]),
    ("py_download_exec", {PY}, "high", "T1059.006", "run", "runs what it downloads", 300,
     [r"(?<![.\w])(?:exec|eval)\s*\(", r"\burlopen\s*\(|\brequests\.get\b|\bhttpx\.get\b"]),
    ("py_reverse_shell", {PY}, "high", "T1059.006", "lateral", "gives a remote computer a shell (reverse shell)", 1500,
     [r"\bsocket\.socket\s*\(", r"\.connect\s*\(\s*\(", r"\bdup2\b|\bpty\.spawn\b|\b(?:Popen|check_output|getoutput)\s*\([^\n]{0,80}(?:recv|decode|/bin/|cmd)|"
      r"\brecv\s*\([^\n]{0,200}\n[^\n]{0,200}\b(?:Popen|check_output|system|popen)\s*\("]),
    ("py_ransom", {PY}, "high", "T1486", "impact", "encrypts the user's files", 0,
     [r"\bFernet\b|\bAES\.new\b|\bChaCha20\w*\b|\bPKCS1_OAEP\b", r"\bos\.walk\s*\(|\.rglob\s*\(",
      r"\bos\.(?:rename|remove|unlink)\s*\(|\.encrypted\b|\.locked\b", r"(?i)\b(?:ransom|bitcoin|decrypt your|your files|monero)\b"]),
    ("vbs_decode_exec", {VBS}, "high", "T1027", "run", "decodes hidden text and runs it as code", 600,
     [r"(?:^|[:\n]|\bThen\s|\bElse\s)\s*Execute(?:Global)?\s*[(\s]|(?<![.\w'\"])Eval\s*\(", r"\bChrW?\s*\(|StrReverse|bin\.base64|\bReplace\s*\(|\bMid\s*\("]),
    ("java_webshell", {JAVA}, "high", "T1505.003", "run", "runs the commands it receives in a web request (web shell)", 0,
     [r"request\.get(?:Parameter|Header|InputStream|Reader|QueryString)\b|getParameterValues",
      r"\bRuntime\b[^\n]{0,40}\bexec\b|\bnew\s+ProcessBuilder\b|\bdefineClass\b|\bScriptEngineManager\b"]),
    ("java_dropper", {JAVA}, "high", "T1105", "drop", "downloads a file, saves it and runs it", 0,
     [r"\bopenConnection\b|\bopenStream\b|java[./]net[./]http[./]HttpClient", r"\bFileOutputStream\b|java[./]nio[./]file[./]Files\b",
      r"\bRuntime\b[^\n]{0,40}\bexec\b|\bProcessBuilder\b", r"\bjava\.io\.tmpdir\b|\bcreateTempFile\b|\bAPPDATA\b|\.exe\b"]),
]

_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

# The rules of the command line go to every language that can start one.
_ANY_WINDOWS = {PS, BAT, VBS, JS, PY, GEN}
_COMPILED: dict[str, tuple[set[str], str, str, str, re.Pattern]] = {
    rid: (langs, sev, attack, label, re.compile(rx, re.IGNORECASE))
    for rid, langs, sev, attack, _tag, label, rx in _RULES
    + [(rid, _ANY_WINDOWS, *rest) for rid, *rest in _COMMANDS] + [(rid, {PY} if rid == "sh_keychain" else {GEN, PY}, *rest) for rid, *rest in _UNIX]
}
_WORDS = {rid: litscan.words(v[4].pattern) for rid, v in _COMPILED.items()}
_TAG: dict[str, str] = {r[0]: r[4] for r in _RULES} | {r[0]: r[3] for r in _COMMANDS + _UNIX} | {c[0]: c[4] for c in _COMBOS} | {
    # the ones of the generic engine (genscript)
    "script_shellcode_loader": "inject", "script_process_injection": "inject", "script_dll_load": "inject", "script_lua_host": "run",
    "script_download": "fetch", "script_exec": "run", "script_eval": "run", "script_decode": "decode", "script_persistence": "persist",
    "script_unhook": "evade", "script_av_check": "evade", "script_amsi_etw_patch": "evade", "script_password_prompt": "cred",
    "script_keychain_access": "cred"}
_COMBINED = [(rid, langs, sev, attack, label, near, [re.compile(p, re.IGNORECASE) for p in parts])
             for rid, langs, sev, attack, _tag, label, near, parts in _COMBOS]

_PART_WORDS = {p.pattern: litscan.words(p.pattern) for c in _COMBINED for p in c[6]}


# Lines that are only a comment say nothing about what the script does (they do hold the bait of a pasted command).
_COMMENT = {PS: re.compile(r"\s*#(?!>)"), PY: re.compile(r"\s*#"), VBS: re.compile(r"\s*(?:'|rem\s)", re.IGNORECASE),
            GEN: re.compile(r"\s*#(?!!)"), BAT: re.compile(r"\s*@?(?:rem\s|::)", re.IGNORECASE)}
_IN_COMMENTS = {"cmd_clickfix", "cmd_filefix"}
_IMPLIES = {"cmd_task_loose": "cmd_task", "cmd_service_loose": "cmd_service"}
_ENCODED_MIN = 96
_ENCODED_RUN = re.compile(r"[A-Za-z0-9+/]{96,}={0,2}|[0-9A-Fa-f]{96,}")


def rules_for(lang: str) -> list[str]:
    """Rule ids that apply to a language (for docs / tests)."""
    return [rid for rid, (langs, *_rest) in _COMPILED.items() if lang in langs] + [c[0] for c in _COMBINED if lang in c[1]]


def _together(code: str, parts: list[re.Pattern], near: int) -> int:
    """Offset of the first part when every part is in the code (near each other), or -1."""
    first = None
    low = litscan.lower(code)
    for rx in parts:
        words = _PART_WORDS[rx.pattern]
        if words is not None and not any(w in low for w in words):
            return -1
    for i, rx in enumerate(parts):
        m = rx.search(code)
        if not m:
            return -1
        first = m if i == 0 else first
    if not near:
        return first.start()
    for n, m in enumerate(parts[0].finditer(code)):
        if n >= 200:
            break
        around = code[max(0, m.start() - near):m.end() + near]
        if all(rx.search(around) for rx in parts[1:]):
            return m.start()
    return -1


_RUNS_HERE = re.compile(r"ActiveXObject|WScript|child_process|doShellScript|\beval\s*\(|Function\s*\(\s*['\"a-z]")


def scan(code: str, lang: str) -> list[dict[str, Any]]:
    """Behaviour hits in ``code`` for ``lang``.

    Returns the parsers' hit shape: ``rule``/``severity``/``label``/
    ``line_no``/``line`` plus ``attack``; the ATT&CK id is appended to the
    label so it reaches the finding detail and the UI.
    """
    hits: list[dict[str, Any]] = []
    lines = code.splitlines() or [""]
    # long base64 / hex runs are data, not code: a rule word inside one ("vbox" in a
    # base64 blob) is no behaviour — matched on the line with those runs shortened
    masked = [_ENCODED_RUN.sub(lambda m: m.group(0)[:24] + " " * (len(m.group(0)) - 24), ln) if len(ln) >= _ENCODED_MIN else ln
              for ln in lines]
    comment = _COMMENT.get(lang)
    # (a very long one is not a note: code whose line breaks were lost, or something hidden there)
    notes = {no for no, ln in enumerate(masked) if len(ln) < 400 and comment and comment.match(ln)}
    text = "\n".join("" if no in notes else ln for no, ln in enumerate(masked)) if notes else "\n".join(masked)
    starts = [0]
    for no, ln in enumerate(masked):
        starts.append(starts[-1] + (0 if no in notes else len(ln)) + 1)

    def add(rid: str, sev: str, attack: str, label: str, no: int) -> None:
        hits.append({"rule": rid, "severity": sev, "attack": attack, "label": f"{label} · {attack}" if attack else label,
                     "line_no": no, "line": lines[no - 1].strip()[:300]})

    low = litscan.lower(text)
    seen: dict[str, tuple[int, ...]] = {}

    def lines_with(word: str) -> tuple[int, ...]:
        """The lines (from 0) that have the word."""
        if word not in seen:
            found, at = [], low.find(word)
            while at >= 0:
                no = bisect.bisect_right(starts, at) - 1
                found.append(no)
                at = low.find(word, starts[no + 1])
            seen[word] = tuple(found)
        return seen[word]

    for rid, (langs, sev, attack, label, rx) in _COMPILED.items():
        if lang not in langs:
            continue
        words, count = _WORDS[rid], 0
        if rid in _IN_COMMENTS:
            where = range(len(masked))
        else:
            where = (n for n in range(len(masked)) if n not in notes) if words is None else sorted({n for w in words for n in lines_with(w)})
        for no in where:
            if rx.search(masked[no]):
                add(rid, sev, attack, label, no + 1)
                count += 1
                if count >= _HITS_PER_RULE:
                    break
    for rid, langs, sev, attack, label, near, parts in _COMBINED:
        if lang in langs:
            # (the smuggled file is the long run itself: that rule looks at the code as it is)
            where = _together(code if rid == "js_html_smuggling" else text, parts, near)
            if where >= 0:
                add(rid, sev, attack, label, (code.count("\n", 0, where) + 1 if rid == "js_html_smuggling" and len(lines) > 1
                                              else min(bisect.bisect_right(starts, where), len(lines))))
    # a page that copies the line of an installer does not run it: it is said once, and not as if the script did it
    names = {h["rule"] for h in hits}
    if lang == JS and "js_copies_installer" in names and "js_clickfix" not in names and not _RUNS_HERE.search(text):
        for h in hits:
            if h["rule"] in ("cmd_ps_payload", "sh_download_run"):
                h["severity"] = "medium"
    # "creates a task" says nothing new next to "creates a task that runs a file from the temporary folder"
    said = {(_IMPLIES[h["rule"]], h["line_no"]) for h in hits if h["rule"] in _IMPLIES}
    return sorted((h for h in hits if (h["rule"], h["line_no"]) not in said), key=lambda h: (h["line_no"], h["rule"]))


# Rules that read text on its own (the strings of a program): what a script needs around it is not there.
_TEXT_SKIP = {"cmd_clickfix", "cmd_admin_share", "cmd_download", "cmd_recon", "cmd_compile", "cmd_attrib_hide", "sh_recon", "sh_download",
              "sh_screen_clip", "sh_dns_exfil", "sh_hidden_exec", "sh_decode", "cmd_kill_services", "cmd_driver", "cmd_service",
              "cmd_policy_lock", "cmd_mark_of_web", "cmd_domain_query", "cmd_permissions", "sh_service", "sh_timestomp"}


def scan_text(text: str, unix: bool = False) -> list[dict[str, Any]]:
    """The command lines in loose text (the strings of a binary), one per line: only the rules of commands, and among them the
    ones that say something without a script around."""
    rules = {r[0] for r in (_COMMANDS + _UNIX if unix else _COMMANDS)} - _TEXT_SKIP
    return [h for h in scan(text, GEN) if h["rule"] in rules and h["severity"] in ("high", "medium")]


def risk_escalation(hits: list[dict[str, Any]]) -> dict[str, Any] | None:
    """When a script has several steps of an attack, it is a chain and not an isolated oddity. Returns a synthetic finding, or None:

    - *high* when one of the steps is a high rule and there is at least another different step;
    - *medium* when they are ordinary one by one but three different steps are together (discovery does not count)."""
    strong: dict[str, set[str]] = {}
    steps: dict[str, set[str]] = {}
    for h in hits:
        tag = _TAG.get(h["rule"], "")
        if not tag or h["severity"] not in ("high", "medium"):
            continue
        steps.setdefault(tag, set()).add(h["rule"])
        if h["severity"] == "high":
            strong.setdefault(tag, set()).add(h["rule"])
    real = [t for t in steps if t != "recon"]
    if strong and len(real) >= 2:
        severity, label = "high", "several steps of an attack in one script"
    elif len(real) >= 3:
        severity, label = "medium", "several steps that together deserve a look"
    else:
        return None
    return {"rule": "script_attack_chain", "severity": severity, "attack": "T1059",
            "label": f"{label}: {', '.join(TAGS[t] for t in real)}",
            "detail": "chains: " + ", ".join(sorted(r for t in real for r in steps[t]))}
