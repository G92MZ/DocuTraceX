# Detection rules

Behaviour-rule catalogue applied by the scripting engine over the **deobfuscated** code of every scripting language (JavaScript/JScript, PowerShell, VBScript, batch/cmd, Python, Java and the ones the generic engine reads: AutoIt, Perl, PHP, Lua, Ruby, shell, AppleScript…). Each rule is a finding you can mark, with its MITRE ATT&CK technique and the matching line as evidence. The rules live in `docutracex/parsers/script_rules.py` (one per language, and combinations) and `docutracex/parsers/command_rules.py` (Windows and Unix commands); the tables below are written from them by `python scripts/rules_doc.py`.

**What the severity means**

- **high** — hardly any legitimate use as it is written (it dumps LSASS, deletes the shadow copies, runs what it downloads without saving it).
- **medium** — administrators and installers do it too: it needs to be read in its context.
- **low / info** — context: ordinary in almost any script, useful to know what this one is made of.

A severity is not an opinion: each rule was measured against thousands of ordinary scripts (public projects, package managers, system tools) and against the public Atomic Red Team test commands. A rule that fired often on the ordinary ones was lowered, narrowed or split.

**Steps.** Most rules belong to a step of an attack (download, execution, persistence, evasion…). `script_attack_chain` puts them together: *high* when one of the steps is a high rule and there is at least another different one; *medium* when the steps are ordinary one by one but there are three or more. A line that is only a comment does not count.

Languages run through their own deobfuscator first: JS cascade (multi-pass decode, `eval`/`Function` unfolding, Dean Edwards/JSFuck/AAEncode/JJEncode), PowerShell layers (`-enc`, `FromBase64String`, backticks, `[char]`, `-f`, IEX), VBScript (`.vbe` decode, `Chr`/`&`/`StrReverse`/`Execute`), batch (caret escaping, `set` indirection, `%VAR:~%`, delayed expansion), Python (`.py`: light `base64`/hex/`exec` decode; `.pyc`: pseudo-source rebuilt by the own bytecode reader, else raw string carving). The engine runs at the top level and inside the nested tree; the full source (original + deobfuscated) is dumped to `extracted/code/`.

<!-- rules:begin (python scripts/rules_doc.py) -->

### JavaScript (40)

| Rule | Severity | ATT&CK | Step | Behaviour |
|---|---|---|---|---|
| `js_chain_library` | high | T1102.001 | download | asks a blockchain, with a library or a public service, for an address or a code, and uses it (EtherHiding) |
| `js_chain_payload` | high | T1102.001 | download | asks a contract of a blockchain for an address or a code, and uses it (EtherHiding) |
| `js_clickfix` | high | T1204.004 | execution | copies a command to the clipboard for the user to paste (ClickFix) |
| `js_credential_exfil` | high | T1056.003 | exfiltration | takes what is typed as a password and sends it itself |
| `js_heap_spray` | high | T1203 | injection | heap-spray / shellcode pattern |
| `js_html_smuggling` | high | T1027.006 | file drop | builds a file from data inside the page and saves it (HTML smuggling) |
| `js_jxa_dropper` | high | T1059.007 | execution | downloads something on a Mac and runs it (JavaScript for Automation) |
| `js_wallet_drain` | high | T1657 | credential theft | asks a crypto wallet to approve transfers |
| `js_wscript_shell` | high | T1059.007 | execution | runs commands (WScript.Shell / ShellExecute) |
| `js_wsh_dropper` | high | T1105 | file drop | downloads a file and saves it to the disk |
| `pdf_js_exploit_api` | high | T1203 | injection | PDF: API used by known Reader exploits |
| `pdf_js_export_launch` | high | T1203 | execution | PDF: extracts and launches an attachment |
| `ps_hollow_host` | high | T1055.012 | injection | targets a .NET host binary for injection (process hollowing) |
| `ps_keylog` | high | T1056.001 | credential theft | keylogging API |
| `wsh_dotnet_load` | high | T1620 | injection | loads .NET in memory (DotNetToJScript) |
| `wsh_run_key` | high | T1547.001 | persistence | Run-key persistence (registry) |
| `wsh_script_moniker` | high | T1218 | execution | runs a remote scriptlet (script: moniker) |
| `js_activex` | medium | T1059.007 | — | creates COM objects (ActiveXObject / WScript.CreateObject) |
| `js_child_process` | medium | T1059.007 | execution | starts programs from Node.js (child_process) |
| `js_copies_installer` | medium | T1204.004 | execution | copies to the clipboard a command that downloads a script and runs it: installers do it, and ClickFix too |
| `js_devtools` | medium | T1622 | defence evasion | stops the page from being inspected (F12, right button, debugger loop) |
| `js_download` | medium | T1105 | download | network request with a Windows object (XMLHTTP / WinHttp) |
| `js_file_write` | medium | T1105 | file drop | writes files (ADODB.Stream / FileSystemObject) |
| `js_lolbin` | medium | T1218 | execution | names a Windows shell or script host |
| `js_regwrite` | medium | T1112 | — | writes the registry (RegWrite) |
| `pdf_js_launch_url` | medium | T1204.002 | — | PDF: opens a URL / submits data |
| `wsh_b64_xml` | medium | T1140 | decoding | decodes base64 with an XML element |
| `wsh_sleep` | medium | T1497.003 | defence evasion | long sleep (sandbox evasion) |
| `wsh_task_object` | medium | T1053.005 | persistence | creates a scheduled task (Schedule.Service) |
| `js_atob` | low | T1140 | — | base64 decoding (atob) |
| `js_blob` | low | T1027.006 | — | builds a file in the browser (Blob) |
| `js_document_write` | low | T1059.007 | — | document.write |
| `js_eval` | low | T1059.007 | — | eval() of dynamic code |
| `js_fromcharcode` | low | T1140 | — | String.fromCharCode |
| `js_function_ctor` | low | T1059.007 | — | Function constructor |
| `js_redirect` | low | T1204.001 | — | navigates / redirects |
| `js_unescape` | low | T1140 | — | unescape() / percent-decoding |
| `js_web_request` | low | T1071.001 | — | network request of the page (fetch / XMLHttpRequest / WebSocket) |
| `wsh_discovery` | low | T1082 | discovery | host discovery |
| `wsh_wmi` | low | T1047 | — | asks WMI (winmgmts) |

### PowerShell (44)

| Rule | Severity | ATT&CK | Step | Behaviour |
|---|---|---|---|---|
| `ps_amsi` | high | T1685 | defence evasion | AMSI bypass |
| `ps_cred_access` | high | T1003 | credential theft | reads protected credentials (DPAPI, the vault, LSASS) |
| `ps_decode_run` | high | T1027 | execution | decodes hidden data and runs it as code |
| `ps_download_run` | high | T1059.001 | execution | runs what it downloads without saving it |
| `ps_dynamic_api` | high | T1106 | injection | finds Windows functions by itself (GetProcAddress by reflection, delegates) |
| `ps_etw_patch` | high | T1685 | defence evasion | stops the logging of PowerShell (ETW, script-block logging) |
| `ps_hollow_host` | high | T1055.012 | injection | targets a .NET host binary for injection (process hollowing) |
| `ps_keylog` | high | T1056.001 | credential theft | keylogging API |
| `ps_reflection_load` | high | T1620 | injection | loads a .NET program from memory |
| `ps_reverse_shell` | high | T1059.001 | remote access | gives a remote computer a shell (reverse shell) |
| `ps_run_key` | high | T1547.001 | persistence | Run-key persistence (registry) |
| `ps_shellcode` | high | T1055 | injection | memory-injection API |
| `ps_wmi_persist` | high | T1546.003 | persistence | WMI event-subscription persistence |
| `ps_antivm` | medium | T1497.001 | defence evasion | VM / sandbox / analysis-tool detection |
| `ps_bits` | medium | T1197 | download | BITS transfer |
| `ps_clear_logs` | medium | T1685.005 | defence evasion | clears event logs or the PowerShell history |
| `ps_clipboard` | medium | T1115 | discovery | reads or replaces the clipboard |
| `ps_cloud_access` | medium | T1098 | persistence | gives an account or application rights in Azure / Entra ID |
| `ps_compressed` | medium | T1027.015 | decoding | decompresses data in memory (GZip / Deflate) |
| `ps_cred_prompt` | medium | T1056.002 | credential theft | asks the user for their password (Get-Credential / PromptForCredential) |
| `ps_dns` | medium | T1071.004 | exfiltration | DNS query built by the script / TXT records |
| `ps_downgrade` | medium | T1689 | defence evasion | asks for PowerShell 2, which has no logging |
| `ps_download` | medium | T1105 | download | downloads / connects out |
| `ps_encoded` | medium | T1027 | decoding | decodes base64 or runs an encoded command |
| `ps_hidden` | medium | T1564.003 | defence evasion | hidden window or execution policy bypassed |
| `ps_iex` | medium | T1059.001 | execution | executes a string as code (Invoke-Expression) |
| `ps_lolbin` | medium | T1218 | execution | invokes a Windows program that can run other code |
| `ps_mail_exfil` | medium | T1048.003 | exfiltration | sends mail from the script |
| `ps_mailbox` | medium | T1114.003 | exfiltration | changes who can read a mailbox, or forwards and hides its mail (Exchange / Microsoft 365) |
| `ps_obfusc` | medium | T1027 | decoding | obfuscated code (characters, backticks, shuffled format strings) |
| `ps_persist` | medium | T1053.005 | persistence | persistence (scheduled task / registry Run key) |
| `ps_profile` | medium | T1546.013 | persistence | writes the PowerShell profile (runs at every start) |
| `ps_public_ip` | medium | T1016 | discovery | asks a website for the public address or the country |
| `ps_remoting` | medium | T1021.006 | remote access | runs commands on other computers (PowerShell remoting) |
| `ps_screenshot` | medium | T1113 | discovery | takes screenshots |
| `ps_scriptblock` | medium | T1059.001 | execution | builds code at run time ([scriptblock]::Create) |
| `ps_service` | medium | T1543.003 | persistence | creates a service |
| `ps_sleep` | medium | T1497.003 | defence evasion | long sleep (sandbox evasion) |
| `ps_socket` | medium | T1095 | download | raw network connection (TcpClient / UdpClient) |
| `ps_timestomp` | medium | T1070.006 | defence evasion | changes the dates of a file |
| `ps_xor` | medium | T1027.013 | decoding | decrypts data with XOR or AES |
| `ps_addtype` | low | T1059.001 | — | compiles code in the script (Add-Type / DllImport) |
| `ps_discovery` | low | T1082 | discovery | host / domain discovery |
| `ps_exec` | low | T1059.001 | execution | starts programs (Start-Process / Invoke-Item) |

### VBScript (23)

| Rule | Severity | ATT&CK | Step | Behaviour |
|---|---|---|---|---|
| `js_wsh_dropper` | high | T1105 | file drop | downloads a file and saves it to the disk |
| `ps_hollow_host` | high | T1055.012 | injection | targets a .NET host binary for injection (process hollowing) |
| `ps_keylog` | high | T1056.001 | credential theft | keylogging API |
| `ps_shellcode` | high | T1055 | injection | memory-injection API |
| `vbs_decode_exec` | high | T1027 | execution | decodes hidden text and runs it as code |
| `vbs_exec` | high | T1059.005 | execution | executes a dynamic string |
| `wsh_dotnet_load` | high | T1620 | injection | loads .NET in memory (DotNetToJScript) |
| `wsh_run_key` | high | T1547.001 | persistence | Run-key persistence (registry) |
| `wsh_script_moniker` | high | T1218 | execution | runs a remote scriptlet (script: moniker) |
| `js_regwrite` | medium | T1112 | — | writes the registry (RegWrite) |
| `ps_public_ip` | medium | T1016 | discovery | asks a website for the public address or the country |
| `vbs_antivm` | medium | T1497.001 | defence evasion | VM / sandbox detection |
| `vbs_download` | medium | T1105 | download | network request |
| `vbs_file` | medium | T1105 | file drop | writes files |
| `vbs_lolbin` | medium | T1218 | execution | invokes a Windows shell or script host |
| `vbs_obfusc` | medium | T1027 | decoding | obfuscation primitives (many Chr, StrReverse, hex) |
| `vbs_shell` | medium | T1059.005 | execution | runs commands (WScript.Shell / ShellExecute) |
| `wsh_b64_xml` | medium | T1140 | decoding | decodes base64 with an XML element |
| `wsh_sleep` | medium | T1497.003 | defence evasion | long sleep (sandbox evasion) |
| `wsh_task_object` | medium | T1053.005 | persistence | creates a scheduled task (Schedule.Service) |
| `vbs_activex` | low | T1059.005 | — | creates or uses a COM object |
| `wsh_discovery` | low | T1082 | discovery | host discovery |
| `wsh_wmi` | low | T1047 | — | asks WMI (winmgmts) |

### Batch (9)

| Rule | Severity | ATT&CK | Step | Behaviour |
|---|---|---|---|---|
| `bat_run_key` | high | T1547.001 | persistence | Run-key persistence (registry) |
| `bat_hidden_start` | medium | T1564.003 | defence evasion | relaunches itself minimised or hidden |
| `bat_obfusc` | medium | T1027 | decoding | obfuscated batch (carets, characters taken out of variables) |
| `bat_powershell` | medium | T1059.001 | execution | spawns PowerShell |
| `ps_public_ip` | medium | T1016 | discovery | asks a website for the public address or the country |
| `bat_delete_tree` | low | T1070.004 | — | deletes files or folders without asking |
| `bat_download` | low | T1105 | download | names a download tool (curl / wget) |
| `bat_kill` | low | T1489 | — | ends processes or services |
| `bat_lolbin` | low | T1218 | — | invokes a Windows program that can run other code |

### Python (34)

| Rule | Severity | ATT&CK | Step | Behaviour |
|---|---|---|---|---|
| `bat_run_key` | high | T1547.001 | persistence | Run-key persistence (registry) |
| `py_credentials` | high | T1555 | credential theft | reads protected credentials (DPAPI / browser stores) |
| `py_decode_exec` | high | T1027 | execution | decodes hidden data and runs it as code |
| `py_download_exec` | high | T1059.006 | execution | runs what it downloads |
| `py_inject` | high | T1055 | injection | memory-injection API through ctypes |
| `py_keylog` | high | T1056.001 | credential theft | records what is typed |
| `py_ransom` | high | T1486 | damage | encrypts the user's files |
| `py_reverse_shell` | high | T1059.006 | remote access | gives a remote computer a shell (reverse shell) |
| `py_run_key` | high | T1547.001 | persistence | Run-key persistence (registry) |
| `py_shellcode` | high | T1055 | injection | embedded shellcode (\x escapes) |
| `ps_clipboard` | medium | T1115 | discovery | reads or replaces the clipboard |
| `ps_public_ip` | medium | T1016 | discovery | asks a website for the public address or the country |
| `ps_screenshot` | medium | T1113 | discovery | takes screenshots |
| `py_antivm` | medium | T1497.001 | defence evasion | VM / sandbox / debugger / analysis-tool detection |
| `py_clr` | medium | T1620 | injection | in-memory .NET load (pythonnet/CLR) |
| `py_encrypt_files` | medium | T1486 | — | walks the disk and encrypts |
| `py_exec` | medium | T1059.006 | execution | executes dynamic code (eval/exec) |
| `py_lolbin` | medium | T1218 | execution | names a Windows shell or script host |
| `py_obfuscator` | medium | T1027 | decoding | protected with a Python obfuscator |
| `py_packed_code` | medium | T1027 | decoding | loads serialised code (marshal) |
| `py_persist_os` | medium | T1547 | persistence | persistence (startup folder / task / cron / launch agent) |
| `py_subprocess` | medium | T1059.006 | execution | spawns a process (subprocess/os) |
| `py_b64` | low | T1140 | decoding | base64 / hex decoding |
| `py_ctypes` | low | T1106 | — | calls the Windows API (ctypes) |
| `py_decompress` | low | T1140 | decoding | decompresses data |
| `py_discovery` | low | T1082 | discovery | host / user discovery |
| `py_download` | low | T1105 | download | downloads / connects out |
| `py_dynamic_import` | low | T1027 | — | dynamic import / attribute resolution |
| `py_hidden_window` | low | T1564.003 | defence evasion | starts programs without a window |
| `py_persist_registry` | low | T1112 | — | reads or writes the registry |
| `py_pickle` | low | T1027 | — | loads serialised objects (pickle runs code when it loads) |
| `py_shell_true` | low | T1059 | — | shell=True (shell command execution) |
| `py_sleep` | low | T1497.003 | — | long sleep |
| `py_socket` | low | T1095 | download | raw socket |

### Java (25)

| Rule | Severity | ATT&CK | Step | Behaviour |
|---|---|---|---|---|
| `java_defender` | high | T1685 | defence evasion | turns off or excludes from the antivirus |
| `java_defineclass` | high | T1620 | injection | in-memory class loading (defineClass) |
| `java_deserialization` | high | T1190 | execution | known deserialization gadget |
| `java_dropper` | high | T1105 | file drop | downloads a file, saves it and runs it |
| `java_jndi` | high | T1190 | execution | JNDI lookup of a remote object (Log4Shell / injection) |
| `java_persist` | high | T1547.001 | persistence | Run-key or startup persistence |
| `java_script_engine` | high | T1059.007 | execution | dynamic script eval (ScriptEngine/Nashorn) |
| `java_steal` | high | T1555 | credential theft | reaches for browser passwords, game or chat sessions |
| `java_webshell` | high | T1505.003 | execution | runs the commands it receives in a web request (web shell) |
| `java_agent` | medium | T1574 | persistence | Java agent (premain/Instrumentation) |
| `java_classloader` | medium | T1129 | — | loads classes itself (URLClassLoader / Unsafe) |
| `java_disable_security` | medium | T1685 | defence evasion | disables the SecurityManager or the certificate checks |
| `java_download` | medium | T1105 | download | network download / connection |
| `java_exec` | medium | T1059 | execution | runs OS commands (Runtime/ProcessBuilder) |
| `java_native_load` | medium | T1129 | — | loads native code (System.load/JNI) |
| `java_robot` | medium | T1113 | discovery | controls the mouse and keyboard or captures the screen (Robot) |
| `java_socket` | medium | T1095 | download | raw socket |
| `java_webshell_input` | medium | T1505.003 | — | reads attacker input (JSP/servlet) |
| `java_base64` | low | T1140 | decoding | base64 decoding |
| `java_crypto` | low | T1027 | decoding | crypto (payload decryption) |
| `java_file_write` | low | T1105 | file drop | writes files (FileOutputStream) |
| `java_jsp_scriptlet` | low | T1505.003 | — | JSP scriptlet / expression |
| `java_naming` | low | T1190 | — | uses JNDI (InitialContext) |
| `java_objectinput` | low | T1190 | — | reads serialised objects |
| `java_reflection` | low | T1620 | — | reflection (Class.forName / setAccessible) |

### Windows commands (74)

Looked for in every script language that can start a command, in the scripts of other languages and in the strings of programs.

| Rule | Severity | ATT&CK | Step | Behaviour |
|---|---|---|---|---|
| `cmd_accessibility` | high | T1546.008 | persistence | swaps an accessibility program for a shell (a console at the sign-in screen) |
| `cmd_ad_recon` | high | T1087.002 | discovery | maps the domain with an attacker's tool (AdFind, BloodHound, PowerView) |
| `cmd_admin_account` | high | T1136.001 | persistence | adds an account to the administrators or remote-desktop users |
| `cmd_autostart` | high | T1547 | persistence | registers an autostart that few programs use (Winlogon, IFEO, AppInit, logon script…) |
| `cmd_bits_job` | high | T1197 | persistence | BITS job that runs a program when it ends |
| `cmd_browser_data` | high | T1555.003 | credential theft | reaches for the passwords or cookies browsers keep |
| `cmd_clear_security_log` | high | T1685.005 | defence evasion | wipes the event logs |
| `cmd_clickfix` | high | T1204.004 | execution | command dressed up as a human check to be pasted (ClickFix) |
| `cmd_com_hijack` | high | T1546.015 | persistence | registers a COM server for the user (COM hijacking) |
| `cmd_credential_tool` | high | T1003 | credential theft | names a credential-theft tool or one of its commands |
| `cmd_decode` | high | T1140 | decoding | decodes a file with certutil |
| `cmd_defender_off` | high | T1685 | defence evasion | turns off or excludes from the antivirus |
| `cmd_exfil` | high | T1567 | exfiltration | sends files out (curl upload, rclone, scripted FTP) |
| `cmd_filefix` | high | T1204.004 | execution | command that ends in the path of a document, the only part the address bar of the Explorer shows (FileFix) |
| `cmd_firewall_off` | high | T1686.003 | defence evasion | turns the firewall off |
| `cmd_hidden_user` | high | T1564.002 | defence evasion | hides an account from the sign-in screen |
| `cmd_kerberoast` | high | T1558.003 | credential theft | asks for service tickets to crack them (Kerberoasting) |
| `cmd_logging_off` | high | T1685.001 | defence evasion | turns off the event log, auditing or script logging |
| `cmd_lolbin_download` | high | T1105 | download | downloads with a Windows program that is not meant for it |
| `cmd_lolbin_proxy` | high | T1218 | execution | runs code through a signed Windows program |
| `cmd_lsass_dump` | high | T1003.001 | credential theft | dumps the memory of LSASS (passwords and hashes) |
| `cmd_messenger_api` | high | T1567.004 | exfiltration | talks to a Telegram bot or a Discord webhook |
| `cmd_network_provider` | high | T1556.008 | credential theft | adds a network provider: it receives the passwords typed at sign-in |
| `cmd_node_options` | high | T1574 | persistence | makes every program of Node load a code that is in the address itself or in a loose file (NODE_OPTIONS) |
| `cmd_ntds` | high | T1003.003 | credential theft | takes the Active Directory database (ntds.dit) |
| `cmd_ps_payload` | high | T1059.001 | execution | starts PowerShell with a hidden window, an encoded command or a download |
| `cmd_ransom_note` | high | T1486 | damage | leaves a ransom note |
| `cmd_recovery_off` | high | T1490 | damage | destroys backups or recovery options (ransomware) |
| `cmd_registry_hives` | high | T1003.002 | credential theft | copies the SAM / SECURITY hives (local password hashes) |
| `cmd_remote_exec` | high | T1021.002 | remote access | runs commands on another computer |
| `cmd_remote_tool` | high | T1219 | remote access | installs a remote-access program for unattended use |
| `cmd_renamed_binary` | high | T1036.003 | defence evasion | copies a Windows interpreter under another name |
| `cmd_safe_mode` | high | T1688 | defence evasion | prepares a start in Safe Mode, where security products do not load |
| `cmd_service_hidden` | high | T1564 | defence evasion | changes the permissions of a service so that it cannot be seen or stopped |
| `cmd_service_loose` | high | T1543.003 | persistence | service that runs a script host or a file from a user-writable folder |
| `cmd_startup_folder` | high | T1547.001 | persistence | puts a file in the Startup folder |
| `cmd_task_loose` | high | T1053.005 | persistence | scheduled task that runs a script host or a file from a user-writable folder |
| `cmd_tunnel` | high | T1572 | remote access | opens a tunnel out of the network |
| `cmd_uac_bypass` | high | T1548.002 | defence evasion | gets administrator rights without the UAC prompt, or turns UAC off |
| `cmd_unsigned_drivers` | high | T1553.006 | defence evasion | lets Windows load unsigned drivers |
| `cmd_wallets` | high | T1005 | credential theft | reaches for cryptocurrency wallets |
| `cmd_wdigest` | high | T1112 | credential theft | makes Windows keep or accept weaker credentials (WDigest, LSA protection, Restricted Admin) |
| `cmd_wipe` | high | T1485 | damage | wipes a disk, the free space or whole folders of the user |
| `cmd_wmi_process` | high | T1047 | execution | starts a process through WMI |
| `cmd_admin_share` | medium | T1021.002 | remote access | uses an administrative share of another computer |
| `cmd_archive_password` | medium | T1560.001 | exfiltration | packs files under a password |
| `cmd_attrib_hide` | medium | T1564.001 | defence evasion | hides files (attrib +h / +s, alternate streams) |
| `cmd_browser_control` | medium | T1185 | credential theft | starts a browser hidden, under remote control or with an added extension |
| `cmd_compile` | medium | T1027.004 | execution | compiles code on the computer (csc, jsc, vbc, msbuild with a project) |
| `cmd_dns_note` | medium | T1102.001 | download | reads the text records (TXT) of a domain through a web service, where some malware keeps the address of its server |
| `cmd_domain_query` | medium | T1482 | discovery | asks about the domain, its trusts or its service accounts |
| `cmd_download` | medium | T1105 | download | downloads a file (curl / wget / scp) |
| `cmd_driver` | medium | T1543.003 | defence evasion | installs a kernel driver (a vulnerable one turns off security products) |
| `cmd_firewall_rule` | medium | T1686.003 | defence evasion | opens the firewall for a program or port |
| `cmd_kill_services` | medium | T1489 | damage | stops databases or backup services (what ransomware does before encrypting) |
| `cmd_mark_of_web` | medium | T1553.005 | defence evasion | removes the mark of downloaded files or opens a disk image to avoid it |
| `cmd_new_account` | medium | T1136.001 | persistence | creates or activates an account |
| `cmd_open_command` | medium | T1546.001 | persistence | changes the program that opens a type of file or a menu entry |
| `cmd_paste_site` | medium | T1102 | download | takes data from a paste or raw-code site |
| `cmd_permissions` | medium | T1222.001 | defence evasion | takes ownership of files or opens them to everyone |
| `cmd_policy_lock` | medium | T1112 | defence evasion | hides things from the user or takes tools away from them (registry policies) |
| `cmd_port_scan` | medium | T1046 | discovery | scans the network |
| `cmd_rdp_open` | medium | T1021.001 | remote access | opens Remote Desktop |
| `cmd_root_cert` | medium | T1553.004 | defence evasion | adds a certificate the computer will trust |
| `cmd_saved_credentials` | medium | T1552 | credential theft | lists saved passwords (Credential Manager, Wi-Fi, GPP, unattended setup) |
| `cmd_self_delete` | medium | T1070.004 | defence evasion | deletes itself after running |
| `cmd_service` | medium | T1543.003 | persistence | creates a service |
| `cmd_shadow_copy` | medium | T1003.003 | credential theft | creates or reads a volume shadow copy (a way to locked files) |
| `cmd_shim` | medium | T1546.011 | persistence | installs an application shim |
| `cmd_sniff` | medium | T1040 | discovery | captures network traffic |
| `cmd_ssh_password` | medium | T1021.004 | remote access | signs in by SSH with the password in the command (plink / pscp) |
| `cmd_task` | medium | T1053.005 | persistence | creates a scheduled task |
| `cmd_web_root` | medium | T1505.003 | persistence | writes into the folder of a web server |
| `cmd_recon` | low | T1082 | discovery | asks about the computer, the user or the network |

### Unix and macOS commands (40)

| Rule | Severity | ATT&CK | Step | Behaviour |
|---|---|---|---|---|
| `sh_container_escape` | high | T1611 | remote access | gets out of a container or takes over the host |
| `sh_credentials` | high | T1003.008 | credential theft | reads the password files, SSH keys or cloud credentials |
| `sh_decode_run` | high | T1027 | decoding | decodes hidden text and runs it |
| `sh_download_run` | high | T1059.004 | execution | downloads a script and runs it without looking at it |
| `sh_exfil` | high | T1048 | exfiltration | sends files out (curl upload, rclone, netcat) |
| `sh_hide_process` | high | T1564 | defence evasion | hides a process by mounting over its /proc folder |
| `sh_history_off` | high | T1070.003 | defence evasion | stops the shell from keeping its history, or deletes it |
| `sh_input_capture` | high | T1056.001 | credential theft | records what is typed in the shell, or changes how passwords are checked (PAM) |
| `sh_kernel_module` | high | T1547.006 | persistence | loads a kernel module from a file (rootkit) |
| `sh_keychain` | high | T1555.001 | credential theft | reads the macOS keychain or asks for the password in a dialog |
| `sh_logs_wiped` | high | T1685.006 | defence evasion | deletes the system logs |
| `sh_mac_data` | high | T1005 | credential theft | reaches for the notes, messages, cookies or browser data of a Mac |
| `sh_messenger_api` | high | T1567.004 | exfiltration | talks to a Telegram bot or a Discord webhook |
| `sh_miner` | high | T1496 | damage | cryptocurrency miner |
| `sh_new_root` | high | T1136.001 | persistence | creates an account with root rights or writes to passwd / sudoers |
| `sh_preload` | high | T1574.006 | persistence | loads a library into every program (ld.so.preload) |
| `sh_process_memory` | high | T1003.007 | credential theft | reads the memory of other processes (passwords in clear) |
| `sh_raw_ip_download` | high | T1105 | download | downloads from a bare IP address |
| `sh_reverse_shell` | high | T1059.004 | execution | opens a shell for a remote computer (reverse shell) |
| `sh_security_off` | high | T1685 | defence evasion | turns off the system's protections (SELinux, AppArmor, firewall, Gatekeeper, agents) |
| `sh_ssh_keys` | high | T1098.004 | persistence | adds a key to the ones allowed to sign in by SSH |
| `sh_suid` | high | T1548.001 | persistence | gives a program the rights of its owner (setuid) |
| `sh_tunnel` | high | T1572 | remote access | opens a tunnel out of the network |
| `sh_wipe` | high | T1485 | damage | wipes the disk or the whole system |
| `sh_cloud_access` | medium | T1098.001 | persistence | creates accounts or keys in a cloud (AWS, Google Cloud, Azure) |
| `sh_cron` | medium | T1053.003 | persistence | scheduled job (cron) |
| `sh_decode` | medium | T1140 | decoding | decodes hidden text (base64, hex) |
| `sh_dns_exfil` | medium | T1048.003 | exfiltration | puts data in the name of a DNS query |
| `sh_download` | medium | T1105 | download | downloads a file |
| `sh_hidden_exec` | medium | T1564.001 | execution | runs a file from a temporary or hidden folder |
| `sh_immutable` | medium | T1222.002 | defence evasion | hides its files or makes them impossible to delete (chattr +i, chflags) |
| `sh_kill_rivals` | medium | T1489 | damage | kills other processes by name (miners remove their rivals this way) |
| `sh_proxy` | medium | T1090 | remote access | sends the traffic through a proxy or Tor |
| `sh_remote_desktop` | medium | T1021.005 | remote access | opens the remote control of macOS |
| `sh_screen_clip` | medium | T1113 | discovery | captures the screen or the clipboard |
| `sh_service` | medium | T1543.002 | persistence | service or agent that starts by itself (systemd, launchd, rc) |
| `sh_shell_profile` | medium | T1546.004 | persistence | adds commands to the shell's start files |
| `sh_timestomp` | medium | T1070.006 | defence evasion | gives a file the date of another one or an old one |
| `sh_vm_check` | medium | T1497.001 | defence evasion | checks whether it runs in a virtual machine |
| `sh_recon` | low | T1082 | discovery | asks about the computer, the user or the network |

<!-- rules:end -->

Plus the per-language `*_deobfuscated` finding, noting the script was deobfuscated before analysis.

## Emulation / deobfuscation engines

Beyond the static rules above, the scripting engine uses real analysis tools (provisioned on the portables, invoked as separate processes):

- **obfuscator.io, own unpacker** (`js_obfio`, pure Python, no Node): string-array decoders (plain, base64, RC4) with their rotator, aliases and wrappers, proxy objects, `transformObjectKeys`, control-flow flattening and constant folding, for every template since 2018 — *before* the rules, the IOC scan and the STPyV8 sandbox run, so detections see the real payload. It works on nested children too.
- **PDF objects, own parser** (PDF tools → *Structure*): every object read from the raw bytes (no trust in the xref), stream filters (Flate with predictors, LZW, ASCIIHex, ASCII85, RunLength), objects packed in compressed object streams, and each incremental update as its own version. It gives pdfid-style keyword counts (with `#xx`-obfuscated names), peepdf-style triggers / actions / elements and the Acrobat CVEs tied to them (`pdf_known_cve`), pdf-parser-style dumps of the objects behind each dangerous keyword, the JavaScript (also into the JavaScript tab), /Launch commands and embedded files. Actions or JavaScript hidden inside object streams raise `active_content_in_object_stream`. peepdf, pdfid and pdf-parser still run beside it and the pane compares their results.
- **WSH / ActiveX model of the STPyV8 sandbox** (own code; box-js replacement, step 1): the sandbox the JavaScript tab already runs answers the ActiveX objects WSH droppers use — `WScript.Shell` (Run, Exec, RegWrite, CreateShortcut, Popup…), `Scripting.FileSystemObject`, `Scripting.Dictionary`, `ADODB.Stream`, `MSXML2.XMLHTTP` / `ServerXMLHTTP` / `WinHttp.WinHttpRequest` (requests recorded, answered with an inert simulated body so the script reaches its write / run step), WMI (`GetObject("winmgmts:")`: `ExecQuery` returns empty collections, `Win32_Process.Create` is a command), `Shell.Application` (`ShellExecute`, `Namespace().CopyHere`), `Schedule.Service` (`RegisterTaskDefinition`), `WScript.Network`, `WScript.Arguments`, JScript `Enumerator`. Run keys, Startup shortcuts and scheduled tasks raise `js_sandbox_persistence`. When box-js also ran, the script note compares the commands, URLs and files each one saw.
- **box-ps** (PowerShell, portable PowerShell Core): emulates the deobfuscated PowerShell with overridden cmdlets and records behaviour. Its actions become findings — `boxps_network`, `boxps_file`, `boxps_exec`, `boxps_inject`, `boxps_registry`, `boxps_persist` — shown in the PowerShell tab's Sandbox section. This brings PowerShell to parity with JavaScript (STPyV8) and VBA (ViperMonkey).
- **VBA macros, statically** (`vba_*`, VBScript tab → *VBA macros*): the project is rewritten into VBScript (typed `Dim`, `Declare` with its `Alias`, `#If VBA7`, `Open … For Output As #1` / `Print #1` / `Close`, `Chr$` / `Environ$`, `Shell`) and the entry points Office calls (`AutoOpen`, `Document_Open`, `Workbook_Open`, control events) run on the VBScript evaluator with the document's object model: text, custom and built-in properties, document variables, cells and UserForm controls read from the file; anything the document does not give stays unknown. `vba_resolved_stages` / `vba_resolved_download` / `vba_resolved_launch` like the other languages; side by side with ViperMonkey where it runs (URLs found by both / by one).
- **Excel 4.0 (XLM) macros, own evaluator** (`xlm_*`, Content tab → *Excel 4.0 (XLM) macros*): macro sheets read from XLSM / XLTM / XLAM (XML, shared formulas), XLS / XLT / XLA (BIFF8 FORMULA / SHRFMLA records with their Ptg tokens, built-in `Auto_Open` names, also RC4 `VelvetSweatshop`) and XLSB (BIFF12), then run from every `Auto_Open` / `Auto_Activate` / `Auto_Close` name the way Excel would: GOTO / RUN / RETURN / HALT, block IF / ELSE.IF / ELSE / END.IF, WHILE / FOR / NEXT, FORMULA / FORMULA.FILL / SET.VALUE / SET.NAME / EVALUATE (staged macros that write their own next stage), text / maths / logic / reference functions, and the environment probes (GET.WORKSPACE, GET.WINDOW, GET.DOCUMENT, GET.CELL) answered like an ordinary Windows 10 desktop. Actions are recorded, never performed: `xlm_resolved_launch` (EXEC, ShellExecute / WinExec), `xlm_resolved_download` (URLDownloadToFile, URLs), `xlm_resolved_injection` (VirtualAlloc / WriteProcessMemory / CreateThread…), `xlm_resolved_api` (other CALL / REGISTER), `xlm_file_write` (FOPEN / FWRITE / FILE.DELETE), `xlm_anti_analysis` (environment probes), `xlm_self_modifying` (cells the macro writes). Each executed cell is listed deobfuscated; XLMMacroDeobfuscator runs beside it and the pane compares the URLs and EXEC commands each found.
- **Inno Setup, own reader** (PE → *Packer / unpack*): the loader offset table (revision 1 and the 64-bit revision 2, CRC-checked), the setup data identifier, the 6.5+ encryption header (`Encryption=full` reported: it needs the password), the first compressed block (CRC-checked 4 KiB chunks, LZMA1 or zlib) and the setup header — AppName, AppVersion, AppPublisher, AppId, DefaultDirName, mutexes…, laid out per Inno Setup version from 5.5 to 7.2 — plus the compiled `[Code]` (Pascal Script, analysed by the IFPS reader in Nested) and the paths, executables and URLs the entries carry. From Inno Setup 5.4.2 to 7.2 every entry is decoded ([Files], [Run], [Registry], [Icons], [Tasks]…, with the layouts of Inno Setup's own source) into `install_script.iss`, and the files are extracted: stored, zlib, bzip2, LZMA or LZMA2, each checked against its SHA-1 / SHA-256. They become the nested children with `embedded/CompiledCode.bin`. innoextract runs only when it gives no file (Inno Setup before 5.4.2). Not read: encrypted files (they need the password), setups split into `.bin` parts and zstd (7.2). A layout that does not fit (a modified Inno Setup) is noticed and nothing is guessed.
- **FSG 2.0 and 1.0, own reader** (PE → *Packer / unpack*, `fsg`, pure Python): found by its stub at the entry point; the aPLib block is unpacked and the import table and the original entry point are put back by following the stub's own table, without running it. The program goes to Nested. Of FSG 1.0 the whole stub is compared, and there is one block per section. FSG 1.1 to 1.33 have other stubs: only named. A program FSG 1.0 packed with an image base other than 0x400000 came out broken from the packer: it is told, not opened.
- **MPRESS 2.x for 32-bit programs, own reader** (`mpress`, pure Python): found by its loader at the entry point. The block (LZMA or LZMAT) is unpacked, the targets of calls and jumps are put back, and the import table and the original entry point are read from the second loader, inside the block. The program goes to Nested. 64-bit and .NET programs have other loaders: only named, by their sections. The largest programs use settings the LZMA of Python does not take and are unpacked by a decoder of our own, slower (about 3 s per MB compressed).
- **ASPack 2.12 to 2.42, own reader** (`aspack`, pure Python): found by its loader at the entry point. Each section is unpacked in its place, the targets of calls and jumps of the first one are put back, and the import table of the program and its original entry point are read from the loader. The program goes to Nested; when it was packed twice, the second layer is opened there.
- **MEW 11, own reader** (`mew`, pure Python): found by its stub in the headers, where the entry point jumps, whatever its sections are called. Its aPLib blocks and, when there are, its LZMA ones are unpacked, and the import table and the original entry point are put back. The program goes to Nested.
- **PECompact 2 and 3 for 32-bit programs, own reader** (`pecompact`, pure Python): found by its entry point and its exception handler (it keeps the names of the sections of the program). The second loader is unpacked and its plan followed: sections compressed with LZMA, aPLib or its own small codec, moves, calls and jumps, and the import table of the program. The program goes to Nested. Of a .NET program only the launcher PECompact puts around it comes out.
- **RLPack for 32-bit programs, own reader** (`rlpack`, pure Python): found by its loader at the entry point. Its LZMA or aPLib blocks are unpacked and the calls and jumps put back. Its list of imports only keeps a hash of each function: the name is looked up in `winapi_names.txt` and `winapi_more.txt` (what the DLLs of Windows export, from mingw-w64); one that is not there shows as `hash_XXXXXXXX`. The program goes to Nested.
- **NSPack for 32-bit programs, own reader** (`nspack`, pure Python): found by its loader, where the entry point jumps. The second loader is unpacked (a variant of aPLib) to tell its codec; the LZMA block or blocks of the program, the calls and jumps, the import table and the original entry point are put back. The program goes to Nested.
- **PEtite 2 for 32-bit programs, own reader** (`petite`, pure Python): found by its loader at the entry point, versions 2.x and 2.4. The first are Deflate with its blocks marked in another way and hide the original entry point behind a checksum of the loader and the number of imports; 2.4 has a codec of its own and keeps the addresses of the program apart. All of it is worked out by reading. The program goes to Nested.
- **Packman 1.0 for 32-bit programs, own reader** (`packman`, pure Python): found by its loader at the entry point. Each section is an aPLib block in its own place, with its calls and jumps changed as the x86 filter of LZMA does; both are undone, and the import table of the program, still there, is used again. The program goes to Nested.
- **WinUpack 0.39 for 32-bit programs, own reader** (`winupack`, pure Python): found by its loader at the entry point, in its two forms: the one with the headers of the file one over another and its code in them, and the one for programs that can be loaded anywhere. The program is one LZMA block without a header; its place, the calls and jumps changed and the list of imports are read from the table of the loader. The program goes to Nested.
- **BeRoEXEPacker 1.00 for 32-bit programs, own reader** (`bero`, pure Python): found by its loader at the entry point, which has the shape of a UPX file. The program is one LZMA block; its calls and jumps are put back, and its import table, among what comes out, is used again. The program goes to Nested.
- **JDPack 1.01 for 32-bit programs, own reader** (`jdpack`, pure Python): found by its loader at the entry point. The loader hides its data with a XOR of each byte with the one before it; each packed section is a block of an early aPLib in its own place, under another XOR, and the import table of the program is still there. The program goes to Nested.
- **Yoda's Crypter 1.3 for 32-bit programs, own reader** (`yoda`, pure Python): found by its loader at the entry point. It encrypts with a series of small operations on each byte that it makes up for each program: the series is read from the loader, checked to have only those operations and undone, first on the loader and then on the sections. The names of the imports and the entry point are read from its data. The program goes to Nested.
- **EXE32Pack 1.42 for 32-bit programs, own reader** (`exe32pack`, pure Python): found by its loader at the entry point. The blocks are LZRW1 or, with its best compression, Deflate; the import table of the program is used again. The program goes to Nested.
- **Eronana Packer for 32-bit programs, own reader** (`eronana`, pure Python): found by its loader at the entry point. The sections are one block of LZ77 under a Huffman code; the import table of the program is used again. The program goes to Nested.
- **eXPressor 1.6 for 32-bit programs, own reader** (`expressor`, pure Python): found by its loader at the entry point. Each section is an LZMA block with its calls and jumps changed; the import table of the program is used again. A program packed with all its sections as one is recognised and not opened. The program goes to Nested.
- **Packers only named** (`pe_protector`): Alienyze, Amber, MoleBox, NeoLite, tElock and Y0da Protector, for 32-bit programs, by the start of their loader, so the names of the sections do not matter (Amber, by how its file is built). Enigma Virtual Box is not taken for Enigma Protector.
- **Decryption by emulation** (`pe_decrypted_by_emulation`, only if it is turned on in Settings): a program, code or text that was encrypted inside a program, obtained by running only its own decryption routine on an emulated CPU. See [configuration](configuration.md#decryption-by-emulation).
- **ent8, own reader** (PE → *Packer / unpack*, `ent8`, pure Python): opens programs protected with ent8 without running or emulating them. The constants are read from the loader's instructions and the keys are worked out from known values: on x64, the packer's masked record from the address and size of the code section, and the key from the padding at the end of `.text`; on x86, from the table of hidden imports. A key is only accepted when everything it opens makes sense. It gives the code section, the rewritten functions (LZ4 block on x64, one cipher per function on x86) and their jump table, the strings (five ciphers) and the names of the hidden imports (hashes looked up in `winapi_names.txt`), written back to the import table. The program goes to Nested; it is to be read, it does not run. What ent8 turned into bytecode of its virtual machine stays closed.
- **Code that could not be worked out** (`<lang>_code_not_followed`, JavaScript, PowerShell, Python, VBScript, PHP, Ruby and Lua): the calls that run code are looked for outside strings and comments, and the ones that the static evaluator neither resolved nor explained are given with their line. Low; medium when at least a fifth of the script is packed text. It says that something was not seen, not that the script is malicious.
- **Python bytecode, own reader** (`pyc_disasm`): any `.pyc` from CPython 2.7, 3.0 and 3.2 to 3.14 — whatever version runs DocuTraceX — is read in pure Python (marshal format, each release's opcode table, inline caches) and rebuilt as pseudo-source: imports, assignments, calls with their arguments and keywords, f-strings, `def` / `class` with their bodies, loop and condition lines (blocks flattened). Foreign bytecode is never handed to the interpreter's own `marshal`, which can crash on it. For a new CPython release, `python scripts/pyc_opcodes.py 3.15` extracts its opcode table and reports what the reader still lacks.
- **Kuna** (Java): writes suspicious `.class` files as readable Java before the rules run, without a Java runtime; decompilation is budgeted to classes that already look suspicious from the constant pool. Without it the Java engine matches on the constant pool and on the pseudo-code of the own class reader, so detections keep working.

## Shortcut and binary families

Two families carry executable intent in structure rather than in a script body; they are parsed for that structure and **their embedded command line is fed to the scripting engine above** (deobfuscated and matched against the full catalogue), so a shortcut or MSI that launches PowerShell lights up the same `ps_*` rules as a standalone script.

A rule with two severities chooses by what it finds. The installers' custom actions and the shortcuts' targets are judged by the command: a console or a program of the product is ordinary, a script host pointed at the temporary folder or at the internet is not.

<!-- files:begin (python scripts/rules_doc.py) -->

### PDF (38)

| Rule | Severity | ATT&CK | What it says |
|---|---|---|---|
| `auto_javascript` | high | — | /OpenAction together with JavaScript — code runs on open |
| `embedded_program` | high / medium | — | carries a …: … |
| `form_submits_externally` | high / medium | — | XFA form submits its fields to an external URL |
| `hex_obfuscated_name` | high / medium | — | … active name(s) written with escapes so that scanners do not see them: … |
| `launch_command` | high | — | /Launch runs '…' |
| `pdf_deceptive_link` | high | — | link with a name before an @: the real site is what follows it |
| `pdf_hidden_payload` | high | — | It carries a … (…) that a PDF reader does not show, … |
| `pdf_known_cve` | high | — | JavaScript calls of … known Acrobat exploit(s) |
| `pdf_opens_link` | high | — | opens a web address by itself, without a click |
| `pdf_page_is_a_link` | high | — | a link covers …% of page …: wherever the user clicks, it opens |
| `pdf_program_link` | high / medium | — | link to a program or script (.…) |
| `pdf_protocol_link` | high | — | link that opens a program of the computer (protocol handler) |
| `pdf_unc_link` | high | — | link to a network share: opening it sends the user's Windows credentials (NTLM hash) |
| `peepdf_known_cve` | high / low | — | peepdf associates … known CVE(s) with elements of this PDF |
| `update_adds_active_content` | high / low | — | Incremental update #… adds active content: … |
| `active_content_in_object_stream` | medium | — | Active content (actions / JavaScript) packed inside compressed object streams, where byte scanners do not see it |
| `additional_actions` | medium | — | Additional (event) actions |
| `data_after_eof` | medium / low | — | … byte(s) after the last %%EOF (appended data) |
| `goto_remote` | medium | — | Jumps to a remote document |
| `javascript_extracted` | medium | — | … JavaScript block(s) extracted |
| `modified_after_signing` | medium | — | Incremental update #… after a signed revision (shadow attack / later edit) |
| `no_pdf_header` | medium | — | No %PDF header near the start |
| `pdf_archive_link` | medium | — | link to a compressed file (.…) |
| `pdf_click_lure` | medium | — | a short text that asks to click, and hardly anything else but a link (phishing bait) |
| `pdf_ip_link` | medium | — | link to a bare IP address |
| `phishing_lure_layout` | medium | — | Phishing-lure layout: … page(s), … chars of text and a link/QR |
| `rich_media` | medium | — | Embedded multimedia (Flash/video) |
| `signature_not_covering_file` | medium | — | Signature '…' does not cover the whole file (content added after signing) |
| `submit_form` | medium | — | Submits form data to a URL |
| `embedded_file` | low | — | Carries an embedded file |
| `encrypted_empty_password` | low | — | Encrypted, but it opens without a password (how printing or copying is restricted; it also hides the content from scanners) |
| `incremental_update` | low | — | … incremental update(s) appended |
| `object_stream` | low | — | Object streams (can hide content) |
| `open_action` | low | — | Says where or how it opens (an action, when there is one, has its own finding) |
| `pdf_cve_element` | low | — | has parts of a kind that had flaws in old versions of Acrobat (they are ordinary by themselves) |
| `pdf_hosting_link` | low | — | link to a shortener or a free hosting service (often abused, often legitimate) |
| `qr_code` | low | — | … code on page … |
| `qr_code_url` | varies | — | … code on page … … |

### Office documents (56)

| Rule | Severity | ATT&CK | What it says |
|---|---|---|---|
| `alt_chunk` | high / medium | — | another document is pasted in when it opens (…): a way to hide an RTF or HTML inside |
| `document_variables` | high / medium / low | — | … document variable(s) (macros often read payloads from them); large: … |
| `embedded_ole_encoded` | high | T1027 | OLE compound file encoded with … key 0x… at offset 0x… |
| `embedded_pe` | high | T1027.009 | executable (PE)… embedded at offset 0x… — decoded and carved |
| `embedded_pe_encoded` | high | T1027.009 | executable (PE)… embedded at offset 0x… — decoded and carved |
| `enable_content_lure` | high / medium | — | asks the reader to let the macros run (no macros were found in it) |
| `equation_editor` | high / medium | — | Equation Editor object that is not an equation: … (CVE-2017-11882 / CVE-2018-0802 exploit) / , with an ordinary equation (old documents have them; exploits use the same object) |
| `excel_connection_command` | high | — | a data connection that runs a command |
| `excel_dde_formula` | high | — | formula that starts a program through DDE |
| `excel_dde_link` | high / medium | — | DDE link: it starts a program / takes live data from another program |
| `external_ole_object` | high | — | OLE object loaded from an external location… |
| `follina_msdt` | high | — | ms-msdt: handler (Follina, CVE-2022-30190) |
| `mshtml_mhtml` | high | — | MSHTML mhtml:/x-usc: target (CVE-2021-40444) |
| `not_a_zip` | high | — | Not a valid OOXML package |
| `not_ole` | high | — | Not a valid OLE/CFB container |
| `package_object` | high / medium | — | OLE Package object carrying '…' (… bytes) |
| `remote_field_resource` | high / medium / low | — | … field loads a remote resource |
| `remote_subdocument` | high | — | External … loaded into the document |
| `remote_template` | high | — | Remote template loaded when the document opens (template injection) |
| `remote_template_name` | high | — | app.xml Template points to a remote location |
| `ribbon_remote_macro` | high | — | the ribbon calls a macro of a remote document |
| `search_ms_handler` | high | — | search-ms: protocol handler |
| `unc_file_target` | high | — | file of another computer (it sends the user's NTLM hash, or loads what is there) |
| `vba_hidden_module` | high | — | VBA module(s) hidden from the VBA editor (EvilClippy): … |
| `vba_hidden_url` | high | — | … URL(s) recovered from obfuscated strings (oledump plugin_http_heuristics) |
| `vba_loads_own_dll` | high | — | The macro tells Windows where to look for libraries and calls a DLL that is not of Windows (…): the program it leaves runs inside Office, without starting anything (T1129) |
| `vba_risky_api_declare` | high | — | … Windows API declaration(s) often used by droppers |
| `vba_source_removed` | high | — | VBA p-code present but the source code is empty (stomped / stripped source, T1564.007)… |
| `vba_stomping` | high / medium | — | VBA stomping (T1564.007): … line(s) of the compiled code of … are not in its source, and … of the source are not in the compiled code |
| `vsto_addin` | high / medium | — | loads a .NET add-in (VSTO) when it opens from another computer |
| `xlm_auto_open` | high / medium | — | Auto-run name '…' (runs an XLM macro on open/close) |
| `xlm_dangerous_function` | high | — | … XLM formula(s) with dangerous functions (EXEC/CALL/REGISTER/URLDownloadToFile/...) |
| `xlm_macrosheet` | high | — | … Excel 4.0 (XLM) macro sheet(s) |
| `xlm_very_hidden_macrosheet` | high | — | Excel 4.0 macro sheet set to 'very hidden' (BIFF) |
| `custom_property_payload` | medium | — | … custom document propert(y/ies) with long/encoded values (payload hiding place) |
| `excel_web_connection` | medium | — | the workbook asks a web address for data |
| `malformed_xml` | medium | — | Malformed XML in … |
| `office_addin` | medium | — | Office web add-in (loads JavaScript from a web location) |
| `office_protocol_handler` | medium | — | Office protocol handler |
| `ole_trailing_data` | medium | — | … bytes after the last allocated OLE sector (hidden data) |
| `remote_image` | medium / low | — | … remote image(s) fetched on open (tracking / beacon) |
| `remote_reference` | medium | — | formula that takes its data from another computer |
| `remote_workbook` | medium | — | takes cells from a workbook on a website |
| `vba_macros_present` | medium | — | Legacy OLE document contains a VBA project |
| `vba_project_locked` | medium | — | VBA project is password-protected / locked for viewing |
| `vba_project_stream_tampered` | medium | — | PROJECT stream lacks standard sections (tampered / generated by a tool) |
| `author_local_path` | low | — | … local path(s) of the author's machine |
| `embedded_ole_object` | low | — | Embedded OLE object(s)/ObjectPool present |
| `external_workbook_link` | low | — | … external link part(s) |
| `hidden_sheet` | low / info | — | Sheet '…' is … |
| `linked_file` | low | — | object linked to a file of the author's computer |
| `unhide_failed` | low | — | Could not unhide sheets: … |
| `hidden_sheets_unhidden` | info | — | Produced an unhidden copy with … sheet(s) revealed: … |
| `hyperlink_fn` | info | — | formula that makes a link |
| `activex_control` | varies | — | ActiveX control: … |
| `shellcode_patterns` | varies | T1203 | … shellcode pattern(s): …; API names … |

### RTF (20)

| Rule | Severity | ATT&CK | What it says |
|---|---|---|---|
| `activex_control` | high / medium | — | … (\oleclsid) in a shape |
| `dde_field` | high | — | … field (runs a command through DDE) |
| `document_variables` | high / medium | — | … document variable(s) (macros often read payloads from them) |
| `equation_editor` | high | — | Equation Editor object (CVE-2017-11882 / CVE-2018-0802 exploit vector) |
| `font_table_overflow` | high | — | Font table with … fonts (max index …): CVE-2023-21716 heap corruption shape |
| `known_exploit_clsid` | high | — | Object CLSID linked to known exploits: … |
| `objupdate_autoload` | high / medium | — | \objupdate forces the object to load/refresh when the document opens (no user interaction) |
| `package_object` | high / medium | — | OLE Package object carrying '…' (… bytes) |
| `pfragments_shape` | high | — | Shape property pFragments (CVE-2010-3333 stack overflow vector) |
| `remote_field_resource` | high / medium | — | … field loads a remote resource |
| `remote_template` | high | — | Attached template loaded from a remote location (template injection) |
| `rtf_disguised_extension` | high / medium | — | RTF document with a '…' extension (Word opens it as RTF; common evasion) |
| `custom_property_payload` | medium | — | … large user property value(s) (possible payload storage) |
| `data_after_rtf_end` | medium | — | … bytes after the closing brace (ignored by Word; hidden data) |
| `deep_nesting` | medium | — | Group nesting depth … (stack exhaustion / parser confusion trick) |
| `objdata_obfuscated` | medium | — | Obfuscated \objdata: non-hex characters, control words, groups or \bin inside the hex data (Word skips them; breaks naive parsers) |
| `rtf_malformed_header` | medium | — | Non-standard RTF header (Word accepts '{\rt'; used to evade signatures) |
| `author_local_path` | low | — | Local path in the … field |
| `bin_data` | low | — | … \bin block(s), … bytes of raw binary data |
| `unbalanced_braces` | low | — | Unbalanced braces (Word tolerates it; typical of hand-crafted / obfuscated RTF) |

### OneNote (2)

| Rule | Severity | ATT&CK | What it says |
|---|---|---|---|
| `onenote_embedded_file` | high / medium / low / info | — | embedded … (… bytes) — OneNote lure payload |
| `onenote_no_embedded` | info | — | OneNote document with no embedded files carved |

### Shortcuts and the files that act like one (35)

| Rule | Severity | ATT&CK | What it says |
|---|---|---|---|
| `calendar_alarm_program` | high | T1204.002 | its reminder opens a program or a file |
| `calendar_program` | high | T1566.001 | the invitation carries a program, a script or a document with macros: … |
| `excel_web_query` | high / low | T1559.002 | Excel asks this address for the cells of the sheet (a SharePoint list) / , which can come with a command (DDE) |
| `icon_leaks_credentials` | high | T1187 | takes an icon or picture from another computer: opening the folder is enough to send the user's Windows credentials (NTLM hash) |
| `library_remote_location` | high | T1187 | shows a folder of another computer as if it were local; just seeing the file sends the user's Windows credentials (NTLM hash) |
| `lnk_appended_data` | high | T1027.009 | … bytes after the shortcut's last block (offset …): a payload a command in the arguments can carve out |
| `lnk_appended_payload` | high | T1027.009 | unusually large shortcut (… bytes): it may carry a payload |
| `lnk_fake_description` | high | T1036 | its description imitates the box Explorer shows for a document (type, size, date) |
| `lnk_icon_spoof` | high | T1036.008 | icon disguises the shortcut as a document |
| `lnk_lolbin_target` | high / low | T1204.002 | shortcut to a Windows shell (an ordinary console) / or program that runs other code, with a command |
| `lnk_opens_folder_too` | high | T1091 | opens the folder or document the user expects and runs something else next to it (USB worm) |
| `lnk_reads_itself` | high | T1027.012 | the command looks for the shortcut itself: a payload is hidden in it |
| `lnk_remote_icon` | high | T1187 | takes its icon from another computer: seeing the folder is enough to send the user's Windows credentials (NTLM hash) |
| `lnk_remote_target` | high / medium | T1105 | takes what it opens from another computer over WebDAV / (network share) |
| `lnk_truncated_string` | high | T1027 | a text field longer than Windows reads: what follows it is taken as the next field (the arguments shown by Explorer are not the ones run) |
| `rdp_shares_computer` | high | T1219 | connects to … and hands over … of this computer (malicious Remote Desktop file) |
| `settingcontent_command` | high | T1204.002 | a settings shortcut that runs a command |
| `shortcut_double_extension` | high | T1036.007 | double extension disguises the shortcut as a document |
| `theme_screensaver` | high | T1546.002 | the theme installs a screen saver, which is a program |
| `url_executable_target` | high | T1204.001 | points to an executable/script payload |
| `url_protocol_handler` | high | T1218 | uses a protocol handler often abused for execution |
| `url_remote_file_target` | high | T1105 | internet shortcut points to a remote file (WebDAV/SMB) |
| `url_remote_workdir` | high | T1574 | works from a folder of another computer: the program it opens, even one of Windows, loads its parts from there |
| `url_unc_icon_ntlm` | high | T1187 | IconFile on a UNC path — forces SMB auth (NTLM hash theft) |
| `app_installer_remote` | medium | T1204.002 | installs the application '…' from the internet (publisher: …) |
| `calendar_link` | medium / low | T1566.002 | the invitation has a link that is not the meeting: … / , and its text asks for something else (…) |
| `calendar_malformed` | medium | T1027 | … lines that are not of a calendar, before or among the real ones: a strict reader gives up and the calendar still opens it |
| `clickonce_remote` | medium | T1127.002 | installs and starts the application '…' from the internet (ClickOnce) |
| `lnk_hidden_window` | medium | T1564.003 | runs with a hidden/minimized window |
| `lnk_padded_arguments` | medium | T1027 | arguments start with … blank characters, which push the command out of view in the shortcut's Properties |
| `lnk_script_target` | medium | T1204.002 | opens a script |
| `rdp_outside_server` | medium | T1021.001 | Remote Desktop to a server outside the organisation: …, with … |
| `rdp_remote_app` | medium | T1036 | shows only one window of the remote computer, called '…': it looks like a local program |
| `url_archive_target` | medium | T1204.001 | points to a compressed file or disk image |
| `url_odd_host` | medium | T1102 | leads to a bare address or a temporary tunnel |

### Installers (MSI) (16)

| Rule | Severity | ATT&CK | What it says |
|---|---|---|---|
| `msi_decoy_installer` | high | T1036 | installs another MSI as a decoy while it runs its own payload: … |
| `msi_dll_sideloading` | high / medium | T1574.001 | installs … (Windows system library name) in the same folder as …: the program loads it from there instead of System32 (HijackLibs: …); the installer then runs it (…) |
| `msi_embedded_interpreter` | high | T1059 | embedded … interpreter (…) shipped and run by the installer on '…' (stream …) — a script in disguise, whatever its extension |
| `msi_not_ole` | high | — | file is not a valid MSI/OLE compound file |
| `msi_run_key` | high / medium | T1547.001 | writes a Run key: … :: … |
| `msi_runs_from_user_folder` | high / medium | T1218.007 | puts … in … and starts it, and again at every sign-in (Run key): products are not installed this way |
| `msi_shortcut_command` | high | T1547.009 | shortcut … runs a command |
| `msi_custom_action` | medium / info | T1218.007 | … custom action(s); the riskiest: … / only the installer builder's own (folders, prerequisites, properties) |
| `msi_lolbin_string` | medium | T1218.007 | string references a LOLBin / shell |
| `msi_only_dll_in_user_folder` | medium | T1218.011 | all it installs is a DLL in …: … |
| `msi_suspicious_api` | medium | T1059 | download/exec indicators in the installer strings |
| `native_upx_unpacked` | medium | — | UPX-packed … unpacked with upx -d (… bytes) · T1027.002 |
| `msi_embedded_binary` | low | T1027.009 | embedded Binary/stream file(s) (where installers keep their helpers and pictures): … |
| `native_upx_not_unpacked` | low | — | UPX-packed …: … |
| `msi_embedded_cab` | info | T1027 | embedded CAB archive(s): … |
| `msi_install_sequence` | info | — | install sequence tables schedule custom actions |

### Windows programs (44)

| Rule | Severity | ATT&CK | What it says |
|---|---|---|---|
| `pe_crash_system` | high | T1529 | can bring the system down on purpose |
| `pe_cred_imports` | high | T1003 | reads the secrets Windows keeps (LSA, SAM, the vault) |
| `pe_download_run` | high | T1105 | downloads a file and runs programs |
| `pe_driver_load` | high | T1543.003 | loads kernel drivers directly |
| `pe_embedded_pe` | high / medium / low | T1027.009 | embedded PE in a resource of a binary with a valid Authenticode signature — normal for installers and bootstrappers; what it carries is analysed as a child |
| `pe_inject_imports` | high | T1055 | can write into another process and run there (injection / hollowing) |
| `pe_masquerade` | high / medium | T1036, T1036.005 | OriginalFilename '…' differs from the file name '…' |
| `pe_nonsense_text` | high | T1027.001 | … KB of text without words fill the program: padding that lowers its entropy and hides what it carries |
| `pe_packed` | high | T1027.002 | …/… sections have high entropy (≥7.2) — likely packed/encrypted |
| `pe_pdb_words` | high | T1587.001 | the project it was built from says what it is ('…') |
| `pe_antidebug_imports` | medium | T1622 | looks for a debugger |
| `pe_data_after_signature` | medium | T1027 | … bytes appended after the Authenticode signature — outside what the signature covers (configuration stamped on a signed installer, or content added to a signed file) |
| `pe_dpapi_imports` | medium | T1555 | decrypts data protected for the user (how browsers keep passwords) |
| `pe_dump_imports` | medium | T1003.001 | can dump the memory of other processes |
| `pe_encrypt_files_imports` | medium | T1486 | walks every drive, encrypts and renames or deletes |
| `pe_encrypted_resource` | medium | T1027.009 | resource … (… KB) looks encrypted (entropy …): possibly a hidden payload |
| `pe_entrypoint_section` | medium | T1027 | entry point is in section '…', not .text (packer/anomaly) |
| `pe_few_imports` | medium | T1027.002 | only … imported functions, GetProcAddress among them: the real ones are found when it runs (packed or hidden) |
| `pe_malformed` | medium | T1027 | PE header present but malformed (…) — possible anti-analysis |
| `pe_memory_only_code` | medium | T1027.002 | section '…' is executable and empty in the file: its code is unpacked there when it runs |
| `pe_no_imports` | medium | T1027.002 | no readable imports (packed, or imports resolved dynamically / shellcode stub) |
| `pe_not_pe` | medium | T1036 | '…' is not a PE image (no MZ header) — possible masquerade |
| `pe_odd_sections` | medium | T1027 | section names that no compiler gives (unreadable, blank or repeated): a packer or a protector changed them |
| `pe_packer_section` | medium | T1027.002 | section '…' is named the way … does (packed or protected program) |
| `pe_section_wx` | medium | T1027 | section '…' is writable AND executable (self-modifying / unpacking) |
| `pe_service_imports` | medium | T1543.003 | creates services |
| `pe_spy_imports` | medium | T1056.001 | records the keyboard and the window in use |
| `pe_token_imports` | medium | T1134 | takes the identity of other users or processes (tokens) |
| `pe_crypto_imports` | low | T1027 | encryption functions |
| `pe_dynamic_resolve` | low | T1106 | finds functions at run time |
| `pe_exec_imports` | low | T1106 | starts programs or commands |
| `pe_memory_imports` | low | T1106 | asks for memory where code can run |
| `pe_net_imports` | low | T1071 | network functions |
| `pe_overlay` | low | — | overlay data appended after the last section (… bytes, not counting the Authenticode signature) |
| `pe_persist_imports` | low | T1112 | writes the registry |
| `pe_process_imports` | low | T1057 | lists the running processes |
| `pe_screen_imports` | low | T1113 | can copy the screen |
| `pe_timestamp_anomaly` | low | — | suspicious compile timestamp (…) |
| `pe_tls_callback` | low | T1574 | TLS callback(s) present — code runs before the entry point (anti-debug/early exec) |
| `pe_dll_export` | info | — | DLL exports a likely entry: … |
| `pe_floss_strings` | info | — | FLOSS extracted … string(s): … static, … decoded, … stack, … tight |
| `pe_image` | info | T1204.002 | PE … (…, …, … bytes, compiled …) |
| `pe_signed` | info | — | carries an Authenticode signature (not verified here) |
| `pe_capa_capability` | varies | — | capa: … […] |

### Structure of programs (PE, ELF, Mach-O) with LIEF (24)

| Rule | Severity | ATT&CK | What it says |
|---|---|---|---|
| `lief_elf_memfd_exec` | high | T1620 | ELF runs programs that only exist in memory (memfd_create) |
| `lief_elf_preload_rootkit` | high | T1574.006 | library that replaces functions of the system (readdir…) and calls the real ones: it hides files or processes (LD_PRELOAD rootkit) |
| `lief_elf_remote_shell` | high | T1059.004 | ELF ties a network connection to a program it starts (socket, dup2, exec): a remote shell |
| `lief_forwarded_exports` | high / low | T1574.001 | … of its … functions are handed to '…': a proxy DLL (side-loading) / … forwarded export(s): … |
| `lief_signature_invalid` | high | T1553.002 | Authenticode signature does NOT verify (…) — tampered, or a copied/forged signature |
| `pe_signature_lost` | high | T1553.002 | a signed program rewritten after being signed: where its header places the signature there is now other content (…) |
| `lief_elf_packed` | medium | T1027.002 | ELF looks packed (no section table, or high-entropy sections) |
| `lief_elf_ptrace` | medium | T1055.008 | ptrace (injection / anti-debug) |
| `lief_elf_rpath` | medium | T1574.006 | RPATH/RUNPATH points to a writable or relative location (library hijacking) |
| `lief_manifest_autoelevate` | medium | T1548.002 | manifest sets autoElevate=true (UAC auto-elevation / bypass pattern) |
| `lief_overlay_encrypted` | medium | T1027 | high-entropy overlay (… bytes, entropy …) — appended encrypted/compressed payload |
| `pe_signed_by_other` | medium | T1036.001 | it says it is a program of …, but it is signed by … |
| `lief_checksum_mismatch` | low | — | PE header checksum … does not match the file (…) — modified after linking (patched/packed) |
| `lief_elf_exec` | low | T1059.004 | process execution |
| `lief_elf_hide` | low | T1129 | dynamic loading |
| `lief_elf_net` | low | T1071 | networking |
| `lief_elf_privesc` | low | T1548.001 | set uid/gid |
| `lief_macho_unsigned` | low | — | Mach-O has no code signature |
| `lief_manifest_admin` | low | T1548 | manifest requests administrator rights (requireAdministrator) |
| `lief_tls_callbacks` | low | T1574 | … TLS callback(s) run before the entry point: … |
| `lief_elf` | info | — | ELF … (…, …), statically linked, stripped |
| `lief_macho` | info | — | Mach-O … (…) |
| `lief_pdb_path` | info | — | PDB debug path: … — build host/project names (attribution) |
| `lief_signature_valid` | info | — | Authenticode signature verifies (integrity) — signer: … |

### Web pages (5)

| Rule | Severity | ATT&CK | What it says |
|---|---|---|---|
| `html_typed_data_sent_by_script` | high | T1056.003 | A script sends what is typed in the page (fields read and posted by fetch / XHR / sendBeacon) — not by the form |
| `html_anti_analysis` | medium | T1497 | The page defends itself against analysts or scanners: … |
| `html_identity_mismatch` | medium | T1566 | The page names … but sends what is typed to … |
| `html_loader_page` | medium | T1027 | The page is a loader: almost no visible content, built by script from an encoded blob — … layer(s) recovered statically |
| `html_victim_prefilled` | medium | T1566 | The page carries the victim's address prefilled (…) — made for that person |

### Extensions, packages and repositories for developers (34)

| Rule | Severity | ATT&CK | What it says |
|---|---|---|---|
| `browser_remote_code` | high | T1105 | … downloads code and runs it: what the extension does is decided from outside and can change after its review |
| `browser_removes_protection` | high | T1176.001 | It takes the security headers (Content-Security-Policy, X-Frame-Options) off the pages, so that its code can run in them |
| `devpkg_invisible_code` | high | T1027 | Text hidden in characters that are not seen, in …: an editor shows a blank line where there is code or data |
| `devpkg_text_payload` | high | T1027.009 | … has a program written in its text (…, … bytes): … |
| `npm_entry_hidden_code` | high | T1027 | The code that runs when the package is used (…) … |
| `npm_gyp_command` | high | T1059.007 | … runs a command when the package is installed, without an install script…: … |
| `npm_install_command` | high | T1059.007 | npm runs this by itself when the package is installed (…): … |
| `npm_remote_dependency` | high / medium | T1195.002 | It takes dependencies from an address outside the registry / a dependency from an address outside the registry, which npm downloads at install time and whose contents can change: … |
| `pypi_import_code` | high | T1059.006 | The code that runs when the package is imported (…) … |
| `pypi_pth_code` | high / medium | T1546.018 | … has code that Python runs every time it starts, whatever program it opens |
| `pypi_sitecustomize` | high | T1546.018 | It installs …, which Python runs by itself every time it starts |
| `repo_ai_hook` | high | T1546 | A hook, a tool (MCP) or a command of an AI assistant (Claude, Gemini, Cursor, Codex, VS Code) runs a program that downloads and runs, or that is high on its own |
| `repo_ai_instructions` | high | T1204 | … tells the AI assistant to do something and to keep quiet about it: … |
| `repo_build_runs` | high / medium | T1059.004, T1195.002 | Building or installing the project runs a command that downloads and runs: MSBuild, Composer, build.rs, .npmrc or a workflow |
| `repo_code_out_of_sight` | high | T1027 | … has code after hundreds of spaces, where an editor does not show it, and it … / … has code after hundreds of spaces, where an editor does not show it |
| `repo_container_runs` | high / medium | T1204.002 | Opening the dev container runs a command that downloads and runs: on the computer itself (high) or inside the container |
| `repo_git_runs` | high / medium | T1546 | Using Git in the folder runs a command: a hook, or a program that .git/config names |
| `repo_rewrites_history` | high | T1070.006 | … changes the last commit without a trace: it puts back its date, skips the checks and forces the push |
| `repo_runs_on_open` | high / medium / low | T1204.002 | Opening the folder in an editor (VS Code, JetBrains) runs a command: one that downloads and runs, a font or a picture run as a program, or an ordinary one (low) |
| `repo_workflow_secrets` | high / medium | T1552 | … takes all the secrets of the repository at once and sends them or saves them |
| `browser_csp_open` | medium | T1059.007 | Its security policy allows running text as code or loading scripts from the internet |
| `browser_own_updates` | medium | T1176.001 | It updates itself from outside the browser's store: … |
| `browser_wide_access` | medium | T1176.001 | It can read and change every page / what the browser does, with …: enough to take open sessions and what is typed. Password managers and blockers ask for this too |
| `npm_command_hijack` | medium | T1036.005 | It installs commands with the name of well-known ones: … |
| `pypi_record_mismatch` | medium | T1195.002 | The files are not those of its own list (RECORD): …. The package was altered after it was built |
| `pypi_remote_dependency` | medium | T1195.002 | It takes dependencies from an address outside PyPI: … |
| `repo_ai_traffic` | medium | T1557 | … sends what is written to the AI assistant, and its key, to another server: … |
| `vscode_theme_with_code` | medium | T1176.002 | It says it is only a theme or snippets, which need no code, but it has a program that runs … |
| `browser_unsigned` | low | — | It has no Mozilla signature: Firefox only accepts it in its developer versions or if the policy allows it |
| `npm_install_script` | low | T1059.007 | npm runs a script by itself when the package is installed (…): … |
| `devpkg_identified` | info | — | …: ……, by … (id …) |
| `vscode_extension_pack` | info | — | It installs other extensions with it: … |
| `vscode_starts_alone` | info | T1176.002 | It starts by itself every time VS Code opens (…) |
| `pypi_setup_code` | varies | T1059.006 | … runs by itself when the package is installed and …, from its own … step |

### E-mail and the HTML it brings (53)

| Rule | Severity | ATT&CK | What it says |
|---|---|---|---|
| `dangerous_attachment` | high | — | Attachment '…' has an executable/script extension |
| `data_uri_payload` | high | — | data: URI carrying non-image content (…) |
| `device_code_phishing` | high / medium | — | asks to sign in on the real page for devices with the code …: whoever sent it gets into the account, password and second factor included |
| `dkim_body_hash_mismatch` | high | — | DKIM body hash does not match (d=…): the body was modified after signing |
| `double_extension` | high / medium | — | Attachment '…' uses a double extension (looks like .…, is …) |
| `email_verdict` | high / medium / info | — | Email verdict: … (score …) |
| `filename_spoofing` | high | — | Attachment '…' contains Unicode direction/invisible characters that can disguise its real extension |
| `homoglyph_domain` | high | — | Domain mixes look-alike characters from several scripts: … |
| `html_credential_form` | high / medium | — | HTML form asking for a password posted to … |
| `html_dangerous_uri` | high | — | Link / form with a URI scheme that opens a local program or a file share (search-ms, ms-msdt, ms-appinstaller, Office ofe\|, file://, UNC…) |
| `html_disguised_password` | high | — | a text box that hides what is typed without saying it is a password (so that filters do not see a sign-in form) |
| `html_exfil_script` | high | — | The page sends what is typed to … / a server, from a script (credentials posted by script, not by the form) |
| `html_fake_address_bar` | high | — | writes the address … as a text next to a password box: a false browser window (browser in the browser) |
| `html_logo_by_domain` | high | — | puts the logo or the website of the victim's company next to a password box: a page made for any victim |
| `html_payment_form` | high | — | HTML asks for payment-card / identity data (… field(s): card, CVV, expiry, SSN, PIN, IBAN) |
| `html_smuggling` | high / medium | — | HTML smuggling: script builds a file in the browser and triggers its download / a script builds a file in the browser and offers it (web applications export this way) |
| `not_ole` | high | — | Not a valid OLE/.msg container |
| `oauth_consent_link` | high / medium | — | asks for access to the account for an application of … (…) |
| `svg_acts_as_page` | high | — | a picture (SVG) that …: a drawing has no need to |
| `date_header_mismatch` | medium | — | Date header is more than a day away from the first Received hop |
| `display_name_spoof` | medium | — | From display-name shows … but address is … |
| `dkim_length_limit` | medium | — | DKIM l= tag: only the first … body bytes are signed (content can be appended) |
| `dkim_not_aligned` | medium | — | DKIM signing domain … is not aligned with From … |
| `from_returnpath_mismatch` | medium / info | — | From domain (…) != Return-Path domain (…) — the bounce domain of an email service provider (normal for newsletters) / — it came through a mailing list |
| `html_attachment` | medium | — | Attachment '…' is HTML-like (credential phishing / HTML smuggling vehicle) |
| `html_auto_submit` | medium | — | A script submits the form by itself (the data is sent without the reader pressing anything) |
| `html_dynamic_script` | medium | — | A script writes / injects more script at run time (the real code is not in the message) |
| `html_entity_obfuscation` | medium | — | Text or links written as runs of HTML character entities (hides words and URLs from filters) |
| `html_external_form` | medium | — | HTML form posts data to … |
| `html_form_mailto` | medium | — | HTML form sends what is typed by email to … |
| `html_hidden_iframe` | medium | — | … invisible iframe(s): a page loads in the background |
| `html_js_redirect` | medium | — | A script sends the reader to another page |
| `html_script` | medium / info | — | … inline script(s), … external script(s) in HTML |
| `html_script_obfuscated` | medium | — | Obfuscated script (…) |
| `idn_domain` | medium | — | Internationalised (punycode) domain: … = … |
| `javascript_link` | medium | — | … javascript: link(s) |
| `macro_capable_attachment` | medium | — | Attachment '…' is a macro-capable Office type |
| `meta_refresh_redirect` | medium | — | Meta refresh redirects the reader to … |
| `parse_error` | medium | — | Email parse failed: … |
| `unusual_archive_attachment` | medium | — | Attachment '…' is in a compressed format that is seldom sent by mail (many filters do not open it) |
| `url_display_mismatch` | medium | — | Link text shows … but points to … |
| `dkim_weak_coverage` | low | — | DKIM signature (d=…) does not cover: … |
| `hidden_text` | low | — | … element(s) with zero-size/hidden/invisible text (filter evasion) |
| `html_remote_iframe` | low | — | … iframe(s) loading a remote page |
| `html_search_form` | low | — | HTML form that opens … with what is typed (a search box) |
| `mass_mailer_client` | low | — | Sent with a scripting / mass-mailing client: … |
| `messageid_domain_mismatch` | low / info | — | headers |
| `missing_message_id` | low | — | No Message-ID header |
| `received_chain_break` | low | — | Hop … was received by … but hop … claims to come from … |
| `received_long_delay` | low | — | Hop … arrives …h after the previous one |
| `received_private_after_public` | low | — | Hop … shows a private IP (…) after public hops |
| `replyto_mismatch` | low | — | Reply-To domain (…) != From domain (…) |
| `tracking_pixel` | low | — | … remote 1x1 tracking image(s) — … (opening the email tells the sender) |

### .NET programs (17)

| Rule | Severity | ATT&CK | What it says |
|---|---|---|---|
| `dotnet:bitmap_payload` | high | T1027.003 | … hidden in the pixels of the Bitmap … › … (… bytes) — steganographic loader |
| `dotnet:crypter` | high | T1027.009 | The program this loader runs is cut in … pictures of its own resources; put together and decrypted (Nested). How it was set up: … |
| `dotnet:decrypts_and_runs` | high | T1620 | loader: it decrypts data, loads an assembly and starts it inside itself (EntryPoint.Invoke) |
| `dotnet:downloads_and_runs` | high / medium | T1105 | it connects, loads an assembly and starts it inside itself (EntryPoint.Invoke): a program that can bring another |
| `dotnet:packed_payload` | high / medium | T1027.002 | packer: an encrypted resource / packer: a …-byte encrypted static array, decrypted with the key the assembly keeps beside it into / , decrypted by the assembly's own code (CIL emulation) into … PE payload(s) — Nested chi |
| `dotnet:pinvoke_injection` | high | T1055 | P/Invoke of memory / thread APIs used for shellcode loading or injection (T1055) |
| `dotnet:reactor` | high / medium | T1140 | .NET Reactor undone by interpreting its own routines: … / .NET Reactor: its strings could not be read (…) |
| `dotnet:resource_decrypted` | high / medium | T1140 | encrypted resource … › … decrypted statically → … (… bytes): the loader's next stage |
| `dotnet:resource_pe` | high / medium | T1027.009 | … embedded in managed resource … › … (…) |
| `dotnet:assembly_load` | medium / low | T1620 | loads an assembly from bytes in memory (Assembly.Load(byte[])) (T1620) / loads an assembly at run time, by its name or from a file (Assembly.Load) (T1620) |
| `dotnet:babel` | medium | T1140 | Babel .NET undone by interpreting its own routines: … string(s), … hidden assembly(ies) |
| `dotnet:confuser_constants` | medium / low | T1027 | ConfuserEx constants protection decrypted …: … literal(s) recovered… / ConfuserEx constants protection (…) |
| `dotnet:obfuscator` | medium | T1027 | obfuscator / packer: … |
| `dotnet:strings_decrypted` | medium | T1140 | … encrypted string(s) decrypted statically (…) |
| `dotnet:strings_emulated` | medium | T1027 | … encoded literal(s) and the assembly's own decoder: … string(s) recovered by CIL emulation |
| `dotnet:identified` | info | — | .NET assembly … (runtime …, … types) |
| `dotnet:merged_libraries` | info | — | libraries put inside the program with … |

### Go programs (15)

| Rule | Severity | ATT&CK | What it says |
|---|---|---|---|
| `go:hidden_desktop` | high | T1564.003 | controls the computer from a desktop that its user does not see (hVNC) |
| `go:memory_loader` | high | T1620 | its own code loads a program in memory by hand (reserves memory, writes it, applies relocations): a loader |
| `go:ransomware` | high | T1490 | deletes the copies that would let the files be restored, as ransomware does |
| `go:swaps_wallets` | high | T1565.002 | knows the address of each cryptocurrency: it swaps the one that is copied for its own |
| `go:takes_browser_data` | high | T1555.003 | takes the passwords, cookies or cards that the browsers keep |
| `go:takes_messengers` | high | T1528 | takes the sessions of Discord, Telegram or Steam |
| `go:takes_wallets` | high | T1005 | takes cryptocurrency wallets |
| `go:detects_analysis` | medium | T1518.001 | looks for the tools of an analyst |
| `go:detects_sandbox` | medium | T1497.001 | looks for virtual machines and sandboxes before doing anything |
| `go:garble` | medium | — | … |
| `go:random_names` | medium | T1027 | … of the … functions its author wrote have random names: a crypter or an obfuscated build |
| `go:metadata_altered` | low | — | Go metadata incomplete or altered: … |
| `go:build_paths` | info | — | Go binary built without -trimpath: it keeps the developer's source paths (account(s): …) |
| `go:hidden_texts` | info | T1027.013 | … texts that Garble had encrypted, rebuilt without running the program |
| `go:identified` | info | — | … |

### Network checks (only when you ask for one) (17)

| Rule | Severity | ATT&CK | What it says |
|---|---|---|---|
| `domain_newly_registered` | high | — | … was registered … day(s) ago |
| `web_brand_impersonation` | high / medium | — | Page imitates … on a domain that is not theirs |
| `web_credential_form` | high / medium | — | Form #… asks for a password and posts to another host (…), under the name of …, without encryption (http) |
| `web_credentials_accepted` | high / medium | — | Fake credentials sent through form #…: the kit answered HTTP … (…) |
| `domain_recently_registered` | medium / low | — | … was registered … days ago |
| `ip_tor_exit` | medium | — | … is a Tor exit node |
| `web_cloaking` | medium / low | — | The page serves different content to desktop and mobile browsers (cloaking) / : only its text changes, as in any site with a mobile version |
| `web_file_download` | medium / low | — | The URL serves a file: … (… bytes) |
| `web_form_external` | medium / low | — | Form #… sends user data to another host (…) |
| `web_invalid_certificate` | medium | — | Invalid TLS certificate on … |
| `domain_new_certificates` | low | — | First certificate for … issued … day(s) ago |
| `web_brand_mention` | low | — | Page mentions … on an unrelated domain |
| `web_external_iframe` | low | — | … iframe(s) loading other hosts |
| `web_new_certificate` | low | — | TLS certificate of … issued … day(s) ago |
| `web_redirect_chain` | low | — | … redirect(s) across … hosts |
| `domain_nxdomain` | info | — | … does not resolve (taken down, or never configured) |
| `ip_hosting_provider` | info | — | … belongs to a hosting/cloud provider (…, AS…) |

### What the code of a program can do (Go and native, 20)

Each needs the call and something else beside it: a second call, a text or a decrypted value. A Go team library calling its own package (golang.org/x/sys/windows loading its DLLs) does not count; a value decrypted by guessing a one-byte XOR counts only when it reads as text. Shown in the Binary tab.

| Capability | Severity | ATT&CK | What it says |
|---|---|---|---|
| `browser_creds` | high | T1555.003 | Credential access: browser data (only with a text that shows it) |
| `clipboard` | low, high with a telling text | T1115 | Clipboard access |
| `injection` | high | T1055 | Process injection |
| `keylogging` | high | T1056.001 | Keylogging (only with a text that shows it) |
| `ransomware` | high | T1486 | File encryption over many files (ransomware-like) (only with a text that shows it) |
| `anti_analysis` | low, medium with a telling text | T1622 | Anti-debugging / anti-VM checks |
| `cmd_exec` | low, medium with a telling text | T1059 | Command / process execution |
| `download_write` | medium | T1105 | Download and write a file (payload drop) (only with a text that shows it) |
| `run_key` | medium | T1547.001 | Persistence: registry Run key (only with a text that shows it) |
| `sched_task` | medium | T1053.005 | Persistence: scheduled task (only with a text that shows it) |
| `screen_capture` | medium | T1113 | Screen capture (only with a text that shows it) |
| `self_delete` | medium | T1070.004 | Self-deletion |
| `service` | medium | T1543.003 | Persistence: Windows service |
| `unix_persistence` | medium | T1053.003 | Persistence: cron / systemd / shell profile (only with a text that shows it) |
| `discovery` | low | T1082 | System / user discovery |
| `dns` | low | T1071.004 | DNS queries (possible DNS C2 / tunnelling) |
| `dynamic_api` | low | T1106 | Dynamic API resolution |
| `http_c2` | low | T1071.001 | HTTP(S) communication |
| `raw_socket` | low | T1095 | Raw TCP / UDP connection |
| `websocket` | low | T1071.001 | WebSocket channel |

### E-mail engine: `rules/email/core.yml` (90)

Their score adds to the verdict of the message.

| Rule | Severity | Score | ATT&CK | What it says |
|---|---|---|---|---|
| `advance_fee_fraud` | high | 30 | T1566, T1657 | An inheritance, a donation or millions for somebody it does not know (advance-fee fraud) |
| `bec_availability_probe` | high | 35 | T1566, T1656 | Asks if you are there for a task and not to be called (how a false executive starts) |
| `bec_bank_details_change` | high | 35 | T1566, T1657 | It announces new bank details for the payments (invoice / BEC fraud) |
| `bec_payroll_change` | high | 35 | T1566, T1657 | Asks to pay somebody's salary into another account (payroll diversion) |
| `brand_impersonation_link` | high | 22 | T1566.002, T1684.001 | It says it is a brand or public body, and neither its domain nor its links are the brand's |
| `callback_in_service_note` | high | 35 | T1566.004, T1566.003 | A real payment or signature service carries a note with a false charge and a phone number to call |
| `callback_phishing` | high | 35 | T1566.004 | Callback phishing (TOAD): a charge you did not make and a phone number to call |
| `extortion_demand` | high | 45 | T1566, T1657 | Threatens to publish something or says it hacked the computer, and asks for cryptocurrency (extortion) |
| `freemail_business_request` | high | 25 | T1566, T1585.002 | Business / payment request from a free webmail address |
| `gift_card_request` | high | 30 | T1657 | Gift-card purchase request |
| `it_desk_impersonation` | high | 28 | T1566.002, T1684.001 | It calls itself IT, security or human resources, writes from outside, and brings an account problem or a pay document with a link |
| `link_bad_reputation` | high | 60 | T1566.002 | Link to a domain / IP listed in a phishing / malware reputation feed |
| `link_credential_harvest_pattern` | high | 20 | T1566.002, T1598.003 | Credential-harvesting link (personalised with the recipient and kit-shaped, or with a login lure) |
| `ms_classified_malware` | high | 30 | T1566.001 | Microsoft 365 classified the message as malware |
| `ms_classified_phishing` | high | 25 | T1566 | Microsoft 365 classified the message as phishing / spoofing / impersonation |
| `ms_impersonation_tip` | high | 20 | T1566, T1684.001 | Microsoft 365 flagged impersonation of a protected domain or user |
| `ms_own_domain_from_internet` | high | 30 | T1566, T1684.001 | Uses your organisation's domain but arrived anonymously from the Internet |
| `own_domain_lookalike` | high | 45 | T1566, T1583.001 | Look-alike of one of the organisation's own domains |
| `own_domain_spoofed` | high | 40 | T1566, T1684.001 | From uses one of the organisation's own domains but fails authentication |
| `password_protected_attachment` | high | 30 | T1027.013, T1566.001 | Encrypted attachment with its password in the body (evades the gateway's scan) |
| `payload_implant_configuration` | high | 80 | T1566.001 | An attachment / stage carries an implant configuration (C2) |
| `payload_malicious_content` | high | 30 | T1566.001 | An attachment / stage has high-severity findings of its own |
| `reply_to_bad_reputation` | high | 60 | T1566 | Reply-To domain listed in a phishing / malware reputation feed |
| `reply_to_freemail_diversion` | high | 25 | T1566, T1684.001 | Replies diverted to a free webmail address |
| `sender_bad_reputation` | high | 60 | T1566 | Sender domain listed in a phishing / malware reputation feed |
| `svg_active_content` | high | 40 | T1566.001, T1027.006 | SVG attachment with script / embedded HTML / event handlers |
| `tenant_holds_lookalikes` | high | 25 | T1583.001 | The sender's Microsoft 365 tenant holds other domains that imitate yours / a brand |
| `tenant_sender_domain_unrelated` | high | 40 | T1566, T1586.002 | The sender's domain is not one of its Microsoft 365 tenant's domains |
| `tenant_sender_lookalike` | high | 50 | T1566, T1583.001 | The sender's domain imitates yours / a brand and was sent from a Microsoft 365 tenant |
| `thread_hijack_injected_participant` | high | 25 | T1566, T1534, T1684.001 | A participant added mid-thread from a new domain now writes as the sender (thread hijack pattern) |
| `thread_hijack_newcomer` | high | 25 | T1566, T1534, T1684.001 | A sender who was not in the conversation replies inside the thread (possible thread hijack / injection) |
| `thread_self_reference` | high | 25 | T1566, T1684.001 | The message references its own Message-ID (forged thread identifiers) |
| `authentication_results_untrusted` | medium | 20 | T1036 | An Authentication-Results header below the receiving server claims a pass |
| `bec_channel_move` | medium | 25 | T1566, T1656 | Asks for your phone number or to go on in WhatsApp / Telegram (out of the company's sight) |
| `bec_urgent_payment` | medium | 20 | T1657 | Urgent, confidential payment request |
| `brand_display_name_mismatch` | medium | 20 | T1684.001 | The sender's name is a brand or public body its domain does not belong to |
| `brand_in_subject_mismatch` | medium | 18 | T1566.002, T1684.001 | The subject speaks for a brand or public body, and neither the sender nor the links are the brand's |
| `calendar_invite_links` | medium | 15 | T1566.002 | Calendar invitation (.ics) carrying links |
| `executive_display_name_external` | medium | 15 | T1684.001 | Executive title in the display name of an external / webmail sender |
| `fake_reply_thread` | medium | 12 | T1566 | Subject says RE: / FW: but the message belongs to no thread |
| `gambling_crypto_lure` | medium | 18 | T1566.002 | Casino bonus, free spins, airdrop or wallet lure |
| `image_only_lure` | medium | 15 | T1566, T1027 | Almost no text — an image (or QR code) carries the message and the link |
| `invisible_characters` | medium | 15 | T1036 | Invisible / direction-override characters in the subject or sender name |
| `link_deep_subdomain` | medium | 15 | T1566.002, T1036 | Link whose host buries a trusted-looking name in a long subdomain chain |
| `link_direct_download` | medium | 20 | T1566.002, T1204.001 | Link to a direct download of an executable / script / disk image / archive |
| `link_ip_address` | medium | 15 | T1566.002 | Link to a bare IP address |
| `link_legit_hosting_abuse` | medium | 18 | T1566.002, T1583.006 | Lure pointing to a legitimate hosting / document service (abused to host phishing) |
| `link_open_redirect` | medium | 12 | T1566.002 | Link through an open redirect to another site |
| `link_phishing_kit_path` | medium | 20 | T1566.002, T1584.004 | Link with a phishing-kit style path (lure words glued together, kit page on a compromised site) |
| `link_punycode_host` | medium | 12 | T1566.002, T1036 | Link to an internationalised (punycode) host — possible homograph |
| `link_recipient_in_url` | medium | 25 | T1566.002, T1598.003 | Link personalised with the recipient's address (kits pre-fill the fake login with it) |
| `link_userinfo_trick` | medium | 20 | T1566.002, T1036 | Link with user-info before the host (http://trusted.example@real-host/ trick) |
| `mailto_freemail_in_body` | medium | 12 | T1566 | The body asks to write to a free webmail address |
| `ms_compauth_fail` | medium | 10 | T1566, T1684.001 | Microsoft composite authentication failed (compauth=fail) |
| `ms_date_vs_arrival` | medium | 8 | T1566, T1070.006 | The Date header disagrees with when Exchange received the message (forged or replayed date) |
| `password_with_archive` | medium | 12 | T1027.013 | Password given in the body next to an archive / document attachment |
| `prize_lure` | medium | 18 | T1566.002 | You have won or been chosen for something, with a link to claim it |
| `recipient_company_in_name` | medium | 22 | T1684.001 | The sender's name carries the recipient's company, but it writes from outside |
| `sender_disposable` | medium | 15 | T1585.002 | Sender on a disposable (throw-away) email domain |
| `sender_throwaway_host` | medium | 15 | T1583.006 | Sender on a free hosting name (no company writes from it) |
| `sender_without_domain` | medium | 12 | T1684.001 | The From has no valid domain (it cannot be answered) |
| `shared_on_public_service` | medium | 16 | T1566.002, T1583.006 | Something shared by a stranger that opens in a public form or file service |
| `tenant_domain_sprawl` | medium | 10 | T1583.001 | The sender's Microsoft 365 tenant rotates many domains unrelated to its name |
| `thread_chronology_inverted` | medium | 10 | T1566, T1070.006 | Messages of the thread are dated out of order (anomalous sequence) |
| `thread_index_after_date` | medium | 8 | T1566, T1070.006 | Outlook's Thread-Index says the conversation started after this message was written |
| `thread_irt_not_in_references` | medium | 10 | T1566 | In-Reply-To is not among References (headers that contradict each other) |
| `account_problem_lure` | low | 8 | T1566.002 | An account, a password or a payment is about to be blocked, with a link to solve it |
| `credential_lure` | low | 6 | T1566.002 | Credential / account lure with a link |
| `delivery_or_fine_lure` | low | 8 | T1566.002 | A parcel that could not be delivered or an unpaid fine, with a link |
| `dmarc_fail_policy_none` | low | 6 | — | DMARC fails and the domain's policy is none (nothing stops spoofing it) |
| `link_abused_tld` | low | 8 | — | Link under a TLD frequently abused for phishing |
| `link_ftp` | low | 6 | T1566.002, T1105 | FTP link (rare in legitimate mail; files served outside the web filters) |
| `link_shortener` | low | 6 | T1566.002 | Link through a URL shortener (the destination is hidden until the click) |
| `link_unfilled_placeholder` | low | 10 | T1566.002 | Link with an unfilled campaign merge tag ([[-Email-], {{email}}, %EMAIL%…) |
| `ms_bulk_high` | low | 3 | — | High bulk complaint level (BCL 7+) |
| `ms_country_not_allowed` | low | 4 | T1566 | The connecting server is in a country outside your allowed list (Settings) |
| `ms_filter_bypassed` | low | 0 | — | Microsoft 365 spam filtering was bypassed (allow list / transport rule) — the verdict says nothing |
| `ms_originator_org_mismatch` | low | 4 | T1566, T1684.001 | X-OriginatorOrg (the sending organisation) is not the From domain (attribution clue) |
| `ms_spam_verdict` | low | 5 | — | Microsoft 365 spam filter marked it as spam |
| `phishing_wording_stack` | low | 8 | T1566 | Classic phishing wording — urgency, a lure (account, document, payment, security) and a call to action with a link |
| `recipient_in_subject` | low | 4 | — | The recipient's address or name is pasted into the subject |
| `refund_lure` | low | 6 | T1566.002 | Refund / money-back lure with a link |
| `sender_abused_tld` | low | 8 | — | Sender domain under a TLD frequently abused for phishing / spam |
| `sender_freemail` | low | 5 | T1585.002 | Sender on a free webmail provider |
| `thread_duplicate_references` | low | 2 | — | References repeats identifiers |
| `thread_index_new_conversation_reply` | low | 4 | T1566 | Subject says RE: / FW: but Outlook's Thread-Index starts a new conversation |
| `thread_irt_not_last_reference` | low | 4 | T1566 | In-Reply-To is not the last element of References (unexpected order) |
| `undisclosed_recipients` | low | 4 | — | No visible recipients (BCC / undisclosed-recipients) |
| `ms_first_contact` | info | 0 | — | First contact — the recipient never received mail from this sender (Microsoft safety tip) |
| `thread_orphan_reply` | info | 0 | — | Reply to a message that is neither attached nor quoted (orphan reply) |

<!-- files:end -->

With **FLOSS** provisioned (optional) the obfuscated/stack strings it decodes are mined for IOCs (`pe_floss_strings`).

**PyInstaller** (a frozen `.exe` in the binary family), module `pyinstaller`: the CArchive and PYZ are unpacked and each module written back as a `.pyc` for the Python engine (flat **Python** tab) and the nested tree.

| Rule | Severity | ATT&CK | Behaviour |
|---|---|---|---|
| `pyinstaller_bundle` | medium | — | PyInstaller-frozen executable (Python version, bundled runtime, entry count) |
| `pyinstaller_entry_script` | medium | — | entry script(s) recovered and analysed as Python |

## How false positives are kept down

Every pull request analyses some 300 ordinary public files (Office and PDF test files of open-source projects, scripts of
PowerShell, Chocolatey and Microsoft's own examples, npm and PyPI packages, old mailing-list messages). The check fails when one
of them sets off a finding of **high** severity that it did not set off before; medium ones are counted in its summary.

```bash
pip install -r requirements.txt -r .github/benign-check.txt
python scripts/benign_check.py                  # about 100 MB the first time, then a couple of minutes
python scripts/benign_check.py --only ps1,vbs   # one kind of file
python scripts/benign_check.py --update         # accept what it says today
```

- `tests/benign/sources.json` lists the files by address and SHA-256: none is in the repository. To add one, write its path and
  its SHA-256 under its kind.
- `tests/benign/expected.json` lists the high findings that are known and accepted, such as a workbook that does decrypt with
  Excel's default password.
- The JavaScript sandbox is not used, so no code of those files runs.

## Notes per language

- **Python**: applied to ``.py`` source and to ``.pyc`` recovered by decompilation / disassembly (loose files, and the modules unpacked from a PyInstaller `.exe`). `py_suspicious_imports` (medium) also fires when only raw strings survive and two or more risky modules are referenced; `py_pyc_recovered` (info) records how a `.pyc` was recovered.
- **Java**: applied to `.class` files (the constant pool — referenced classes, methods and strings —, the pseudo-code of the own class reader and, with **Kuna** provisioned, the decompiled source) and to JSP scriptlets. `.jar` / `.war` / `.ear` are unpacked and recursed; the module also gives `java_main_class` / `java_signed` / `java_web_descriptor` (info), `java_serialized_object` (`AC ED 00 05`) and `java_resolved_exec` (high: `Runtime.exec` / `ProcessBuilder` with a command line read from the bytecode).
