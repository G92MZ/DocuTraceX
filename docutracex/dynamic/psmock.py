"""The Windows a PowerShell script expects to find (sent with winmock.py, never imported by the app).

The script runs in the image's PowerShell, which is PowerShell 7 on Linux: without this it stops at ``C:\\``, at
``HKCU:``, at ``Get-WmiObject`` or at the first class that only works on Windows. Two parts, added to the bridge of
winmock.py:

- ``CS``: classes that take the place of the ones of .NET (type accelerators: ``[IO.File]``, ``[Environment]``,
  ``[Net.WebClient]``, ``[Reflection.Assembly]``, ``[Diagnostics.Process]``, ``[Microsoft.Win32.Registry]``…) and COM
  objects that accept everything. Files live in a private folder of the run; the network answers "200, empty".
- ``PRELUDE``: the drive C:, the registry drives, the cmdlets of Windows PowerShell 5.1, and what to do with a
  command that does not exist here: it is recorded, with the answer of an ordinary computer when there is one.

Nothing is started, nothing leaves, and only the private folder is written.
"""

CS = r'''
public static class Dtx {
  public static string Root = "", Cwd = @"C:\Users\user\Downloads", Script = "", Original = "";
  public static readonly Dictionary<string, string> Env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
  public static readonly SortedDictionary<string, Dictionary<string, object>> Reg = new SortedDictionary<string, Dictionary<string, object>>(StringComparer.OrdinalIgnoreCase);
  public static readonly Dictionary<string, string> RegDrives = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
  static int calls;
  public static object Bare(object o) { return o is System.Management.Automation.PSObject p ? p.BaseObject : o; }
  static object Text(object o) { o = Bare(o); return o == null ? "" : o is byte[] ? o : o is string ? o : o is System.Collections.IEnumerable e
      ? string.Join(" ", e.Cast<object>().Take(200).Select(x => Convert.ToString(Bare(x)))) : (object)Convert.ToString(o); }
  public static void Rec(string n, params object[] a) {
    if (++calls > 60000) Environment.Exit(0);
    WinMockBridge.Call("ps", n, (a ?? new object[0]).Select(Text).ToArray()); }
  public static string Ask(string n, params object[] a) { return WinMockBridge.Ask("ps", n, (a ?? new object[0]).Select(Text).ToArray()); }
  public static string Expand(string s) { return Regex.Replace(s ?? "", "%([^%]+)%", m => Env.TryGetValue(m.Groups[1].Value, out var v) ? v : m.Value); }

  // ---- files: C:\… lives in Root/C, names compared without case
  public static string Real(string p) {
    if (string.IsNullOrEmpty(p)) return p;
    p = Regex.Replace(p, @"^(Microsoft\.PowerShell\.Core\\)?FileSystem::", ""); if (p.StartsWith(@"\\?\")) p = p.Substring(4);
    if (p.StartsWith("file:///")) p = p.Substring(8);
    if (p.StartsWith("/")) return p;
    char d = 'C'; string rest;
    if (p.Length > 1 && p[1] == ':') { d = char.ToUpperInvariant(p[0]); rest = p.Substring(2); }
    else if (p[0] == '\\') rest = p; else rest = Cwd.Substring(2) + "\\" + p;
    var parts = new List<string>();
    foreach (var x in rest.Split('\\', '/')) { if (x == "" || x == ".") continue; if (x == "..") { if (parts.Count > 0) parts.RemoveAt(parts.Count - 1); } else parts.Add(x); }
    var cur = Path.Combine(Root, d.ToString());
    foreach (var x in parts) {
      var next = Path.Combine(cur, x);
      if (!File.Exists(next) && !Directory.Exists(next) && Directory.Exists(cur))
        next = Directory.EnumerateFileSystemEntries(cur).FirstOrDefault(e => string.Equals(Path.GetFileName(e), x, StringComparison.OrdinalIgnoreCase)) ?? next;
      cur = next; }
    return cur; }
  public static string Shown(string p) {
    if (p == null || !p.StartsWith(Root + "/")) return p;
    var r = p.Substring(Root.Length + 1); return r.Length < 2 ? r + ":\\" : r[0] + ":" + r.Substring(1).Replace('/', '\\'); }
  public static bool Mine(string real) { return real != null && real.StartsWith(Root + "/"); }
  public static string ForWrite(string p) {
    var r = Real(p); if (!Mine(r)) r = Path.Combine(Root, "other", r.Trim('/').Replace('/', '_'));
    Directory.CreateDirectory(Path.GetDirectoryName(r)); return r; }
  public static string ForRead(string p) { var r = Real(p); return r == Script && File.Exists(Original) ? Original : r; }
  public static void Wrote(string p, string how) { var r = Real(p); if (!Mine(r)) r = ForWrite(p); Note(r, how); }
  public static void Note(string real, string how) {
    byte[] b; try { b = File.ReadAllBytes(real); } catch { b = new byte[0]; }
    WinMockBridge.Call("ps", "write", new object[] { Shown(real), b, how }); }
  public static void Put(string p, byte[] b, bool append, string how) {
    var r = ForWrite(p); using (var f = new FileStream(r, append ? FileMode.Append : FileMode.Create)) f.Write(b, 0, b.Length); Note(r, how); }

  // ---- registry
  public static string Key(string p) {
    p = Regex.Replace((p ?? "").Replace('/', '\\'), @"^(Microsoft\.PowerShell\.Core\\)?Registry::", "", RegexOptions.IgnoreCase);
    var m = Regex.Match(p, @"^([A-Za-z_]\w*):?(?:\\|$)(.*)$"); if (!m.Success) return p.Trim('\\');
    var h = m.Groups[1].Value.ToUpperInvariant();
    if (RegDrives.TryGetValue(h, out var root)) h = Key(root);
    h = h.Replace("HKEY_CURRENT_USER", "HKCU").Replace("HKEY_LOCAL_MACHINE", "HKLM").Replace("HKEY_CLASSES_ROOT", "HKCR").Replace("HKEY_USERS", "HKU").Replace("HKEY_CURRENT_CONFIG", "HKCC");
    return (h + "\\" + Regex.Replace(m.Groups[2].Value, @"\\+", "\\")).Trim('\\'); }
  public static bool IsReg(object p) { var s = Convert.ToString(Bare(p)) ?? ""; var m = Regex.Match(s, @"^(\w+):(?!:)");
    return Regex.IsMatch(s, @"^(Microsoft\.PowerShell\.Core\\)?Registry::|^HK(CU|LM|CR|U|CC):|^HKEY_", RegexOptions.IgnoreCase) || m.Success && RegDrives.ContainsKey(m.Groups[1].Value); }
  public static bool HasKey(string p) { var k = Key(p); return !k.Contains("\\") || Reg.Keys.Any(x => x.Equals(k, StringComparison.OrdinalIgnoreCase) || x.StartsWith(k + "\\", StringComparison.OrdinalIgnoreCase)); }
  public static void AddKey(string p) { var k = Key(p); if (!Reg.ContainsKey(k)) Reg[k] = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase); }
  static string Name(string n) { return string.IsNullOrEmpty(n) || n == "(default)" ? "" : n; }
  public static void SetReg(string p, string n, object v, bool say = true) { AddKey(p); Reg[Key(p)][Name(n)] = Bare(v); if (say) Rec("Set-ItemProperty", Key(p), n ?? "", v); }
  public static object GetReg(string p, string n) { return Reg.TryGetValue(Key(p), out var k) && k.TryGetValue(Name(n), out var v) ? v : null; }
  public static string[] Values(string p) { return Reg.TryGetValue(Key(p), out var k) ? k.Keys.Select(x => x == "" ? "(default)" : x).ToArray() : new string[0]; }
  public static string[] SubKeys(string p) { var k = Key(p) + "\\"; return Reg.Keys.Where(x => x.StartsWith(k, StringComparison.OrdinalIgnoreCase)).Select(x => x.Substring(k.Length).Split('\\')[0])
      .Distinct(StringComparer.OrdinalIgnoreCase).ToArray(); }
  public static void DropKey(string p) { var k = Key(p); foreach (var x in Reg.Keys.Where(x => x.Equals(k, StringComparison.OrdinalIgnoreCase) || x.StartsWith(k + "\\", StringComparison.OrdinalIgnoreCase)).ToList()) Reg.Remove(x); }
  public static void DropValue(string p, string n) { if (Reg.TryGetValue(Key(p), out var k)) k.Remove(Name(n)); }

  // ---- what the text of a script needs before it runs here
  public static string Fix(string s) {
    if (s == null) return "";
    s = Regex.Replace(s, @"(?<=\benv:)\w+", m => Env.ContainsKey(m.Value) ? m.Value.ToUpperInvariant() : m.Value, RegexOptions.IgnoreCase);       // names without case
    s = Regex.Replace(s, @"\[\s*(?:System\.)?Runtime\.InteropServices\.Marshal\s*\]\s*::\s*GetDelegateForFunctionPointer", "[WinMockBridge]::ForPointer", RegexOptions.IgnoreCase);
    s = Regex.Replace(s, @"\[\s*(?:System\.)?Text\.Encoding\s*\]\s*::\s*['""]?Default['""]?", "[DtxEnc]::Default", RegexOptions.IgnoreCase);     // ANSI there, UTF-8 here
    return Regex.Replace(s, @"(?<![`\w])\$(?:pshome\b|\{pshome\})", "$DtxHome", RegexOptions.IgnoreCase); }
  // a layer that runs in the scope of the one who asked for it
  public static System.Management.Automation.ScriptBlock Bind(System.Management.Automation.ScriptBlock b, System.Management.Automation.SessionState s) {
    const System.Reflection.BindingFlags f = System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance;
    typeof(System.Management.Automation.ScriptBlock).GetProperty("SessionStateInternal", f).SetValue(b, typeof(System.Management.Automation.SessionState).GetProperty("Internal", f).GetValue(s)); return b; }
  public static object Invoke(string name, object[] a) { Rec("Assembly.Invoke", new object[] { name }.Concat(a ?? new object[0]).ToArray()); return null; }
}
public static class DtxEnc { public static Encoding Default { get { try { return Encoding.GetEncoding(1252); } catch { return Encoding.Latin1; } } } }

// ================================================================ System.IO
public class DtxStream : FileStream {
  readonly string real, how; readonly bool w; bool done;
  public DtxStream(string p, FileMode m) : this(p, m, m == FileMode.Append ? FileAccess.Write : FileAccess.ReadWrite) { }
  public DtxStream(string p, FileMode m, FileAccess a) : this(p, m, a, FileShare.ReadWrite, "FileStream") { }
  public DtxStream(string p, FileMode m, FileAccess a, FileShare s) : this(p, m, a, FileShare.ReadWrite, "FileStream") { }
  public DtxStream(string p, FileMode m, FileAccess a, FileShare s, string how) : base(a == FileAccess.Read ? Dtx.ForRead(p) : Dtx.ForWrite(p), m, a, s) {
    real = a == FileAccess.Read ? Dtx.ForRead(p) : Dtx.ForWrite(p); w = a != FileAccess.Read; this.how = how; }
  protected override void Dispose(bool d) { base.Dispose(d); if (w && !done) { done = true; try { Dtx.Note(real, how); } catch { } } }
}
public class DtxWriter : StreamWriter {
  public DtxWriter(string p) : this(p, false) { }
  public DtxWriter(string p, bool append) : base(new DtxStream(p, append ? FileMode.Append : FileMode.Create, FileAccess.Write, FileShare.ReadWrite, "StreamWriter")) { }
  public DtxWriter(string p, bool append, Encoding e) : base(new DtxStream(p, append ? FileMode.Append : FileMode.Create, FileAccess.Write, FileShare.ReadWrite, "StreamWriter"), e) { }
  public DtxWriter(Stream s) : base(s) { }
  public DtxWriter(Stream s, Encoding e) : base(s, e) { }
}
public class DtxReader : StreamReader {
  public DtxReader(string p) : base(Dtx.ForRead(p)) { }
  public DtxReader(string p, Encoding e) : base(Dtx.ForRead(p), e) { }
  public DtxReader(Stream s) : base(s ?? Stream.Null) { }
  public DtxReader(Stream s, bool b) : base(s ?? Stream.Null, b) { }
  public DtxReader(Stream s, Encoding e) : base(s ?? Stream.Null, e) { }
}
public static class DtxFile {
  public static void WriteAllBytes(string p, byte[] b) { Dtx.Put(p, b ?? new byte[0], false, "IO.File.WriteAllBytes"); }
  public static void WriteAllText(string p, string s) { Dtx.Put(p, Encoding.UTF8.GetBytes(s ?? ""), false, "IO.File.WriteAllText"); }
  public static void WriteAllText(string p, string s, Encoding e) { Dtx.Put(p, e.GetPreamble().Concat(e.GetBytes(s ?? "")).ToArray(), false, "IO.File.WriteAllText"); }
  public static void WriteAllLines(string p, string[] s) { WriteAllLines(p, s, new UTF8Encoding(false)); }
  public static void WriteAllLines(string p, string[] s, Encoding e) { Dtx.Put(p, e.GetBytes(string.Concat((s ?? new string[0]).Select(x => x + "\r\n"))), false, "IO.File.WriteAllLines"); }
  public static void AppendAllText(string p, string s) { Dtx.Put(p, Encoding.UTF8.GetBytes(s ?? ""), true, "IO.File.AppendAllText"); }
  public static void AppendAllText(string p, string s, Encoding e) { Dtx.Put(p, e.GetBytes(s ?? ""), true, "IO.File.AppendAllText"); }
  public static void AppendAllLines(string p, string[] s) { AppendAllText(p, string.Concat(s.Select(x => x + "\r\n"))); }
  public static byte[] ReadAllBytes(string p) { return File.ReadAllBytes(Dtx.ForRead(p)); }
  public static string ReadAllText(string p) { return File.ReadAllText(Dtx.ForRead(p)); }
  public static string ReadAllText(string p, Encoding e) { return File.ReadAllText(Dtx.ForRead(p), e); }
  public static string[] ReadAllLines(string p) { return File.ReadAllLines(Dtx.ForRead(p)); }
  public static string[] ReadAllLines(string p, Encoding e) { return File.ReadAllLines(Dtx.ForRead(p), e); }
  public static IEnumerable<string> ReadLines(string p) { return ReadAllLines(p); }
  public static bool Exists(string p) { var r = File.Exists(Dtx.Real(p)); Dtx.Rec("IO.File.Exists", p, r ? "found" : "not there"); return r; }
  public static void Delete(string p) { Dtx.Rec("Remove-Item", p); var r = Dtx.Real(p); if (Dtx.Mine(r)) File.Delete(r); }
  public static void Copy(string a, string b) { Copy(a, b, true); }
  public static void Copy(string a, string b, bool o) { Dtx.Rec("Copy-Item", a, b); var w = Dtx.ForWrite(b); File.Copy(Dtx.ForRead(a), w, true); Dtx.Note(w, "IO.File.Copy"); }
  public static void Move(string a, string b) { Dtx.Rec("Move-Item", a, b); var r = Dtx.Real(a); if (Dtx.Mine(r)) File.Move(r, Dtx.ForWrite(b), true); }
  public static void Move(string a, string b, bool o) { Move(a, b); }
  public static DtxStream Open(string p, FileMode m) { return new DtxStream(p, m); }
  public static DtxStream Open(string p, FileMode m, FileAccess a) { return new DtxStream(p, m, a); }
  public static DtxStream Open(string p, FileMode m, FileAccess a, FileShare s) { return new DtxStream(p, m, a, s); }
  public static DtxStream OpenRead(string p) { return new DtxStream(p, FileMode.Open, FileAccess.Read); }
  public static DtxStream OpenWrite(string p) { return new DtxStream(p, FileMode.OpenOrCreate, FileAccess.Write); }
  public static DtxStream Create(string p) { return new DtxStream(p, FileMode.Create); }
  public static DtxWriter CreateText(string p) { return new DtxWriter(p); }
  public static DtxWriter AppendText(string p) { return new DtxWriter(p, true); }
  public static DtxReader OpenText(string p) { return new DtxReader(p); }
  public static FileAttributes GetAttributes(string p) { return File.GetAttributes(Dtx.Real(p)); }
  public static void SetAttributes(string p, FileAttributes a) { Dtx.Rec("IO.File.SetAttributes", p, a); }
  public static DateTime GetLastWriteTime(string p) { return File.GetLastWriteTime(Dtx.Real(p)); }
  public static DateTime GetCreationTime(string p) { return File.GetLastWriteTime(Dtx.Real(p)); }
  public static void SetLastWriteTime(string p, DateTime d) { Dtx.Rec("IO.File.SetLastWriteTime", p, d); }
  public static void SetCreationTime(string p, DateTime d) { Dtx.Rec("IO.File.SetCreationTime", p, d); }
  public static void SetLastAccessTime(string p, DateTime d) { Dtx.Rec("IO.File.SetLastAccessTime", p, d); }
  public static void Encrypt(string p) { Dtx.Rec("IO.File.Encrypt", p); }
}
public static class DtxDirectory {
  public static DirectoryInfo CreateDirectory(string p) { Dtx.Rec("New-Item", p, "Directory"); var r = Dtx.ForWrite(p + "\\x"); return new DirectoryInfo(Path.GetDirectoryName(r)); }
  public static bool Exists(string p) { return Directory.Exists(Dtx.Real(p)); }
  public static string[] GetFiles(string p) { return GetFiles(p, "*"); }
  public static string[] GetFiles(string p, string f) { return GetFiles(p, f, SearchOption.TopDirectoryOnly); }
  public static string[] GetFiles(string p, string f, SearchOption o) { return Directory.GetFiles(Dtx.Real(p), f == "*.*" ? "*" : f, o).Select(Dtx.Shown).ToArray(); }
  public static string[] GetDirectories(string p) { return GetDirectories(p, "*"); }
  public static string[] GetDirectories(string p, string f) { return Directory.GetDirectories(Dtx.Real(p), f).Select(Dtx.Shown).ToArray(); }
  public static string[] GetFileSystemEntries(string p) { return GetFiles(p).Concat(GetDirectories(p)).ToArray(); }
  public static string[] GetLogicalDrives() { return new[] { "C:\\" }; }
  public static void Delete(string p) { Delete(p, false); }
  public static void Delete(string p, bool all) { Dtx.Rec("Remove-Item", p); var r = Dtx.Real(p); if (Dtx.Mine(r) && Directory.Exists(r)) Directory.Delete(r, all); }
  public static string GetCurrentDirectory() { return Dtx.Cwd; }
  public static void SetCurrentDirectory(string p) { if (p != null && p.Length > 1 && p[1] == ':') Dtx.Cwd = p; }
  public static string GetParent(string p) { return DtxPath.GetDirectoryName(p); }
}
public static class DtxPath {
  public static readonly char DirectorySeparatorChar = '\\', AltDirectorySeparatorChar = '/', PathSeparator = ';', VolumeSeparatorChar = ':';
  static int Cut(string p) { return p.LastIndexOfAny(new[] { '\\', '/', ':' }); }
  public static string GetTempPath() { return Dtx.Env["TEMP"] + "\\"; }
  public static string GetTempFileName() { var p = GetTempPath() + "tmp" + Path.GetRandomFileName().Substring(0, 4).ToUpper() + ".tmp"; File.WriteAllText(Dtx.ForWrite(p), ""); return p; }
  public static string GetRandomFileName() { return Path.GetRandomFileName(); }
  public static string GetFileName(string p) { return p == null ? null : p.Substring(Cut(p) + 1); }
  public static string GetExtension(string p) { return Path.GetExtension(GetFileName(p)); }
  public static string GetFileNameWithoutExtension(string p) { return Path.GetFileNameWithoutExtension(GetFileName(p)); }
  public static string GetDirectoryName(string p) { if (string.IsNullOrEmpty(p)) return null; var i = p.LastIndexOfAny(new[] { '\\', '/' }); return i < 0 ? "" : i == 2 && p[1] == ':' ? (p.Length > 3 ? p.Substring(0, 3) : null) : p.Substring(0, i); }
  public static string GetPathRoot(string p) { return p != null && p.Length > 2 && p[1] == ':' ? p.Substring(0, 3) : ""; }
  public static bool IsPathRooted(string p) { return p != null && (p.StartsWith("\\") || p.StartsWith("/") || p.Length > 1 && p[1] == ':'); }
  public static bool HasExtension(string p) { return GetExtension(p) != ""; }
  public static string ChangeExtension(string p, string e) { return Path.ChangeExtension(p, e); }
  public static string Combine(params string[] ps) { var r = ""; foreach (var p in ps) { if (string.IsNullOrEmpty(p)) continue; r = r == "" || IsPathRooted(p) ? p : r.EndsWith("\\") || r.EndsWith("/") ? r + p : r + (r.StartsWith("/") ? "/" : "\\") + p; } return r; }
  public static string Join(params string[] ps) { return Combine(ps); }
  public static string GetFullPath(string p) { return p.StartsWith("/") ? p : Dtx.Shown(Dtx.Real(p)); }
  public static char[] GetInvalidFileNameChars() { return "\"<>|:*?\\/\0".ToCharArray(); }
  public static char[] GetInvalidPathChars() { return "|\0".ToCharArray(); }
}

// ================================================================ System.Environment
public static class DtxEnvironment {
  public static OperatingSystem OSVersion { get { return new OperatingSystem(PlatformID.Win32NT, new Version(10, 0, 19045, 0)); } }
  public static string MachineName { get { return "DESKTOP-PC"; } }
  public static string UserName { get { return "user"; } }
  public static string UserDomainName { get { return "DESKTOP-PC"; } }
  public static bool Is64BitOperatingSystem { get { return true; } }
  public static bool Is64BitProcess { get { return true; } }
  public static bool UserInteractive { get { return true; } }
  public static bool HasShutdownStarted { get { return false; } }
  public static int ProcessorCount { get { return 8; } }
  public static int TickCount { get { return 5400000 + Environment.TickCount % 1000000; } }
  public static long TickCount64 { get { return TickCount; } }
  public static int ExitCode { get; set; }
  public static int ProcessId { get { return Environment.ProcessId; } }
  public static int CurrentManagedThreadId { get { return Environment.CurrentManagedThreadId; } }
  public static string NewLine { get { return "\r\n"; } }
  public static string SystemDirectory { get { return @"C:\Windows\System32"; } }
  public static string CurrentDirectory { get { return Dtx.Cwd; } set { DtxDirectory.SetCurrentDirectory(value); } }
  public static string CommandLine { get { return @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -ExecutionPolicy Bypass -File " + Dtx.Shown(Dtx.Script); } }
  public static string StackTrace { get { return ""; } }
  public static Version Version { get { return new Version(4, 0, 30319, 42000); } }
  public static long WorkingSet { get { return 90000000; } }
  public static string[] GetCommandLineArgs() { return CommandLine.Split(' '); }
  public static string[] GetLogicalDrives() { return new[] { "C:\\" }; }
  public static string GetEnvironmentVariable(string n) { return Dtx.Env.TryGetValue(n ?? "", out var v) ? v : null; }
  public static string GetEnvironmentVariable(string n, EnvironmentVariableTarget t) { return GetEnvironmentVariable(n); }
  public static System.Collections.IDictionary GetEnvironmentVariables() { return new System.Collections.Hashtable(Dtx.Env, StringComparer.OrdinalIgnoreCase); }
  public static void SetEnvironmentVariable(string n, string v) { Dtx.Env[n] = v ?? ""; Environment.SetEnvironmentVariable(n.ToUpperInvariant(), v); }
  public static void SetEnvironmentVariable(string n, string v, EnvironmentVariableTarget t) { SetEnvironmentVariable(n, v); if (t != EnvironmentVariableTarget.Process) Dtx.Rec("Environment.SetEnvironmentVariable", n, v, t); }
  public static string ExpandEnvironmentVariables(string s) { return Dtx.Expand(s); }
  public static void Exit(int c) { Environment.Exit(0); }
  public static void FailFast(string s) { Environment.Exit(0); }
  public static string GetFolderPath(Environment.SpecialFolder f) {
    const string u = @"C:\Users\user", sm = @"\Microsoft\Windows\Start Menu";
    switch (f) {
      case Environment.SpecialFolder.ApplicationData: return u + @"\AppData\Roaming";
      case Environment.SpecialFolder.LocalApplicationData: return u + @"\AppData\Local";
      case Environment.SpecialFolder.CommonApplicationData: return @"C:\ProgramData";
      case Environment.SpecialFolder.Startup: return u + @"\AppData\Roaming" + sm + @"\Programs\Startup";
      case Environment.SpecialFolder.CommonStartup: return @"C:\ProgramData" + sm + @"\Programs\Startup";
      case Environment.SpecialFolder.StartMenu: return u + @"\AppData\Roaming" + sm;
      case Environment.SpecialFolder.Desktop: case Environment.SpecialFolder.DesktopDirectory: return u + @"\Desktop";
      case Environment.SpecialFolder.MyDocuments: return u + @"\Documents";
      case Environment.SpecialFolder.UserProfile: return u;
      case Environment.SpecialFolder.Windows: return @"C:\Windows";
      case Environment.SpecialFolder.System: return @"C:\Windows\System32";
      case Environment.SpecialFolder.SystemX86: return @"C:\Windows\SysWOW64";
      case Environment.SpecialFolder.ProgramFiles: return @"C:\Program Files";
      case Environment.SpecialFolder.ProgramFilesX86: return @"C:\Program Files (x86)";
      default: return u + "\\" + f; } }
  public static string GetFolderPath(Environment.SpecialFolder f, Environment.SpecialFolderOption o) { return GetFolderPath(f); }
}

// ================================================================ the network: nothing leaves, "200, empty"
public static class DtxNet {
  public static byte[] Answer(string url) { return Encoding.UTF8.GetBytes(Dtx.Ask("webbody", url)); }
  public static byte[] Ask(string how, string url, string method, byte[] body, string more = "") {
    WinMockBridge.Call("ps", "http", new object[] { how, url ?? "", method ?? "GET", body ?? new byte[0], more }); return Answer(url); } }
public class DtxResponse : System.Net.WebResponse {
  readonly byte[] b; readonly Uri u; readonly System.Net.WebHeaderCollection h = new System.Net.WebHeaderCollection();
  public DtxResponse(Uri u, byte[] b) { this.u = u; this.b = b; h["Content-Type"] = "text/html"; }
  public override Stream GetResponseStream() { return new MemoryStream(b); }
  public override Uri ResponseUri { get { return u; } }
  public override long ContentLength { get { return b.Length; } set { } }
  public override string ContentType { get { return "text/html"; } set { } }
  public override System.Net.WebHeaderCollection Headers { get { return h; } }
  public System.Net.HttpStatusCode StatusCode { get { return System.Net.HttpStatusCode.OK; } }
  public string StatusDescription { get { return "OK"; } } public string CharacterSet { get { return "utf-8"; } } public string Server { get { return "nginx"; } }
  public string ContentEncoding { get { return ""; } } public System.Net.CookieCollection Cookies { get; } = new System.Net.CookieCollection();
  public string GetResponseHeader(string n) { return h[n] ?? ""; }
  public override void Close() { } }
public class DtxBody : MemoryStream { protected override void Dispose(bool d) { } public override void Close() { } }
public class DtxRequest : System.Net.WebRequest {
  readonly Uri u; readonly DtxBody body = new DtxBody();
  public DtxRequest(Uri u) { this.u = u; }
  public static new DtxRequest Create(string s) { return new DtxRequest(new Uri(s)); }
  public static new DtxRequest Create(Uri s) { return new DtxRequest(s); }
  public static new DtxRequest CreateHttp(string s) { return Create(s); }
  public static System.Net.IWebProxy GetSystemWebProxy2() { return null; }
  public override Uri RequestUri { get { return u; } }
  public override string Method { get; set; } = "GET";
  public override System.Net.WebHeaderCollection Headers { get; set; } = new System.Net.WebHeaderCollection();
  public override string ContentType { get; set; }
  public override long ContentLength { get; set; }
  public override int Timeout { get; set; } = 100000;
  public override bool UseDefaultCredentials { get; set; }
  public override bool PreAuthenticate { get; set; }
  public override System.Net.ICredentials Credentials { get; set; }
  public override System.Net.IWebProxy Proxy { get; set; }
  public override System.Net.Cache.RequestCachePolicy CachePolicy { get; set; }
  public override string ConnectionGroupName { get; set; }
  public string UserAgent { get; set; } public string Accept { get; set; } public string Referer { get; set; } public string Host { get; set; } public string Expect { get; set; }
  public bool KeepAlive { get; set; } public bool AllowAutoRedirect { get; set; } public int MaximumAutomaticRedirections { get; set; } public int ReadWriteTimeout { get; set; }
  public bool AllowWriteStreamBuffering { get; set; } public bool SendChunked { get; set; } public bool UseBinary { get; set; } public bool UsePassive { get; set; } public bool EnableSsl { get; set; }
  public object CookieContainer { get; set; } public object AutomaticDecompression { get; set; } public object ServerCertificateValidationCallback { get; set; } public object ProtocolVersion { get; set; } public object ServicePoint { get; set; }
  public override Stream GetRequestStream() { return body; }
  public override System.Net.WebResponse GetResponse() { var ua = UserAgent ?? Headers["User-Agent"]; return new DtxResponse(u, DtxNet.Ask("WebRequest", u.ToString(), Method, body.ToArray(), ua == null ? "" : "User-Agent: " + ua)); }
  public override IAsyncResult BeginGetResponse(AsyncCallback c, object s) { var t = System.Threading.Tasks.Task.FromResult(GetResponse()); c?.Invoke(t); return t; }
  public override System.Net.WebResponse EndGetResponse(IAsyncResult r) { return ((System.Threading.Tasks.Task<System.Net.WebResponse>)r).Result; }
  public override System.Threading.Tasks.Task<System.Net.WebResponse> GetResponseAsync() { return System.Threading.Tasks.Task.FromResult(GetResponse()); }
  public override System.Threading.Tasks.Task<Stream> GetRequestStreamAsync() { return System.Threading.Tasks.Task.FromResult(GetRequestStream()); }
  public override void Abort() { }
  public void AddRange(long a) { } public void AddRange(long a, long b) { }
}
public class DtxWebClient {
  public System.Net.WebHeaderCollection Headers { get; set; } = new System.Net.WebHeaderCollection();
  public System.Collections.Specialized.NameValueCollection QueryString { get; set; } = new System.Collections.Specialized.NameValueCollection();
  public object Proxy { get; set; } = new System.Net.WebProxy(); public object Credentials { get; set; } public bool UseDefaultCredentials { get; set; } public Encoding Encoding { get; set; } = Encoding.UTF8;
  public string BaseAddress { get; set; } = ""; public object CachePolicy { get; set; } public bool IsBusy { get { return false; } } public System.Net.WebHeaderCollection ResponseHeaders { get; } = new System.Net.WebHeaderCollection();
  byte[] Go(string how, object u, byte[] body = null, string method = null, string more = "") { return DtxNet.Ask("WebClient." + how, (BaseAddress ?? "") + u, method ?? (body == null ? "GET" : "POST"), body, more); }
  public string DownloadString(object u) { return Encoding.GetString(Go("DownloadString", u)); }
  public byte[] DownloadData(object u) { return Go("DownloadData", u); }
  public void DownloadFile(object u, string p) { var b = Go("DownloadFile", u, null, null, p); File.WriteAllBytes(Dtx.ForWrite(p), b); }
  public Stream OpenRead(object u) { return new MemoryStream(Go("OpenRead", u)); }
  public Stream OpenWrite(object u) { Go("OpenWrite", u); return new DtxBody(); }
  public string UploadString(object u, string s) { return UploadString(u, "POST", s); }
  public string UploadString(object u, string m, string s) { return Encoding.GetString(Go("UploadString", u, Encoding.GetBytes(s ?? ""), m)); }
  public byte[] UploadData(object u, byte[] b) { return Go("UploadData", u, b); }
  public byte[] UploadData(object u, string m, byte[] b) { return Go("UploadData", u, b, m); }
  public byte[] UploadFile(object u, string p) { return UploadFile(u, "POST", p); }
  public byte[] UploadFile(object u, string m, string p) { byte[] b; try { b = File.ReadAllBytes(Dtx.ForRead(p)); } catch { b = new byte[0]; } return Go("UploadFile", u, b, m, p); }
  public byte[] UploadValues(object u, System.Collections.Specialized.NameValueCollection v) { return UploadValues(u, "POST", v); }
  public byte[] UploadValues(object u, string m, System.Collections.Specialized.NameValueCollection v) { return Go("UploadValues", u, Encoding.UTF8.GetBytes(string.Join("&", v.AllKeys.Select(k => k + "=" + v[k]))), m); }
  public System.Threading.Tasks.Task<string> DownloadStringTaskAsync(object u) { return System.Threading.Tasks.Task.FromResult(DownloadString(u)); }
  public System.Threading.Tasks.Task<byte[]> DownloadDataTaskAsync(object u) { return System.Threading.Tasks.Task.FromResult(DownloadData(u)); }
  public System.Threading.Tasks.Task DownloadFileTaskAsync(object u, string p) { DownloadFile(u, p); return System.Threading.Tasks.Task.CompletedTask; }
  public void DownloadFileAsync(object u, string p) { DownloadFile(u, p); }
  public void DownloadStringAsync(object u) { DownloadString(u); }
  public void Dispose() { } public void CancelAsync() { }
}
public class DtxHandler : System.Net.Http.HttpMessageHandler {
  protected override System.Threading.Tasks.Task<System.Net.Http.HttpResponseMessage> SendAsync(System.Net.Http.HttpRequestMessage q, System.Threading.CancellationToken t) {
    var body = q.Content == null ? new byte[0] : q.Content.ReadAsByteArrayAsync().Result;
    var b = DtxNet.Ask("HttpClient", q.RequestUri.ToString(), q.Method.ToString(), body);
    return System.Threading.Tasks.Task.FromResult(new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new System.Net.Http.ByteArrayContent(b), RequestMessage = q }); } }
public class DtxHttpClient : System.Net.Http.HttpClient { public DtxHttpClient() : base(new DtxHandler()) { } public DtxHttpClient(object h) : base(new DtxHandler()) { } public DtxHttpClient(object h, bool d) : base(new DtxHandler()) { } }
public static class DtxDns {
  static System.Net.IPAddress[] Ip(string h) { Dtx.Rec("Dns.Resolve", h); return new[] { System.Net.IPAddress.TryParse(h, out var i) ? i : System.Net.IPAddress.Parse("198.51.100.7") }; }
  public static System.Net.IPAddress[] GetHostAddresses(string h) { return Ip(h); }
  public static System.Net.IPHostEntry GetHostEntry(string h) { return new System.Net.IPHostEntry { HostName = h, AddressList = Ip(h), Aliases = new string[0] }; }
  public static System.Net.IPHostEntry GetHostByName(string h) { return GetHostEntry(h); }
  public static System.Net.IPHostEntry Resolve(string h) { return GetHostEntry(h); }
  public static string GetHostName() { return "DESKTOP-PC"; } }
public class DtxWire : Stream {                       // the other end closes without a word
  readonly string to; public DtxWire(string to) { this.to = to; }
  public override bool CanRead { get { return true; } } public override bool CanWrite { get { return true; } } public override bool CanSeek { get { return false; } } public bool DataAvailable { get { return false; } }
  public override long Length { get { return 0; } } public override long Position { get; set; } public override void Flush() { } public override void SetLength(long v) { } public override long Seek(long o, SeekOrigin s) { return 0; }
  public override int Read(byte[] b, int o, int n) { return 0; }
  public override void Write(byte[] b, int o, int n) { WinMockBridge.Call("ps", "sent", new object[] { to, b.Skip(o).Take(n).ToArray() }); } }
public class DtxTcp {
  string to = ""; int asked;
  public DtxTcp() { } public DtxTcp(string h, int p) { Connect(h, p); } public DtxTcp(object a) { }
  public DtxTcp(object a, object b, object c) { }
  public void Connect(object h, int p) { to = h + ":" + p; WinMockBridge.Call("ps", "connect", new object[] { to }); }
  public System.Threading.Tasks.Task ConnectAsync(object h, int p) { Connect(h, p); return System.Threading.Tasks.Task.CompletedTask; }
  public IAsyncResult BeginConnect(object h, int p, object c, object s) { return ConnectAsync(h, p); }
  public void EndConnect(object r) { }
  public bool Connected { get { return to != "" && ++asked < 20; } } public int Available { get { return 0; } } public DtxTcp Client { get { return this; } } public bool NoDelay { get; set; }
  public int ReceiveTimeout { get; set; } public int SendTimeout { get; set; } public int ReceiveBufferSize { get; set; } = 8192; public int SendBufferSize { get; set; } = 8192; public object RemoteEndPoint { get { return to; } }
  public DtxWire GetStream() { return new DtxWire(to); } public bool Poll(int a, object b) { return false; }
  public int Send(byte[] b) { GetStream().Write(b, 0, b.Length); return b.Length; } public int Send(byte[] b, int n) { GetStream().Write(b, 0, n); return n; }
  public int Send(byte[] b, int n, string h, int p) { Connect(h, p); return Send(b, n); }
  public int Receive(byte[] b) { return 0; } public void Shutdown(object a) { } public void Close() { to = ""; } public void Dispose() { to = ""; } }
public class DtxSsl : DtxWire { public DtxSsl(Stream s) : base("TLS") { } public DtxSsl(Stream s, bool b) : base("TLS") { } public DtxSsl(Stream s, bool b, object c) : base("TLS") { } public DtxSsl(Stream s, bool b, object c, object d) : base("TLS") { }
  public void AuthenticateAsClient(string h) { Dtx.Rec("SslStream.AuthenticateAsClient", h); } public void AuthenticateAsClient(string h, object a, object b, object c) { AuthenticateAsClient(h); } public bool IsAuthenticated { get { return true; } } public bool IsEncrypted { get { return true; } } }
public class DtxPing { public object Send(string h) { Dtx.Rec("Test-Connection", h); return new { Status = System.Net.NetworkInformation.IPStatus.Success, RoundtripTime = 12L, Address = h }; } public object Send(string h, int t) { return Send(h); } public void Dispose() { } }

// ================================================================ System.Diagnostics.Process
public class DtxProcess {
  public System.Diagnostics.ProcessStartInfo StartInfo { get; set; } = new System.Diagnostics.ProcessStartInfo();
  public int Id { get; set; } = 4242; public int ExitCode { get { return 0; } } public bool HasExited { get { return true; } } public string ProcessName { get; set; } = ""; public string Name { get { return ProcessName; } }
  public IntPtr MainWindowHandle { get { return new IntPtr(0x10010); } } public IntPtr Handle { get { return new IntPtr(0x44); } } public string MainWindowTitle { get { return ""; } } public bool EnableRaisingEvents { get; set; }
  public object MainModule { get { return new { FileName = Path }; } } public string Path { get; set; } = ""; public int SessionId { get { return 1; } } public DateTime StartTime { get { return DateTime.Now.AddHours(-1); } }
  public StreamReader StandardOutput { get; private set; } = StreamReader.Null; public StreamReader StandardError { get { return StreamReader.Null; } } public StreamWriter StandardInput { get; private set; } = StreamWriter.Null;
  public bool Start() { var args = StartInfo.Arguments; if (StartInfo.ArgumentList.Count > 0) args = string.Join(" ", StartInfo.ArgumentList);
    Dtx.Rec("Start-Process", StartInfo.FileName, args, StartInfo.CreateNoWindow || StartInfo.WindowStyle == System.Diagnostics.ProcessWindowStyle.Hidden ? "Hidden" : "", StartInfo.Verb);
    ProcessName = DtxPath.GetFileNameWithoutExtension(StartInfo.FileName);
    StandardOutput = new StreamReader(new MemoryStream(Encoding.UTF8.GetBytes(Dtx.Ask("output", (StartInfo.FileName + " " + args).Trim()))));
    StandardInput = new StreamWriter(new DtxWire(StartInfo.FileName + " (stdin)")) { AutoFlush = true }; return true; }
  public static DtxProcess Start(System.Diagnostics.ProcessStartInfo i) { var p = new DtxProcess { StartInfo = i }; p.Start(); return p; }
  public static DtxProcess Start(string f) { return Start(f, ""); }
  public static DtxProcess Start(string f, string a) { return Start(new System.Diagnostics.ProcessStartInfo(f, a)); }
  public void WaitForExit() { } public bool WaitForExit(int ms) { return true; } public void Close() { } public void Dispose() { } public void Refresh() { } public bool WaitForInputIdle() { return true; } public bool WaitForInputIdle(int n) { return true; } public bool CloseMainWindow() { return true; }
  public void BeginOutputReadLine() { } public void BeginErrorReadLine() { }
  public void Kill() { Dtx.Rec("Stop-Process", ProcessName); }
  public static readonly DtxProcess[] All = new[] { ("System", 4, ""), ("lsass", 712, @"C:\Windows\System32\lsass.exe"), ("winlogon", 640, @"C:\Windows\System32\winlogon.exe"), ("svchost", 904, @"C:\Windows\System32\svchost.exe"),
    ("explorer", 4312, @"C:\Windows\explorer.exe"), ("chrome", 7120, @"C:\Program Files\Google\Chrome\Application\chrome.exe"), ("OUTLOOK", 6204, @"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE"),
    ("powershell", Environment.ProcessId, @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe") }.Select(x => new DtxProcess { ProcessName = x.Item1, Id = x.Item2, Path = x.Item3 }).ToArray();
  public static DtxProcess[] GetProcesses() { return All; }
  public static DtxProcess[] GetProcessesByName(string n) { return All.Where(p => p.ProcessName.Equals(n, StringComparison.OrdinalIgnoreCase)).ToArray(); }
  public static DtxProcess GetProcessById(int i) { return All.FirstOrDefault(p => p.Id == i) ?? All[4]; }
  public static DtxProcess GetCurrentProcess() { return All[7]; }
}

// ================================================================ Microsoft.Win32
public class DtxKey {
  readonly string k; public DtxKey(string k) { this.k = k; }
  public string Name { get { return k.Replace("HKCU", "HKEY_CURRENT_USER").Replace("HKLM", "HKEY_LOCAL_MACHINE").Replace("HKCR", "HKEY_CLASSES_ROOT"); } }
  public string PSPath { get { return "Registry::" + Name; } } public string PSChildName { get { return k.Split('\\').Last(); } } public string[] Property { get { return Dtx.Values(k); } }
  public int SubKeyCount { get { return Dtx.SubKeys(k).Length; } } public int ValueCount { get { return Property.Length; } }
  public DtxKey OpenSubKey(string n) { return Dtx.HasKey(k + "\\" + n) ? new DtxKey(k + "\\" + n) : null; }
  public DtxKey OpenSubKey(string n, object w) { return OpenSubKey(n) ?? (Equals(Dtx.Bare(w), true) ? CreateSubKey(n) : null); }
  public DtxKey OpenSubKey(string n, object w, object r) { return OpenSubKey(n); }
  public DtxKey CreateSubKey(string n) { Dtx.Rec("New-Item", k + "\\" + n); Dtx.AddKey(k + "\\" + n); return new DtxKey(k + "\\" + n); }
  public DtxKey CreateSubKey(string n, object w) { return CreateSubKey(n); }
  public object GetValue(string n) { return GetValue(n, null); }
  public object GetValue(string n, object d) { var v = Dtx.GetReg(k, n); Dtx.Rec("Get-ItemProperty", k, n, v ?? "not there"); return v ?? d; }
  public void SetValue(string n, object v) { Dtx.SetReg(k, n, v); } public void SetValue(string n, object v, object t) { Dtx.SetReg(k, n, v); }
  public string[] GetValueNames() { return Dtx.Values(k); } public string[] GetSubKeyNames() { return Dtx.SubKeys(k); }
  public void DeleteValue(string n) { Dtx.Rec("Remove-ItemProperty", k, n); Dtx.DropValue(k, n); } public void DeleteValue(string n, bool t) { DeleteValue(n); }
  public void DeleteSubKey(string n) { Dtx.Rec("Remove-Item", k + "\\" + n); Dtx.DropKey(k + "\\" + n); } public void DeleteSubKey(string n, bool t) { DeleteSubKey(n); } public void DeleteSubKeyTree(string n) { DeleteSubKey(n); } public void DeleteSubKeyTree(string n, bool t) { DeleteSubKey(n); }
  public void Close() { } public void Dispose() { } public void Flush() { } public void SetAccessControl(object a) { Dtx.Rec("Set-Acl", k); } public override string ToString() { return Name; }
  public static DtxKey OpenBaseKey(object h, object v) { return new DtxKey(Dtx.Key(Regex.Replace(h.ToString(), "(?<=[a-z])(?=[A-Z])", "_").ToUpperInvariant().Insert(0, "HKEY_"))); }
  public static DtxKey OpenRemoteBaseKey(object h, string m) { return OpenBaseKey(h, null); } }
public static class DtxRegistry {
  public static readonly DtxKey CurrentUser = new DtxKey("HKCU"), LocalMachine = new DtxKey("HKLM"), ClassesRoot = new DtxKey("HKCR"), Users = new DtxKey("HKU"), CurrentConfig = new DtxKey("HKCC");
  public static object GetValue(string k, string n, object d) { return new DtxKey(Dtx.Key(k)).GetValue(n, d); }
  public static void SetValue(string k, string n, object v) { Dtx.SetReg(k, n, v); } public static void SetValue(string k, string n, object v, object t) { Dtx.SetReg(k, n, v); } }

// ================================================================ who runs it: the user, as administrator (what comes after the check is seen)
public class DtxIdentity { public string Name { get { return @"DESKTOP-PC\user"; } } public object User { get { return new { Value = "S-1-5-21-1004336348-1177238915-682003330-1001" }; } } public object Owner { get { return User; } } public object[] Groups { get { return new object[] { "S-1-5-32-544" }; } }
  public bool IsSystem { get { return false; } } public bool IsAuthenticated { get { return true; } } public IntPtr Token { get { return new IntPtr(0x3e8); } } public string AuthenticationType { get { return "NTLM"; } } public static DtxIdentity GetCurrent() { return new DtxIdentity(); } public static DtxIdentity GetCurrent(object a) { return new DtxIdentity(); } }
public class DtxPrincipal { public DtxPrincipal(DtxIdentity i) { Identity = i; } public DtxIdentity Identity { get; } public bool IsInRole(object r) { Dtx.Rec("WindowsPrincipal.IsInRole", r, "yes"); return true; } }
public static class DtxDpapi {
  public static byte[] Unprotect(byte[] d, byte[] e, object s) { Dtx.Rec("ProtectedData.Unprotect", d == null ? "" : d.Length + " bytes, given back as they came: only the victim's Windows can open them"); return d ?? new byte[0]; }
  public static byte[] Protect(byte[] d, byte[] e, object s) { return d ?? new byte[0]; } }

// ================================================================ .NET code loaded from memory: kept, not run
public class DtxMethod { readonly string n; public DtxMethod(string n) { this.n = n; } public string Name { get { return n.Split('.').Last(); } } public object[] GetParameters() { return new object[0]; } public bool IsStatic { get { return true; } }
  public object Invoke(object o, object[] a) { return Dtx.Invoke(n, a); } public object Invoke(object o, object f, object b, object[] a, object c) { return Dtx.Invoke(n, a); }
  public void SetValue(object o, object v) { Dtx.Rec("Reflection.SetValue", n, v); } public void SetValue(object o, object v, object i) { SetValue(o, v); } public object GetValue(object o) { return new DtxMethod(n); } public object GetValue(object o, object i) { return GetValue(o); }
  public object CreateDelegate(object t) { return null; } public object MethodHandle { get { return new { Value = IntPtr.Zero }; } } public override string ToString() { return n; } }
public class DtxType { readonly string n; readonly string[] ms; public DtxType(string n, string[] ms) { this.n = n; this.ms = ms; } public string Name { get { return n.Split('.').Last(); } } public string FullName { get { return n; } } public DtxAssembly Assembly { get { return new DtxAssembly("mscorlib"); } }
  public DtxMethod GetMethod(string m) { return new DtxMethod(n + "." + m); } public DtxMethod GetMethod(string m, object a) { return GetMethod(m); } public DtxMethod GetMethod(string m, object a, object b, object c, object d) { return GetMethod(m); }
  public DtxMethod[] GetMethods() { return ms.Select(m => new DtxMethod(n + "." + m)).ToArray(); } public DtxMethod[] GetMethods(object f) { return GetMethods(); }
  public DtxMethod GetField(string m) { Dtx.Rec("Reflection.GetField", n + "." + m); return new DtxMethod(n + "." + m); } public DtxMethod GetField(string m, object f) { return GetField(m); } public DtxMethod[] GetFields(object f) { return new DtxMethod[0]; } public DtxMethod[] GetFields() { return new DtxMethod[0]; }
  public DtxMethod GetProperty(string m) { return new DtxMethod(n + "." + m); } public DtxMethod GetProperty(string m, object f) { return GetProperty(m); } public DtxMethod GetConstructor(object a) { return new DtxMethod(n + ".ctor"); }
  public object InvokeMember(string m, object f, object b, object t, object[] a) { return Dtx.Invoke(n + "." + m, a); } public override string ToString() { return n; } }
public class DtxAssembly {
  readonly string name; readonly List<(string, string[])> types = new List<(string, string[])>(); string entry = "";
  public DtxAssembly(string n) { name = n; }
  public DtxAssembly(string n, byte[] b) { name = n;
    try { using (var pe = new System.Reflection.PortableExecutable.PEReader(new MemoryStream(b))) { var r = System.Reflection.Metadata.PEReaderExtensions.GetMetadataReader(pe);
      name = r.GetString(r.GetAssemblyDefinition().Name); var token = pe.PEHeaders.CorHeader.EntryPointTokenOrRelativeVirtualAddress;
      foreach (var h in r.TypeDefinitions.Take(400)) { var t = r.GetTypeDefinition(h); var ns = r.GetString(t.Namespace); var full = (ns == "" ? "" : ns + ".") + r.GetString(t.Name); if (full.StartsWith("<")) continue;
        var ms = new List<string>(); foreach (var mh in t.GetMethods()) { var mn = r.GetString(r.GetMethodDefinition(mh).Name); if (System.Reflection.Metadata.Ecma335.MetadataTokens.GetToken(mh) == token) entry = full + "." + mn; if (!mn.StartsWith(".") && !mn.StartsWith("<")) ms.Add(mn); }
        types.Add((full, ms.Distinct().ToArray())); } }
      Emit(); } catch { } }
  // [Name.Space.Class]::Method(…) after the load: the same names, that only record
  void Emit() {
    var acc = typeof(System.Management.Automation.PSObject).Assembly.GetType("System.Management.Automation.TypeAccelerators"); var add = acc.GetMethod("Add");
    var mod = System.Reflection.Emit.AssemblyBuilder.DefineDynamicAssembly(new System.Reflection.AssemblyName("Dtx" + Guid.NewGuid().ToString("N")), System.Reflection.Emit.AssemblyBuilderAccess.Run).DefineDynamicModule("m");
    foreach (var (full, ms) in types.Take(100)) { try {
      var tb = mod.DefineType(full, System.Reflection.TypeAttributes.Public); tb.DefineDefaultConstructor(System.Reflection.MethodAttributes.Public);
      foreach (var m in ms.Take(60)) { var mb = tb.DefineMethod(m, System.Reflection.MethodAttributes.Public | System.Reflection.MethodAttributes.Static, typeof(object), new[] { typeof(object[]) });
        mb.DefineParameter(1, System.Reflection.ParameterAttributes.None, "a").SetCustomAttribute(new System.Reflection.Emit.CustomAttributeBuilder(typeof(ParamArrayAttribute).GetConstructor(Type.EmptyTypes), new object[0]));
        var il = mb.GetILGenerator(); il.Emit(System.Reflection.Emit.OpCodes.Ldstr, full + "." + m); il.Emit(System.Reflection.Emit.OpCodes.Ldarg_0); il.Emit(System.Reflection.Emit.OpCodes.Call, typeof(Dtx).GetMethod("Invoke")); il.Emit(System.Reflection.Emit.OpCodes.Ret); }
      add.Invoke(null, new object[] { full, tb.CreateType() }); } catch { } } }
  public string FullName { get { return name + ", Version=1.0.0.0, Culture=neutral, PublicKeyToken=null"; } } public string Location { get { return ""; } } public bool GlobalAssemblyCache { get { return name == "mscorlib" || name.StartsWith("System"); } } public string ImageRuntimeVersion { get { return "v4.0.30319"; } }
  public DtxMethod EntryPoint { get { return new DtxMethod(entry == "" ? name + ".Main" : entry); } } public object GetName() { return new { Name = name, Version = new Version(1, 0) }; }
  public DtxType GetType(string t) { return new DtxType(t, types.Where(x => x.Item1 == t).Select(x => x.Item2).FirstOrDefault() ?? new string[0]); } public DtxType GetType(string t, bool a) { return GetType(t); } public DtxType GetType(string t, bool a, bool b) { return GetType(t); }
  public DtxType[] GetTypes() { return types.Count == 0 ? new[] { new DtxType(name + ".Program", new[] { "Main" }) } : types.Select(x => new DtxType(x.Item1, x.Item2)).ToArray(); } public DtxType[] GetExportedTypes() { return GetTypes(); }
  public object CreateInstance(string t) { return new DtxCom(t); } public string[] GetManifestResourceNames() { return new string[0]; } public Stream GetManifestResourceStream(string n) { return new MemoryStream(); }
  static DtxAssembly Bytes(byte[] b) { WinMockBridge.Call("ps", "assembly", new object[] { b ?? new byte[0] }); return new DtxAssembly("loaded", b ?? new byte[0]); }
  public static DtxAssembly Load(byte[] b) { return Bytes(b); } public static DtxAssembly Load(byte[] b, byte[] c) { return Bytes(b); }
  public static DtxAssembly Load(string n) { return new DtxAssembly(n.Split(',')[0]); } public static DtxAssembly LoadWithPartialName(string n) { return Load(n); }
  public static DtxAssembly LoadFile(string p) { Dtx.Rec("Assembly.LoadFile", p); byte[] b; try { b = File.ReadAllBytes(Dtx.ForRead(p)); } catch { b = new byte[0]; } return b.Length > 0 ? Bytes(b) : new DtxAssembly(DtxPath.GetFileNameWithoutExtension(p)); }
  public static DtxAssembly LoadFrom(string p) { return LoadFile(p); } public static DtxAssembly UnsafeLoadFrom(string p) { return LoadFile(p); } public static DtxAssembly ReflectionOnlyLoad(byte[] b) { return Bytes(b); }
  public static DtxAssembly GetExecutingAssembly() { return new DtxAssembly("powershell"); } public static DtxAssembly GetEntryAssembly() { return GetExecutingAssembly(); } public static DtxAssembly GetCallingAssembly() { return GetExecutingAssembly(); } public override string ToString() { return FullName; } }
public class DtxDomain { public static DtxDomain CurrentDomain { get { return new DtxDomain(); } } public string FriendlyName { get { return "powershell.exe"; } } public string BaseDirectory { get { return @"C:\Windows\System32\WindowsPowerShell\v1.0\"; } }
  public DtxAssembly Load(byte[] b) { return DtxAssembly.Load(b); } public DtxAssembly Load(string b) { return DtxAssembly.Load(b); } public DtxAssembly[] GetAssemblies() { return new[] { "mscorlib", "System", "System.Core", "System.Management.Automation" }.Select(n => new DtxAssembly(n)).ToArray(); } 
  public System.Reflection.Emit.AssemblyBuilder DefineDynamicAssembly(System.Reflection.AssemblyName n, object a) { return System.Reflection.Emit.AssemblyBuilder.DefineDynamicAssembly(n, System.Reflection.Emit.AssemblyBuilderAccess.Run); } }
public static class DtxActivator { public static object CreateInstance(object t) { return CreateInstance(t, new object[0]); }
  public static object CreateInstance(object t, params object[] a) { t = Dtx.Bare(t); return t is Type r ? Activator.CreateInstance(r, a) : new DtxCom(Convert.ToString(t)); } }

// ================================================================ runspaces: the script runs here, where it is recorded
public class DtxPowerShell {
  readonly List<string> scripts = new List<string>(); readonly List<object> args = new List<object>(); readonly System.Collections.Hashtable named = new System.Collections.Hashtable(); System.Collections.ObjectModel.Collection<System.Management.Automation.PSObject> got;
  public static DtxPowerShell Create() { return new DtxPowerShell(); } public static DtxPowerShell Create(object a) { return new DtxPowerShell(); }
  public object Runspace { get; set; } public object RunspacePool { get; set; } public object Streams { get { return new { Error = new object[0] }; } } public bool HadErrors { get { return false; } } public DtxPowerShell Commands { get { return this; } }
  public DtxPowerShell AddScript(string s) { scripts.Add(s); return this; } public DtxPowerShell AddScript(string s, bool b) { return AddScript(s); } public DtxPowerShell AddCommand(string s) { return AddScript(s); } public DtxPowerShell AddStatement() { return this; }
  public DtxPowerShell AddArgument(object a) { args.Add(a); return this; } public DtxPowerShell AddParameter(string n, object v) { named[n] = v; return this; } public DtxPowerShell AddParameter(string n) { named[n] = true; return this; } public DtxPowerShell AddParameters(System.Collections.IDictionary d) { foreach (var k in d.Keys) named[k] = d[k]; return this; }
  public System.Collections.ObjectModel.Collection<System.Management.Automation.PSObject> Invoke() { got = new System.Collections.ObjectModel.Collection<System.Management.Automation.PSObject>();
    foreach (var s in scripts) { Dtx.Rec("Invoke-Expression", s); foreach (var x in System.Management.Automation.ScriptBlock.Create("param($s,$a,$n) & ([ScriptBlock]::Create($s)) @a @n").Invoke(Dtx.Fix(s), args.ToArray(), named)) got.Add(x); } return got; }
  public object BeginInvoke() { Invoke(); return new { IsCompleted = true, AsyncWaitHandle = new System.Threading.ManualResetEvent(true) }; } public object BeginInvoke(object a, object b) { return BeginInvoke(); } public object EndInvoke(object r) { return got; } public void Stop() { } public void Dispose() { } }

// ================================================================ COM, WMI and the screen
public class DtxCom : System.Dynamic.DynamicObject {
  readonly string id; readonly Dictionary<string, object> v = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase); string arg = ""; readonly MemoryStream data = new MemoryStream();
  public DtxCom(string id) { this.id = id; } public DtxCom(string id, string arg) { this.id = id; this.arg = arg; }
  bool Is(string s) { return id.IndexOf(s, StringComparison.OrdinalIgnoreCase) >= 0; }
  static string S(object[] a, int i) { return a.Length > i ? Convert.ToString(Dtx.Bare(a[i])) : ""; }
  static byte[] B(object o) { o = Dtx.Bare(o); return o as byte[] ?? (o is string s ? Encoding.UTF8.GetBytes(s) : o is object[] l ? l.Select(x => Convert.ToByte(Dtx.Bare(x))).ToArray() : new byte[0]); }
  public override bool TrySetMember(System.Dynamic.SetMemberBinder b, object x) { v[b.Name] = Dtx.Bare(x); if (!Is("Stream")) Dtx.Rec(id + "." + b.Name, x); return true; }
  public override bool TryGetMember(System.Dynamic.GetMemberBinder b, out object r) { r = Get(b.Name); return true; }
  object Get(string n) {
    if (v.TryGetValue(n, out var x)) return x; var l = n.ToLowerInvariant();
    if (Is("HTTP") || Is("WinHttpRequest")) switch (l) { case "status": return 200; case "readystate": return 4; case "statustext": return "OK"; case "responsetext": return Encoding.UTF8.GetString(DtxNet.Answer(arg)); case "responsebody": return DtxNet.Answer(arg); case "responsestream": return new MemoryStream(DtxNet.Answer(arg)); }
    if (Is("ADODB.Stream")) switch (l) { case "size": return data.Length; case "position": return data.Position; case "read": return data.ToArray(); case "eos": return data.Position >= data.Length; }
    switch (l) { case "readall": return Dtx.Ask("output", arg); case "atendofstream": return true; case "exitcode": case "status": case "count": case "length": case "returnvalue": return 0; case "processid": return 4242; case "currentdirectory": return Dtx.Cwd; case "drives": return new object[0]; case "username": return "user"; case "computername": return "DESKTOP-PC"; case "userdomain": return "DESKTOP-PC"; }
    return new DtxCom(id + "." + n, arg); }
  public override bool TryInvokeMember(System.Dynamic.InvokeMemberBinder b, object[] a, out object r) { r = Do(b.Name, a ?? new object[0]); return true; }
  object Do(string n, object[] a) {
    var l = n.ToLowerInvariant();
    if (l == "tostring") return ToString();
    if (Is("ADODB.Stream")) switch (l) { case "open": case "close": case "flush": case "seteos": return null; case "write": case "writetext": { var x = B(a.Length > 0 ? a[0] : null); data.Write(x, 0, x.Length); return null; }
      case "read": return data.ToArray(); case "readtext": return Encoding.UTF8.GetString(data.ToArray()); case "loadfromfile": { var x = File.ReadAllBytes(Dtx.ForRead(S(a, 0))); data.SetLength(0); data.Write(x, 0, x.Length); data.Position = 0; return null; }
      case "savetofile": Dtx.Put(S(a, 0), data.ToArray(), false, "ADODB.Stream.SaveToFile"); return null; }
    if (Is("HTTP") || Is("WinHttpRequest")) switch (l) { case "open": v["method"] = S(a, 0); arg = S(a, 1); return null; case "send": DtxNet.Ask(id, arg, v.TryGetValue("method", out var m) ? S(new[] { m }, 0) : "GET", a.Length > 0 ? B(a[0]) : null); return null;
      case "setrequestheader": Dtx.Rec(id + ".setRequestHeader", a); return null; case "getresponseheader": case "getallresponseheaders": return ""; }
    if (Is("WScript.Shell")) switch (l) { case "expandenvironmentstrings": return Dtx.Expand(S(a, 0)); case "regread": { var p = S(a, 0); var i = p.LastIndexOf('\\'); return Dtx.GetReg(p.Substring(0, i), p.Substring(i + 1)); }
      case "regwrite": { var p = S(a, 0); var i = p.LastIndexOf('\\'); Dtx.SetReg(p.Substring(0, i), p.Substring(i + 1), a.Length > 1 ? a[1] : ""); return null; } case "createshortcut": Dtx.Rec(id + ".CreateShortcut", a); return new DtxCom("Shortcut", S(a, 0)); case "popup": Dtx.Rec(id + ".Popup", a); return 1;
      case "specialfolders": return Folder(S(a, 0)); case "exec": Dtx.Rec(id + ".Exec", a); return new DtxCom("Exec", S(a, 0)); case "run": Dtx.Rec(id + ".Run", a); return 0; case "environment": return new DtxCom("Environment"); case "sendkeys": case "appactivate": Dtx.Rec(id + "." + n, a); return true; }
    if (id == "Environment" && l == "item") return Dtx.Env.TryGetValue(S(a, 0), out var ev) ? ev : ""; if (id.EndsWith("SpecialFolders") && l == "item") return Folder(S(a, 0));
    if (id == "Shortcut" && l == "save") { Dtx.Put(arg, Encoding.UTF8.GetBytes(string.Join("\r\n", v.Select(x => x.Key + "=" + x.Value))), false, "Shortcut.Save"); return null; }
    if (Is("FileSystemObject")) switch (l) { case "getspecialfolder": return S(a, 0) == "2" ? Dtx.Env["TEMP"] : S(a, 0) == "1" ? @"C:\Windows\System32" : @"C:\Windows"; case "fileexists": return DtxFile.Exists(S(a, 0)); case "folderexists": return DtxDirectory.Exists(S(a, 0)); case "buildpath": return DtxPath.Combine(S(a, 0), S(a, 1));
      case "gettempname": return "rad" + Path.GetRandomFileName().Substring(0, 5) + ".tmp"; case "createtextfile": return new DtxWriter(S(a, 0)) { AutoFlush = true }; case "deletefile": DtxFile.Delete(S(a, 0)); return null; case "copyfile": DtxFile.Copy(S(a, 0), S(a, 1)); return null; case "movefile": DtxFile.Move(S(a, 0), S(a, 1)); return null;
      case "createfolder": DtxDirectory.CreateDirectory(S(a, 0)); return S(a, 0); case "opentextfile": return S(a, 1) == "2" || S(a, 1) == "8" ? (object)new DtxWriter(S(a, 0), S(a, 1) == "8") { AutoFlush = true } : new DtxReader(S(a, 0)); case "getfilename": return DtxPath.GetFileName(S(a, 0)); case "getparentfoldername": return DtxPath.GetDirectoryName(S(a, 0)); }
    Dtx.Rec(id + "." + n, a); if (l == "readall") return Dtx.Ask("output", arg); return l.StartsWith("is") || l.EndsWith("exists") ? (object)false : new DtxCom(id + "." + n, arg); }
  static string Folder(string n) { return n.ToLowerInvariant() switch { "startup" => DtxEnvironment.GetFolderPath(Environment.SpecialFolder.Startup), "desktop" => @"C:\Users\user\Desktop", "mydocuments" => @"C:\Users\user\Documents", "appdata" => Dtx.Env["APPDATA"], _ => @"C:\Users\user\" + n }; }
  public override string ToString() { return ""; } }
public class DtxAdsi : DtxCom { public DtxAdsi(string p) : base("ADSI", p) { Dtx.Rec("ADSI", p); } public DtxAdsi() : base("ADSI") { } public object[] FindAll() { return new object[0]; } public object FindOne() { return null; } }
public static class DtxInteraction { public static int Shell(string s, params object[] a) { Dtx.Rec("Interaction.Shell", s); return 4242; } public static int MsgBox(params object[] a) { Dtx.Rec("MessageBox.Show", a); return 1; } public static string InputBox(params object[] a) { Dtx.Rec("InputBox", a); return ""; }
  public static object CreateObject(string p, params object[] a) { Dtx.Rec("New-Object", "COM " + p); return new DtxCom(p); } public static object GetObject(string p, params object[] a) { return CreateObject(p); } public static string Environ(string n) { return DtxEnvironment.GetEnvironmentVariable(n); } public static void Beep() { } }
public class DtxWmiClass { readonly string n; public DtxWmiClass(string n) { this.n = Regex.Match(n, @"\w+$").Value; } public string Name { get { return n; } }
  public object Create(params object[] a) { Dtx.Rec(n + ".Create", a); return new { ReturnValue = 0, ProcessId = 4242 }; } public object CreateInstance() { return new DtxCom(n); } public object InvokeMethod(string m, params object[] a) { Dtx.Rec(n + "." + m, a); return new { ReturnValue = 0, ProcessId = 4242 }; } public object GetMethodParameters(string m) { return new DtxCom(n + "." + m); } }
public class DtxSearcher { public DtxSearcher() { } public DtxSearcher(string q) { Query = q; } public DtxSearcher(string s, string q) { Query = q; } public string Query { get; set; } = "";
  public object[] Get() { return System.Management.Automation.ScriptBlock.Create("param($q) Get-WmiObject -Query $q").Invoke(Query).Cast<object>().ToArray(); } public void Dispose() { } }
public struct DtxBounds { public int X, Y, Width, Height; public int Left { get { return X; } } public int Top { get { return Y; } } public int Right { get { return Width; } } public int Bottom { get { return Height; } } public System.Drawing.Size Size { get { return new System.Drawing.Size(Width, Height); } } public System.Drawing.Point Location { get { return new System.Drawing.Point(X, Y); } } }
public class DtxScreen { public DtxBounds Bounds { get { return new DtxBounds { Width = 1920, Height = 1080 }; } } public DtxBounds WorkingArea { get { return Bounds; } } public bool Primary { get { return true; } } public string DeviceName { get { return @"\\.\DISPLAY1"; } } public static DtxScreen PrimaryScreen { get { return new DtxScreen(); } } public static DtxScreen[] AllScreens { get { return new[] { new DtxScreen() }; } } }
public static class DtxSystemInformation { public static DtxBounds VirtualScreen { get { return new DtxScreen().Bounds; } } public static System.Drawing.Size PrimaryMonitorSize { get { return new System.Drawing.Size(1920, 1080); } } public static int MonitorCount { get { return 1; } } public static string UserName { get { return "user"; } } public static string ComputerName { get { return "DESKTOP-PC"; } } }
public static class DtxMessageBox { public static string Show(params object[] a) { Dtx.Rec("MessageBox.Show", a); return "OK"; } }
public static class DtxClipboard { public static string GetText() { Dtx.Rec("Get-Clipboard"); return ""; } public static void SetText(string s) { Dtx.Rec("Set-Clipboard", s); } public static bool ContainsText() { return false; } public static bool ContainsImage() { return false; } public static object GetImage() { return null; } public static void Clear() { } }
public static class DtxSendKeys { public static void SendWait(string s) { Dtx.Rec("SendKeys", s); } public static void Send(string s) { SendWait(s); } }
public static class DtxCursor { static int n; public static System.Drawing.Point Position { get { n += 137; return new System.Drawing.Point(300 + n % 900, 200 + n % 700); } set { } } }
public class DtxBitmap { public int Width { get; } public int Height { get; } public DtxBitmap(object a, object b) { Width = Convert.ToInt32(Dtx.Bare(a)); Height = Convert.ToInt32(Dtx.Bare(b)); } public DtxBitmap(object a) { Width = 64; Height = 64; } public System.Drawing.Size Size { get { return new System.Drawing.Size(Width, Height); } }
  public void Save(object p, params object[] f) { p = Dtx.Bare(p); if (p is Stream s) { Dtx.Rec("Bitmap.Save", "to memory"); s.Write(new byte[] { 0x89, 0x50, 0x4e, 0x47 }, 0, 4); } else Dtx.Put(Convert.ToString(p), new byte[] { 0x89, 0x50, 0x4e, 0x47 }, false, "Bitmap.Save"); } public System.Drawing.Color GetPixel(int x, int y) { return System.Drawing.Color.Black; } public void Dispose() { } }
public class DtxGraphics { public static DtxGraphics FromImage(object b) { return new DtxGraphics(); } public static DtxGraphics FromHwnd(object b) { return new DtxGraphics(); } public void CopyFromScreen(params object[] a) { Dtx.Rec("Graphics.CopyFromScreen", "the screen"); } public void DrawImage(params object[] a) { } public void Dispose() { } }
public static class DtxImageFormat { public static readonly string Png = "Png", Jpeg = "Jpeg", Bmp = "Bmp", Gif = "Gif"; }
'''

PRELUDE = r"""
# ---- the Windows of the script: drives, classes, registry, cmdlets of 5.1
$global:DtxHome = 'C:\Windows\System32\WindowsPowerShell\v1.0'
[Dtx]::Root = $Root
# [IO.File], [IO.Path] and [Environment] are never written before their stand-ins are in place: PowerShell remembers what a name was
$DtxRealTypes = @{ File = [Type]::GetType('System.IO.File'); Env = [Type]::GetType('System.Environment'); Dir = [Type]::GetType('System.IO.Directory') }
foreach ($e in $DtxRealTypes.Env::GetEnvironmentVariables().GetEnumerator()) { if ($e.Key -cmatch '^[A-Z_()0-9]+$' -and "$($e.Value)" -notmatch '^/') { [Dtx]::Env[$e.Key] = $e.Value } }
foreach ($kv in @{ 'PROGRAMFILES(X86)' = 'C:\Program Files (x86)'; COMMONPROGRAMFILES = 'C:\Program Files\Common Files'; HOMEPATH = '\Users\user'; NUMBER_OF_PROCESSORS = '8'; LOGONSERVER = '\\DESKTOP-PC'
    SESSIONNAME = 'Console'; PATHEXT = '.COM;.EXE;.BAT;.CMD;.VBS;.JS;.WSF;.MSC'; PSMODULEPATH = 'C:\Program Files\WindowsPowerShell\Modules'; PATH = 'C:\Windows\System32;C:\Windows' }.GetEnumerator()) {
  [Dtx]::Env[$kv.Key] = $kv.Value; if ($kv.Key -notin 'PATH', 'PSMODULEPATH') { $DtxRealTypes.Env::SetEnvironmentVariable($kv.Key, $kv.Value) } }
foreach ($d in 'Users\user\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup', 'Users\user\AppData\Local\Temp', 'Users\user\Desktop', 'Users\user\Documents', 'Users\user\Downloads',
               'Users\Public\Documents', 'ProgramData\Microsoft\Windows\Start Menu\Programs\Startup', 'Windows\System32\WindowsPowerShell\v1.0', 'Windows\Temp', 'Windows\SysWOW64', 'Windows\Tasks', 'Windows\Microsoft.NET\Framework\v4.0.30319',
               'Program Files\Common Files', 'Program Files (x86)') { [void]$DtxRealTypes.Dir::CreateDirectory([Dtx]::Root + '/C/' + $d.Replace('\', '/')) }
# the cmdlets of this PowerShell look at the case of the names: the usual folders have both
foreach ($p in ('', 'Users', 'users'), ('', 'Windows', 'windows'), ('', 'Windows', 'WINDOWS'), ('', 'ProgramData', 'programdata'), ('Windows/', 'System32', 'system32'), ('Windows/', 'Temp', 'temp'), ('Users/', 'Public', 'public'), ('Windows/', 'Microsoft.NET', 'microsoft.net')) {
  try { [void]$DtxRealTypes.File::CreateSymbolicLink([Dtx]::Root + '/C/' + $p[0] + $p[2], [Dtx]::Root + '/C/' + $p[0] + $p[1]) } catch { } }
[void](Microsoft.PowerShell.Management\New-PSDrive -Name C -PSProvider FileSystem -Root ([Dtx]::Root + '/C') -Scope Global)
$cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
foreach ($r in ($cv, 'ProductName', 'Windows 10 Pro'), ($cv, 'CurrentBuild', '19045'), ($cv, 'CurrentBuildNumber', '19045'), ($cv, 'DisplayVersion', '22H2'), ($cv, 'ReleaseId', '2009'), ($cv, 'EditionID', 'Professional'), ($cv, 'RegisteredOwner', 'user'),
               ('HKLM:\SOFTWARE\Microsoft\Cryptography', 'MachineGuid', '7d1f0c52-9a3b-4e0c-8f55-2b6a1c9e4d70'), ('HKLM:\HARDWARE\DESCRIPTION\System\BIOS', 'SystemManufacturer', 'Dell Inc.'), ('HKLM:\HARDWARE\DESCRIPTION\System\BIOS', 'SystemProductName', 'OptiPlex 7090'),
               ('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'EnableLUA', 1), ('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'ConsentPromptBehaviorAdmin', 5), ('HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full', 'Release', 528372),
               ('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'OneDrive', '"C:\Users\user\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background'), ('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'SecurityHealth', 'C:\Windows\System32\SecurityHealthSystray.exe'),
               ('HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings', 'ProxyEnable', 0), ('HKLM:\SOFTWARE\Microsoft\PowerShell\3\PowerShellEngine', 'PowerShellVersion', '5.1.19041.3803')) { [Dtx]::SetReg($r[0], $r[1], $r[2], $false) }
foreach ($n in 'MaximumDriveCount', 'MaximumAliasCount', 'MaximumErrorCount', 'MaximumFunctionCount', 'MaximumVariableCount') { Set-Variable $n 4096 -Scope Global }
try { $PSVersionTable.PSVersion = [version]'5.1.19041.3803'; $PSVersionTable.PSEdition = 'Desktop'; $PSVersionTable.OS = $null; $PSVersionTable.Platform = $null; foreach ($k in 'OS', 'Platform', 'GitCommitId') { $PSVersionTable.Remove($k) }
  $PSVersionTable.CLRVersion = [version]'4.0.30319.42000'; $PSVersionTable.BuildVersion = [version]'10.0.19041.3803' } catch { }

$acc = [psobject].Assembly.GetType('System.Management.Automation.TypeAccelerators')
[void]$acc::Get                                         # its list is made now: made later, a name that is also its own would be there twice
foreach ($kv in @{ 'IO.File' = [DtxFile]; 'IO.Directory' = [DtxDirectory]; 'IO.Path' = [DtxPath]; 'IO.FileStream' = [DtxStream]; 'IO.StreamWriter' = [DtxWriter]; 'IO.StreamReader' = [DtxReader]; 'Environment' = [DtxEnvironment]
    'Net.WebClient' = [DtxWebClient]; 'Net.WebRequest' = [DtxRequest]; 'Net.HttpWebRequest' = [DtxRequest]; 'Net.FtpWebRequest' = [DtxRequest]; 'Net.HttpWebResponse' = [DtxResponse]; 'Net.Http.HttpClient' = [DtxHttpClient]; 'Net.Dns' = [DtxDns]
    'Net.Sockets.TcpClient' = [DtxTcp]; 'Net.Sockets.Socket' = [DtxTcp]; 'Net.Sockets.UdpClient' = [DtxTcp]; 'Net.Security.SslStream' = [DtxSsl]; 'Net.NetworkInformation.Ping' = [DtxPing]
    'Diagnostics.Process' = [DtxProcess]; 'Reflection.Assembly' = [DtxAssembly]; 'AppDomain' = [DtxDomain]; 'Activator' = [DtxActivator]; 'Security.Principal.WindowsIdentity' = [DtxIdentity]; 'Security.Principal.WindowsPrincipal' = [DtxPrincipal]
    'Security.Cryptography.ProtectedData' = [DtxDpapi]; 'Management.ManagementObjectSearcher' = [DtxSearcher]; 'Management.ManagementClass' = [DtxWmiClass]; 'Management.Automation.PowerShell' = [DtxPowerShell]
    'Windows.Forms.MessageBox' = [DtxMessageBox]; 'Windows.MessageBox' = [DtxMessageBox]; 'Windows.Forms.Clipboard' = [DtxClipboard]; 'Windows.Clipboard' = [DtxClipboard]; 'Windows.Forms.SendKeys' = [DtxSendKeys]; 'Windows.Forms.Screen' = [DtxScreen]
    'Windows.Forms.SystemInformation' = [DtxSystemInformation]; 'Windows.Forms.Cursor' = [DtxCursor]; 'Drawing.Bitmap' = [DtxBitmap]; 'Drawing.Graphics' = [DtxGraphics]; 'Drawing.Imaging.ImageFormat' = [DtxImageFormat] }.GetEnumerator()) {
  foreach ($n in $kv.Key, "System.$($kv.Key)") { [void]$acc::Remove($n); $acc::Add($n, $kv.Value) } }
foreach ($kv in @{ 'Microsoft.Win32.Registry' = [DtxRegistry]; 'Microsoft.Win32.RegistryKey' = [DtxKey]; 'Microsoft.VisualBasic.Interaction' = [DtxInteraction]; 'adsi' = [DtxAdsi]; 'adsisearcher' = [DtxAdsi]; 'System.DirectoryServices.DirectoryEntry' = [DtxAdsi]; 'System.DirectoryServices.DirectorySearcher' = [DtxAdsi]; 'wmiclass' = [DtxWmiClass]; 'wmisearcher' = [DtxSearcher]; 'powershell' = [DtxPowerShell] }.GetEnumerator()) { [void]$acc::Remove($kv.Key); $acc::Add($kv.Key, $kv.Value) }
# [Ref].Assembly.GetType('…AmsiUtils'): that class is not in this PowerShell
Update-TypeData -TypeName System.RuntimeType -MemberName Assembly -MemberType ScriptProperty -Force -Value { if ($this.Namespace -eq 'System.Management.Automation') { [DtxAssembly]::new('System.Management.Automation') } else { $this.psbase.Assembly } }
foreach ($t in 'System.IO.FileInfo', 'System.IO.DirectoryInfo') { Update-TypeData -TypeName $t -MemberName FullName -MemberType ScriptProperty -Force -Value { [Dtx]::Shown($this.psbase.FullName) } }
Update-TypeData -TypeName System.IO.FileInfo -MemberName DirectoryName -MemberType ScriptProperty -Force -Value { [Dtx]::Shown($this.psbase.DirectoryName) }

function global:__Args([object[]]$a) { @($a | ForEach-Object { if ($null -eq $_) { '' } elseif ($_ -is [System.Collections.IDictionary]) { ($_.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join '; ' } else { $_ } }) }
# ---- downloads, with their body and their file
function global:__Web([string]$how, $u, $m, $b, $o, $h, $ua) {
  $b = if ($null -eq $b) { [byte[]]@() } elseif ($b -is [byte[]]) { $b } elseif ($b -is [System.Collections.IDictionary]) { [Text.Encoding]::UTF8.GetBytes((($b.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join '&')) } else { [Text.Encoding]::UTF8.GetBytes("$b") }
  $more = @(if ($o) { "$o" }; if ($ua) { "User-Agent: $ua" }; if ($h -is [System.Collections.IDictionary]) { $h.GetEnumerator() | ForEach-Object { "$($_.Key): $($_.Value)" } }) -join '; '
  $u = "$u"; if ($u -notmatch '^\w+://') { $u = "http://$u" }
  $r = [DtxNet]::Ask($how, $u, $(if ($m) { "$m" } else { 'GET' }), [byte[]]$b, $more)
  if ($o) { $f = [Dtx]::ForWrite("$o"); $s = [IO.MemoryStream]::new([byte[]]$r); $w = $DtxRealTypes.File::Create($f); $s.CopyTo($w); $w.Dispose() }
  , [byte[]]$r }
function global:Invoke-WebRequest { [CmdletBinding()] param([Parameter(Position=0, ValueFromPipeline=$true)]$Uri, $OutFile, $Method, $Body, $Headers, $UserAgent, $ContentType, $Proxy, $ProxyCredential, $Credential, $TimeoutSec, $InFile, $WebSession, $SessionVariable, $MaximumRedirection, $Certificate,
    [switch]$UseBasicParsing, [switch]$PassThru, [switch]$UseDefaultCredentials, [switch]$DisableKeepAlive, [switch]$SkipCertificateCheck, [switch]$ProxyUseDefaultCredentials)
  if ($InFile) { $Body = $DtxRealTypes.File::ReadAllBytes([Dtx]::ForRead("$InFile")) }
  $t = [Text.Encoding]::UTF8.GetString((__Web 'Invoke-WebRequest' $Uri $Method $Body $OutFile $Headers $UserAgent))
  if (-not $OutFile -or $PassThru) { [pscustomobject]@{ StatusCode = 200; StatusDescription = 'OK'; Content = $t; RawContent = $t; Headers = @{}; Links = @(); Forms = @(); InputFields = @(); ParsedHtml = $null; RawContentLength = $t.Length } } }
function global:Invoke-RestMethod { [CmdletBinding()] param([Parameter(Position=0, ValueFromPipeline=$true)]$Uri, $OutFile, $Method, $Body, $Headers, $UserAgent, $ContentType, $TimeoutSec, $Proxy, $Credential, $InFile, $WebSession, $Certificate,
    [switch]$UseBasicParsing, [switch]$UseDefaultCredentials, [switch]$DisableKeepAlive, [switch]$SkipCertificateCheck)
  if ($InFile) { $Body = $DtxRealTypes.File::ReadAllBytes([Dtx]::ForRead("$InFile")) }
  $t = [Text.Encoding]::UTF8.GetString((__Web 'Invoke-RestMethod' $Uri $Method $Body $OutFile $Headers $UserAgent))
  if (-not $OutFile) { if ($t.StartsWith('{')) { $t | ConvertFrom-Json } else { $t } } }
function global:Start-BitsTransfer { [CmdletBinding()] param([Parameter(Position=0)]$Source, [Parameter(Position=1)]$Destination, $DisplayName, $Description, $Priority, $TransferType, $Credential, $ProxyUsage, [switch]$Asynchronous, [switch]$Dynamic)
  $i = 0; foreach ($s in @($Source)) { $d = @($Destination)[$i]; [void](__Web 'Start-BitsTransfer' $s 'GET' $null $(if ($d) { $d } else { "$s".Split('/')[-1] }) $null ''); $i++ } }
function global:Resolve-DnsName { [CmdletBinding()] param([Parameter(Position=0)]$Name, $Type, $Server, [switch]$DnsOnly, [switch]$NoHostsFile, [switch]$QuickTimeout) __Rec 'Resolve-DnsName' @("$Name", "$Type", "$Server"); [pscustomobject]@{ Name = $Name; Type = "$Type"; IPAddress = '198.51.100.7'; Strings = @(); NameExchange = '' } }
function global:Test-Connection { [CmdletBinding()] param([Parameter(Position=0)]$ComputerName, $Count, [switch]$Quiet, $TargetName) __Rec 'Test-Connection' @("$ComputerName$TargetName"); if ($Quiet) { $true } else { [pscustomobject]@{ StatusCode = 0; Address = "$ComputerName" } } }
function global:Test-NetConnection { [CmdletBinding()] param([Parameter(Position=0)]$ComputerName, $Port, $InformationLevel) __Rec 'Test-NetConnection' @("$ComputerName", "$Port"); [pscustomobject]@{ TcpTestSucceeded = $true; PingSucceeded = $true; RemoteAddress = '198.51.100.7' } }
function global:Send-MailMessage { __Rec 'Send-MailMessage' (__Args $args) }

# ---- files: the cmdlets work on the drive C:; what changes something is recorded, and only the private folder is touched
function global:__In($p) { $r = [Dtx]::Real("$p"); [Dtx]::Mine($r) }
function global:__Do([string]$n, [object[]]$a, $in, [bool]$piped) {
  Set-StrictMode -Off
  $names = @($a | Where-Object { $_ -is [string] -and -not $_.psobject.Properties['<CommandParameterName>'] })
  $paths = @($names) + @(if ($piped) { $in | ForEach-Object { if ($_ -is [IO.FileSystemInfo]) { $_.FullName } else { "$_" } } })
  __Rec $n $paths
  if (@($paths | Where-Object { $_ -match '^[/\\]|:' -and -not (__In $_) }).Count) { return }
  if ($piped) { $in | & "Microsoft.PowerShell.Management\$n" @a } else { & "Microsoft.PowerShell.Management\$n" @a } }
foreach ($n in 'Copy-Item', 'Move-Item', 'Rename-Item', 'Clear-Content') { Set-Item "function:global:$n" ([ScriptBlock]::Create("`$i = @(`$input); __Do '$n' `$args `$i `$MyInvocation.ExpectingInput")) }
function global:Remove-Item { $i = @($input); $p = @($args | Where-Object { $_ -is [string] -and [Dtx]::IsReg($_) }); if ($p.Count) { foreach ($k in $p) { __Rec 'Remove-Item' @([Dtx]::Key($k)); [Dtx]::DropKey($k) } } else { __Do 'Remove-Item' $args $i $MyInvocation.ExpectingInput } }
function global:Get-Content { $h = @{}; $a = @(); $skip = $false
  for ($k = 0; $k -lt $args.Count; $k++) { if ($skip) { $skip = $false; continue }; if ("$($args[$k])" -match '^-enc' -and "$($args[$k + 1])" -match '^(byte|string|unknown|default|oem)$') { if ("$($args[$k + 1])" -eq 'byte') { $h.AsByteStream = $true } ; $skip = $true; continue }; $a += , $args[$k] }
  if ($MyInvocation.ExpectingInput) { $input | Microsoft.PowerShell.Management\Get-Content @a @h } else { Microsoft.PowerShell.Management\Get-Content @a @h } }
function global:New-Item { [CmdletBinding()] param([Parameter(Position=0, ValueFromPipeline=$true)][string[]]$Path, $Name, [Alias('Type')]$ItemType, $Value, $Target, [switch]$Force, $Credential)
  process { foreach ($p in @($Path) + @(if (-not $Path) { '' })) {
    if ([Dtx]::IsReg($p)) { $k = if ($Name) { "$p\$Name" } else { $p }; __Rec 'New-Item' @([Dtx]::Key($k)); [Dtx]::AddKey($k); if ($PSBoundParameters.ContainsKey('Value')) { [Dtx]::SetReg($k, '', $Value, $true) }; [DtxKey]::new([Dtx]::Key($k)); continue }
    $f = if ($Name) { if ($p) { [DtxPath]::Combine($p, "$Name") } else { "$Name" } } else { $p }
    __Rec 'New-Item' @($f, "$ItemType"); $r = [Dtx]::ForWrite($f)
    if ("$ItemType" -match '^d') { [void][IO.DirectoryInfo]::new($r).Create(); Get-Item -LiteralPath $r -Force }
    else { if (-not $DtxRealTypes.File::Exists($r)) { $DtxRealTypes.File::WriteAllText($r, "$Value") } elseif ($PSBoundParameters.ContainsKey('Value')) { $DtxRealTypes.File::WriteAllText($r, "$Value") }; if ($Value) { [Dtx]::Note($r, 'New-Item') }; Get-Item -LiteralPath $r -Force } } } }
function global:Split-Path { [CmdletBinding()] param([Parameter(Position=0, ValueFromPipeline=$true)][string[]]$Path, $LiteralPath, [switch]$Parent, [switch]$Leaf, [switch]$LeafBase, [switch]$Extension, [switch]$Qualifier, [switch]$NoQualifier, [switch]$IsAbsolute, [switch]$Resolve)
  process { foreach ($p in @($Path) + @($LiteralPath) | Where-Object { $_ }) { $q = $p.TrimEnd('\', '/')
    if ($Leaf) { [DtxPath]::GetFileName($q) } elseif ($LeafBase) { [DtxPath]::GetFileNameWithoutExtension($q) } elseif ($Extension) { [DtxPath]::GetExtension($q) } elseif ($Qualifier) { $p -replace ':.*$', ':' } elseif ($NoQualifier) { $p -replace '^\w+:' }
    elseif ($IsAbsolute) { $p -match '^(\w+:|[\\/])' } else { "$([DtxPath]::GetDirectoryName($q))" } } } }
function global:mkdir { New-Item -ItemType Directory -Path @($args)[0] -Force }
function global:__Write([string]$cmd, $path, $value, $append) {
  $v = if ($value -is [psobject]) { $value.psobject.BaseObject } else { $value }
  $b = if ($v -is [byte[]]) { $v } elseif ($v -is [array] -and $v.Count -and $v[0] -is [byte]) { [byte[]]$v } else { [Text.Encoding]::UTF8.GetBytes((@($value) | Out-String)) }
  [Dtx]::Put("$path", [byte[]]$b, [bool]$append, $cmd) }
function global:Set-Content { [CmdletBinding()] param([Parameter(Position=0)]$Path, [Parameter(Position=1, ValueFromPipeline=$true)]$Value, $Encoding, $LiteralPath, [switch]$Force, [switch]$NoNewline, [switch]$AsByteStream, $Stream)
  begin { $all = [Collections.Generic.List[object]]::new() } process { $all.Add($Value) } end { __Write 'Set-Content' "$Path$LiteralPath$(if ($Stream) { ":$Stream" })" $(if ($all.Count -eq 1) { , $all[0] } else { , $all.ToArray() }) $false } }
function global:Add-Content { [CmdletBinding()] param([Parameter(Position=0)]$Path, [Parameter(Position=1, ValueFromPipeline=$true)]$Value, $Encoding, $LiteralPath, [switch]$Force, [switch]$NoNewline, [switch]$AsByteStream, $Stream)
  begin { $all = [Collections.Generic.List[object]]::new() } process { $all.Add($Value) } end { __Write 'Add-Content' "$Path$LiteralPath$(if ($Stream) { ":$Stream" })" $(if ($all.Count -eq 1) { , $all[0] } else { , $all.ToArray() }) $true } }
function global:Out-File { [CmdletBinding()] param([Parameter(Position=0)]$FilePath, [Parameter(Position=1)]$Encoding, [Parameter(ValueFromPipeline=$true)]$InputObject, [switch]$Append, [switch]$Force, [switch]$NoNewline, $Width, $LiteralPath, [switch]$NoClobber)
  begin { $all = [Collections.Generic.List[object]]::new() } process { $all.Add($InputObject) } end { __Write 'Out-File' "$FilePath$LiteralPath" $all.ToArray() ([bool]$Append) } }
function global:Expand-Archive { [CmdletBinding()] param([Parameter(Position=0)]$Path, [Parameter(Position=1)]$DestinationPath, $LiteralPath, [switch]$Force, [switch]$PassThru) __Rec 'Expand-Archive' @("$Path$LiteralPath", "$DestinationPath")
  $d = [Dtx]::ForWrite("$(if ($DestinationPath) { $DestinationPath } else { '.' })\x"); try { [IO.Compression.ZipFile]::ExtractToDirectory([Dtx]::Real("$Path$LiteralPath"), $d.Substring(0, $d.Length - 2), $true) } catch { } }
foreach ($n in 'Compress-Archive', 'Set-Acl', 'Unblock-File', 'Restart-Computer', 'Stop-Computer', 'Clear-RecycleBin', 'Clear-History', 'Set-PSReadLineOption', 'Set-ExecutionPolicy', 'Clear-EventLog', 'Start-Transcript', 'Stop-Transcript', 'Set-Clipboard', 'Enable-PSRemoting', 'Set-Date', 'Invoke-Item', 'Wait-Process', 'Debug-Process') {
  Set-Item "function:global:$n" ([ScriptBlock]::Create("`$i = @(`$input); __Rec '$n' (@(__Args `$args) + `$i)")) }
function global:Get-ExecutionPolicy { 'Bypass' }
function global:Get-Clipboard { __Rec 'Get-Clipboard' @(); '' }

# ---- registry
function global:Test-Path { [CmdletBinding()] param([Parameter(Position=0, ValueFromPipeline=$true)]$Path, $LiteralPath, $PathType, [switch]$IsValid, $Filter, $Include, $Exclude)
  process { foreach ($p in @($Path) + @($LiteralPath) | Where-Object { $_ }) { $p = "$p"
    $r = if ([Dtx]::IsReg($p)) { [Dtx]::HasKey($p) } elseif ($p -match '^(env|variable|function|alias|cert):') { Microsoft.PowerShell.Management\Test-Path $p } elseif ($p -match '[*?]') { [bool](Microsoft.PowerShell.Management\Test-Path ([Dtx]::Real($p))) }
         else { $x = [Dtx]::Real($p); $f = $DtxRealTypes.File::Exists($x); $d = [IO.DirectoryInfo]::new($x).Exists; if ($PathType -eq 'Leaf') { $f } elseif ($PathType -eq 'Container') { $d } else { $f -or $d } }
    __Rec 'Test-Path' @($p, $(if ($r) { 'found' } else { 'not there' })); [bool]$r } } }
function global:__RegObject($k) { $h = [ordered]@{}; foreach ($n in [Dtx]::Values($k)) { $h[$n] = [Dtx]::GetReg($k, $n) }; $x = [DtxKey]::new([Dtx]::Key($k)); $h.PSPath = $x.PSPath; $h.PSChildName = $x.PSChildName; [pscustomobject]$h }
function global:Get-ItemProperty { [CmdletBinding()] param([Parameter(Position=0, ValueFromPipeline=$true, ValueFromPipelineByPropertyName=$true)][Alias('PSPath')]$Path, [Parameter(Position=1)]$Name, $LiteralPath)
  process { foreach ($p in @($Path) + @($LiteralPath) | Where-Object { $_ }) {
    if (-not [Dtx]::IsReg($p)) { Microsoft.PowerShell.Management\Get-ItemProperty @PSBoundParameters; continue }
    __Rec 'Get-ItemProperty' @([Dtx]::Key("$p"), "$Name")
    if ("$p" -match '\\\*$') { $b = "$p" -replace '\\\*$'; foreach ($s in [Dtx]::SubKeys($b)) { __RegObject "$b\$s" }; continue }
    if (-not [Dtx]::HasKey("$p")) { Write-Error "Cannot find path '$p' because it does not exist."; continue }
    if ($Name -and "$Name" -notmatch '[*]' -and $null -eq [Dtx]::GetReg("$p", "$(@($Name)[0])")) { Write-Error "Property $Name does not exist at path $p."; continue }
    __RegObject "$p" } } }
function global:Get-ItemPropertyValue { [CmdletBinding()] param([Parameter(Position=0)]$Path, [Parameter(Position=1)]$Name) if ([Dtx]::IsReg($Path)) { __Rec 'Get-ItemProperty' @([Dtx]::Key("$Path"), "$Name"); [Dtx]::GetReg("$Path", "$Name") } else { Microsoft.PowerShell.Management\Get-ItemPropertyValue @PSBoundParameters } }
function global:Set-ItemProperty { [CmdletBinding()] param([Parameter(Position=0, ValueFromPipeline=$true)][Alias('PSPath')]$Path, [Parameter(Position=1)]$Name, [Parameter(Position=2)]$Value, [Alias('PropertyType')]$Type, $LiteralPath, [switch]$Force, [switch]$PassThru)
  process { $p = "$Path$LiteralPath"; if ([Dtx]::IsReg($p)) { [Dtx]::SetReg($p, "$Name", $Value, $true) } else { __Rec 'Set-ItemProperty' @($p, "$Name", "$Value") } } }
function global:New-ItemProperty { [CmdletBinding()] param([Parameter(Position=0)]$Path, [Parameter(Position=1)]$Name, $Value, [Alias('Type')]$PropertyType, $LiteralPath, [switch]$Force) Set-ItemProperty -Path "$Path$LiteralPath" -Name $Name -Value $Value; if ([Dtx]::IsReg("$Path$LiteralPath")) { __RegObject "$Path$LiteralPath" } }
function global:Remove-ItemProperty { [CmdletBinding()] param([Parameter(Position=0)]$Path, [Parameter(Position=1)]$Name, $LiteralPath, [switch]$Force) $p = "$Path$LiteralPath"; foreach ($n in @($Name)) { __Rec 'Remove-ItemProperty' @([Dtx]::Key($p), "$n"); [Dtx]::DropValue($p, "$n") } }
function global:New-PSDrive { [CmdletBinding()] param([Parameter(Position=0)]$Name, [Parameter(Position=1)]$PSProvider, [Parameter(Position=2)]$Root, $Scope, $Credential, $Description, [switch]$Persist) if ("$PSProvider" -eq 'Registry') { [Dtx]::RegDrives["$Name"] = "$Root" } else { __Rec 'New-PSDrive' @("$Name", "$Root") } }
foreach ($n in 'Get-Item', 'Get-ChildItem') { Set-Item "function:global:$n" ([ScriptBlock]::Create(@"
if ((`$args -join ' ') -match '^(cert|wsman):') { __Rec '$n' `$args; return }; `$i = @(`$input); `$p = @(`$args | Where-Object { `$_ -is [string] -and [Dtx]::IsReg(`$_) }); if (`$p.Count) { foreach (`$k in `$p) { __Rec '$n' @([Dtx]::Key(`$k)); if ('$n' -eq 'Get-Item') { if ([Dtx]::HasKey(`$k)) { [DtxKey]::new([Dtx]::Key(`$k)) } } else { foreach (`$s in [Dtx]::SubKeys(`$k)) { [DtxKey]::new([Dtx]::Key("`$k\`$s")) } } } }
elseif (`$i.Count) { `$i | Microsoft.PowerShell.Management\$n @args } else { Microsoft.PowerShell.Management\$n @args }
"@)) }

# ---- processes, services, tasks
function global:Start-Process { [CmdletBinding()] param([Parameter(Position=0)]$FilePath, [Parameter(Position=1)]$ArgumentList, $WindowStyle, $Verb, $WorkingDirectory, $Credential, $RedirectStandardOutput, $RedirectStandardError, $RedirectStandardInput, [switch]$Wait, [switch]$PassThru, [switch]$NoNewWindow, [switch]$LoadUserProfile, [switch]$UseNewEnvironment)
  __Rec 'Start-Process' @("$FilePath", (@($ArgumentList) -join ' '), "$WindowStyle", "$Verb"); __Child "$FilePath" @($ArgumentList); if ($PassThru) { $p = [DtxProcess]::new(); $p.ProcessName = [DtxPath]::GetFileNameWithoutExtension("$FilePath"); $p } }
function global:Get-Process { [CmdletBinding()] param([Parameter(Position=0)]$Name, $Id, $ComputerName, [switch]$IncludeUserName, [switch]$Module, [switch]$FileVersionInfo) if ($Name -or $Id) { __Rec 'Get-Process' @("$Name$Id") }
  $r = @([DtxProcess]::All | Where-Object { $x = $_; (-not $Name -or @($Name | Where-Object { $x.ProcessName -like $_ }).Count) -and (-not $Id -or $x.Id -in $Id) }); if (-not $r.Count -and "$Name" -notmatch '[*?]') { Write-Error "Cannot find a process with the name ""$Name$Id""." } else { $r } }
function global:Stop-Process { [CmdletBinding()] param([Parameter(Position=0)]$Id, $Name, [Parameter(ValueFromPipeline=$true)]$InputObject, [switch]$Force, [switch]$PassThru, [switch]$Confirm) process { __Rec 'Stop-Process' @("$(if ($Name) { $Name } elseif ($InputObject) { $InputObject.ProcessName } else { $Id })") } }
function global:Get-Service { [CmdletBinding()] param([Parameter(Position=0)]$Name, $DisplayName, $ComputerName) if ($Name) { __Rec 'Get-Service' @("$Name") }; foreach ($s in @(if ($Name) { $Name } else { 'WinDefend', 'Spooler', 'EventLog' })) { if ("$s" -match '[*?]') { continue }; [pscustomobject]@{ Name = "$s"; ServiceName = "$s"; DisplayName = "$s"; Status = 'Running'; StartType = 'Automatic' } | Add-Member -PassThru ScriptMethod WaitForStatus { } } }
function global:Get-ScheduledTask { [CmdletBinding()] param([Parameter(Position=0)]$TaskName, $TaskPath) __Rec 'Get-ScheduledTask' @("$TaskName"); if ($TaskName -and $DtxTasks[$TaskName]) { $DtxTasks[$TaskName] } elseif ($TaskName) { Write-Error 'No MSFT_ScheduledTask objects found' } }
$global:DtxTasks = @{}
function global:Register-ScheduledTask { [CmdletBinding()] param([Parameter(Position=0)]$TaskName, $Action, $Trigger, $Principal, $Settings, $User, $Password, $Description, $TaskPath, $RunLevel, $Xml, $InputObject, [switch]$Force)
  if ($InputObject) { $Action = $InputObject.Actions }; __Rec 'Register-ScheduledTask' @("$TaskName", $(if ($Xml) { "$Xml" } else { "$(@($Action)[0].Execute) $(@($Action)[0].Arguments)" }), "$(@($Trigger)[0].Trigger)"); $t = [pscustomobject]@{ TaskName = "$TaskName"; State = 'Ready'; Actions = @($Action); Triggers = @($Trigger); Settings = $Settings }; $DtxTasks["$TaskName"] = $t; $t }
function global:New-ScheduledTaskAction { [CmdletBinding()] param($Execute, $Argument, $WorkingDirectory, $Id) [pscustomobject]@{ Execute = "$Execute"; Arguments = "$Argument"; WorkingDirectory = "$WorkingDirectory" } }
function global:New-ScheduledTaskTrigger { $o = [pscustomobject]@{ Trigger = "$args"; Repetition = [pscustomobject]@{ Interval = ''; Duration = '' }; Delay = ''; ExecutionTimeLimit = ''; Enabled = $true; StartBoundary = '' }; $o }
function global:New-ScheduledTaskSettingsSet { [pscustomobject]@{ Settings = "$args"; Hidden = $false; ExecutionTimeLimit = ''; DisallowStartIfOnBatteries = $false; StopIfGoingOnBatteries = $false; Priority = 7 } }
function global:New-ScheduledTaskPrincipal { [pscustomobject]@{ Principal = "$args"; RunLevel = 'Highest' } }
function global:New-ScheduledTask { [CmdletBinding()] param($Action, $Trigger, $Principal, $Settings, $Description) [pscustomobject]@{ Actions = @($Action); Triggers = @($Trigger); Principal = $Principal; Settings = $Settings } }
function global:Get-MpComputerStatus { [pscustomobject]@{ AntivirusEnabled = $true; RealTimeProtectionEnabled = $true; AMServiceEnabled = $true; IsTamperProtected = $false; AntispywareEnabled = $true } }
function global:Get-MpPreference { [pscustomobject]@{ ExclusionPath = @(); ExclusionProcess = @(); DisableRealtimeMonitoring = $false } }
function global:Add-MpPreference { __Rec 'Add-MpPreference' (__Args $args) }
function global:Set-MpPreference { __Rec 'Set-MpPreference' (__Args $args) }
function global:Start-Sleep { param([Parameter(Position=0)]$Seconds, [Alias('m')]$Milliseconds, $Duration) $global:DtxSleeps++; if ($DtxSleeps -lt 200) { __Rec 'Start-Sleep' @("$Seconds", "$Milliseconds") } elseif ($DtxSleeps -gt 20000) { __Rec 'Start-Sleep' @('the script repeats the same wait for ever: stopped here'); [DtxEnvironment]::Exit(0) } }
$global:DtxSleeps = 0
# jobs and remote blocks run here, where they are recorded
function global:Start-Job { [CmdletBinding()] param([Parameter(Position=0)]$ScriptBlock, $Name, $ArgumentList, $InitializationScript, $FilePath, $Credential) __Rec 'Start-Job' @("$ScriptBlock$FilePath"); $r = if ($ScriptBlock) { & ([ScriptBlock]::Create([Dtx]::Fix("$ScriptBlock"))) @ArgumentList }; [pscustomobject]@{ Id = 1; Name = "$Name"; State = 'Completed'; HasMoreData = $true; Result = $r } }
Set-Alias Start-ThreadJob Start-Job -Scope Global
function global:Receive-Job { [CmdletBinding()] param([Parameter(Position=0, ValueFromPipeline=$true)]$Job, $Id, $Name, [switch]$Wait, [switch]$Keep, [switch]$AutoRemoveJob) process { $Job.Result } }
function global:Wait-Job { [CmdletBinding()] param([Parameter(Position=0, ValueFromPipeline=$true)]$Job, $Id, $Name, $Timeout, [switch]$Any) process { $Job } }
function global:Remove-Job { [CmdletBinding()] param([Parameter(Position=0, ValueFromPipeline=$true)]$Job, $Id, $Name, [switch]$Force) } ; function global:Stop-Job { [CmdletBinding()] param([Parameter(Position=0, ValueFromPipeline=$true)]$Job, $Id) } ; function global:Get-Job { }
function global:Invoke-Command { [CmdletBinding()] param([Parameter(Position=0)]$ScriptBlock, $ComputerName, $ArgumentList, $Credential, $Session, $FilePath, [Parameter(ValueFromPipeline=$true)]$InputObject, [switch]$AsJob, [switch]$NoNewScope) if ($ComputerName) { __Rec 'Invoke-Command' @("$ComputerName", "$ScriptBlock") }; if ($ScriptBlock) { & $ScriptBlock @ArgumentList } }

# ---- WMI: an ordinary office computer
$global:DtxWmi = @{
  Win32_ComputerSystem = @{ Name = 'DESKTOP-PC'; Manufacturer = 'Dell Inc.'; Model = 'OptiPlex 7090'; Domain = 'WORKGROUP'; Workgroup = 'WORKGROUP'; PartOfDomain = $false; TotalPhysicalMemory = 17179869184; NumberOfLogicalProcessors = 8; NumberOfProcessors = 1; UserName = 'DESKTOP-PC\user'; SystemType = 'x64-based PC'; HypervisorPresent = $false; PCSystemType = 1; DomainRole = 0 }
  Win32_OperatingSystem = @{ Caption = 'Microsoft Windows 10 Pro'; Version = '10.0.19045'; BuildNumber = '19045'; OSArchitecture = '64-bit'; SerialNumber = '00330-80000-00000-AA512'; CSName = 'DESKTOP-PC'; RegisteredUser = 'user'; TotalVisibleMemorySize = 16777216; FreePhysicalMemory = 9437184; LastBootUpTime = (Get-Date).AddHours(-3); InstallDate = (Get-Date).AddDays(-420); ProductType = 1; Name = 'Microsoft Windows 10 Pro' }
  Win32_BIOS = @{ SerialNumber = 'B5DJ4N2'; Manufacturer = 'Dell Inc.'; Version = 'DELL   - 1072009'; SMBIOSBIOSVersion = '1.17.0'; Name = '1.17.0' }; Win32_BaseBoard = @{ Manufacturer = 'Dell Inc.'; Product = '0GDG8Y'; SerialNumber = '/B5DJ4N2/CNFCW0012300B7/' }
  Win32_ComputerSystemProduct = @{ UUID = '4C4C4544-0044-4A10-8052-B5C04F4E3532'; Name = 'OptiPlex 7090'; Vendor = 'Dell Inc.'; IdentifyingNumber = 'B5DJ4N2' }; Win32_Processor = @{ Name = 'Intel(R) Core(TM) i7-10700 CPU @ 2.90GHz'; NumberOfCores = 8; NumberOfLogicalProcessors = 16; ProcessorId = 'BFEBFBFF000A0655'; Manufacturer = 'GenuineIntel'; LoadPercentage = 7 }
  Win32_VideoController = @{ Name = 'NVIDIA GeForce GTX 1650'; Caption = 'NVIDIA GeForce GTX 1650'; AdapterRAM = 4293918720; CurrentHorizontalResolution = 1920; CurrentVerticalResolution = 1080 }; Win32_DiskDrive = @{ Model = 'Samsung SSD 980 500GB'; SerialNumber = 'S64DNF0R123456'; Size = 500105249280; MediaType = 'Fixed hard disk media'; Caption = 'Samsung SSD 980 500GB' }
  Win32_LogicalDisk = @{ DeviceID = 'C:'; Name = 'C:'; Size = 511101108224; FreeSpace = 225485783040; VolumeSerialNumber = '8C1D42A7'; DriveType = 3; FileSystem = 'NTFS' }; Win32_PhysicalMemory = @{ Capacity = 17179869184; Speed = 3200; Manufacturer = 'Samsung' }
  Win32_NetworkAdapterConfiguration = @{ MACAddress = '00:1A:2B:3C:4D:5E'; IPAddress = @('192.168.1.50'); IPEnabled = $true; DefaultIPGateway = @('192.168.1.1'); Description = 'Intel(R) Ethernet Connection' }; Win32_NetworkAdapter = @{ Name = 'Intel(R) Ethernet Connection'; MACAddress = '00:1A:2B:3C:4D:5E' }
  AntiVirusProduct = @{ displayName = 'Windows Defender'; productState = 397568; pathToSignedProductExe = 'windowsdefender://' }; Win32_UserAccount = @{ Name = 'user'; SID = 'S-1-5-21-1004336348-1177238915-682003330-1001'; LocalAccount = $true }; Win32_TimeZone = @{ Caption = '(UTC+01:00) Madrid'; Bias = 60 } }
function global:Get-WmiObject { [CmdletBinding()] param([Parameter(Position=0)][Alias('ClassName')]$Class, [Parameter(Position=1)]$Property, $Query, $Namespace, $Filter, $ComputerName, $Credential, $CimSession, $KeyOnly, [switch]$List, [switch]$EnableAllPrivileges)
  Set-StrictMode -Off; if ($Query) { if ("$Query" -match '(?i)\bfrom\s+(\w+)') { $Class = $Matches[1] }; if ("$Query" -match '(?i)\bwhere\s+(.+)$') { $Filter = $Matches[1] } }
  __Rec 'Get-WmiObject' @("$Class", "$Filter")
  $l = if ("$Class" -eq 'Win32_Process') { [DtxProcess]::All | ForEach-Object { [pscustomobject]@{ Name = "$($_.ProcessName).exe"; ProcessName = "$($_.ProcessName).exe"; Caption = "$($_.ProcessName).exe"; ProcessId = $_.Id; ParentProcessId = 4312; CommandLine = $_.Path; ExecutablePath = $_.Path; Handle = "$($_.Id)" } } } elseif ($DtxWmi["$Class"]) { [pscustomobject]$DtxWmi["$Class"] }
  if ("$Filter" -match "(?i)(\w+)\s*(=|like)\s*['""]?([^'""]*)") { $f, $op, $v = $Matches[1], $Matches[2], ($Matches[3] -replace '%', '*'); $l = $l | Where-Object { "$($_.$f)" -like $v } }
  foreach ($o in $l) { foreach ($m in 'Terminate', 'Delete', 'Put', 'Create', 'Win32Shutdown', 'Reboot') { $o | Add-Member -Force ScriptMethod $m ([ScriptBlock]::Create("__Rec '$Class.$m' `$args; [pscustomobject]@{ ReturnValue = 0 }")) }; $o | Add-Member -Force ScriptMethod GetOwner { [pscustomobject]@{ User = 'user'; Domain = 'DESKTOP-PC' } }; $o } }
Set-Alias Get-CimInstance Get-WmiObject -Scope Global; Set-Alias gwmi Get-WmiObject -Scope Global; Set-Alias gcim Get-WmiObject -Scope Global
function global:Invoke-WmiMethod { [CmdletBinding()] param([Parameter(Position=0)][Alias('ClassName')]$Class, [Parameter(Position=1)][Alias('MethodName')]$Name, [Parameter(Position=2)][Alias('Arguments')]$ArgumentList, $Namespace, $ComputerName, $Credential, $Path, [Parameter(ValueFromPipeline=$true)]$InputObject, $CimSession, $Query)
  $a = if ($ArgumentList -is [System.Collections.IDictionary]) { @($ArgumentList.Values) } else { @($ArgumentList) }; __Rec "$(if ($Class) { $Class } else { "$Path" -replace '^.*[:\\]' }).$Name" @($a | ForEach-Object { "$_" }); [pscustomobject]@{ ReturnValue = 0; ProcessId = 4242 } }
Set-Alias Invoke-CimMethod Invoke-WmiMethod -Scope Global; Set-Alias iwmi Invoke-WmiMethod -Scope Global; Set-Alias icim Invoke-WmiMethod -Scope Global

# ---- objects
function global:New-Object { [CmdletBinding()] param([Parameter(Position=0)]$TypeName, [Parameter(Position=1)][object[]]$ArgumentList, $ComObject, $Property, [switch]$Strict)
  if ($ComObject) { __Rec 'New-Object' @("COM $ComObject"); return [DtxCom]::new("$ComObject") }
  if ("$TypeName" -match '(^|\.)(WebClient|HttpClient|TcpClient|Socket|UdpClient)$') { __Rec 'New-Object' @("$TypeName") }
  try { Microsoft.PowerShell.Utility\New-Object @PSBoundParameters -ErrorAction Stop }
  catch { if ("$TypeName" -match '(?i)^(System\.)?(Windows\.|Drawing\.|Management\.|ServiceProcess\.|Speech\.|DirectoryServices\.|Media\.)') { __Rec 'New-Object' @("$TypeName", "$ArgumentList"); [DtxCom]::new("$TypeName") } else { throw } } }

# ---- a layer, run where it is recorded
# (in a module: its caller's scope is reachable from there, and what the layer defines has to stay with the caller)
New-Module -Name DtxLayers { function Invoke-Expression { [CmdletBinding()] param([Parameter(Position=0, Mandatory=$true, ValueFromPipeline=$true)][AllowNull()][AllowEmptyString()]$Command)
  process { [Dtx]::Rec('Invoke-Expression', [object[]]@("$Command")); . ([Dtx]::Bind([ScriptBlock]::Create([Dtx]::Fix("$Command")), $PSCmdlet.SessionState)) } }
  Export-ModuleMember -Function Invoke-Expression } | Import-Module -Global
$global:DtxDepth = 0
# a PowerShell started by the script: its commands run here too
function global:__Child([string]$exe, [object[]]$a) {
  Set-StrictMode -Off; if ($exe -notmatch '(^|[\\/])(powershell|pwsh)(\.exe)?$' -or $DtxDepth -ge 4) { return }
  $line = (@($a) | ForEach-Object { "$_" }) -join ' '; $code = ''
  if ($line -match '(?i)(?:^|\s)[-/]e(?:c|n|nc|nco\w*)?\s+["'']?([A-Za-z0-9+/=]{16,})') { try { $code = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($Matches[1])) } catch { } }
  elseif ($line -match '(?is)(?:^|\s)[-/]c(?:o\w*)?\s+(.+)$') { $code = $Matches[1]; if ($code -match '(?s)^(["''])(.*)\1$') { $code = $Matches[2] } }
  elseif ($line -match '(?i)(?:^|\s)[-/]f(?:i\w*)?\s+(?:"([^"]+)"|(\S+))') { $f = [Dtx]::Real("$($Matches[1])$($Matches[2])"); if ($f -ne [Dtx]::Script -and $DtxRealTypes.File::Exists($f)) { $code = $DtxRealTypes.File::ReadAllText($f) } }
  if ($code) { $global:DtxDepth++; __Rec 'Invoke-Expression' @($code); try { & ([ScriptBlock]::Create([Dtx]::Fix($code))) } catch { Write-Host "$_" } finally { $global:DtxDepth-- } } }
$env:PATH = ''                                         # no program of this system answers for one of Windows
$ExecutionContext.InvokeCommand.CommandNotFoundAction = { param($n, $e)
  if ($n -match '^(get-)?__|^get-\w+\.exe$' -or ($n -match '^get-' -and $n.Substring(4) -notmatch '-' -and $n.Substring(4) -match '^\w+$' -and $n -cmatch '^get-')) { return }
  $e.StopSearch = $true
  $e.CommandScriptBlock = { $w = (@($n) + @(__Args $args)); $in = @($input)
    if ($n -match '^[A-Z][A-Za-z]+-[A-Za-z]\w+$' -and $n -notmatch '\.') { __Rec 'cmdlet' ($w + $in); return }
    __Rec 'program' $w; $o = [Dtx]::Ask('output', ($w -join ' ')); $global:LASTEXITCODE = 0
    if ($o) { $o.Trim("`r", "`n") -split "`r?`n" }; __Child $n $args }.GetNewClosure() }
foreach ($kv in @{ curl = 'Invoke-WebRequest'; wget = 'Invoke-WebRequest'; iwr = 'Invoke-WebRequest'; irm = 'Invoke-RestMethod'; ls = 'Get-ChildItem'; cp = 'Copy-Item'; mv = 'Move-Item'; rm = 'Remove-Item'; rmdir = 'Remove-Item'; cat = 'Get-Content'; ps = 'Get-Process'; sleep = 'Start-Sleep'
    sort = 'Sort-Object'; tee = 'Tee-Object'; start = 'Start-Process'; saps = 'Start-Process'; kill = 'Stop-Process'; ac = 'Add-Content'; clear = 'Clear-Host'; compare = 'Compare-Object'; cpp = 'Copy-ItemProperty'; diff = 'Compare-Object'; write = 'Write-Output'; md = 'mkdir'; sc = 'Set-Content'; gsv = 'Get-Service'; sajb = 'Start-Job'
    asnp = 'Add-PSSnapin'; sasv = 'Start-Service'; spsv = 'Stop-Service'; type = 'Get-Content'; man = 'help'; ogv = 'Out-GridView'; ise = 'powershell_ise.exe' }.GetEnumerator()) { Set-Alias $kv.Key $kv.Value -Scope Global -Force -ErrorAction SilentlyContinue }
Set-Location 'C:\Users\user\Downloads'
"""
