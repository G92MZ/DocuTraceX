// DocuTraceX — .NET in Dynamic: run an assembly on Mono with the calls that matter redirected to recorders.
//
// Before anything of the sample runs, its IL is rewritten (Mono.Cecil): every call to a method of the table below
// (Assembly.Load of bytes, Process.Start, WebClient / HttpClient / WebRequest, File writes, the registry,
// Thread.Sleep…) is pointed at a static method of H with the same stack shape. H records the call (events.json, in
// winmock's format), keeps what it carries (the bytes of an assembly it loads, a file it writes) and answers like a
// quiet Windows box (downloads return nothing: there is no network). An assembly loaded from bytes is dumped, then
// rewritten the same way before it is loaded, so every stage of a crypter chain runs under the recorders.
// Calls into Windows (P/Invoke: [DllImport] externs into kernel32, ntdll, user32…) are rewritten too: each extern gets
// a body that hands its arguments to H.PInvoke, a model of the Windows API like winmock's. Memory it allocates is real
// (non-executable heap) so Marshal.Copy into it works; threads, APCs and callbacks never run: the bytes they would run
// become dumps; remote writes are kept; processes are recorded. Calls into libraries that are not Windows' still go
// to Mono and, when they fail, are listed from the exception.
//
// Usage (inside the sandbox only): mono dtxnet.exe <out dir> <assembly> [arguments…]

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Mono.Cecil;
using Mono.Cecil.Cil;

public static class H
{
    static string Out = ".";
    static readonly List<string> Events = new List<string>();
    static readonly List<string> Files = new List<string>();
    static long Kept;
    const long MaxKept = 256L << 20;
    static int Depth;

    static string J(string s)
    {
        if (s == null) return "null";
        var b = new StringBuilder("\"");
        foreach (var c in s.Length > 4000 ? s.Substring(0, 4000) + "…" : s)
        {
            if (c == '"' || c == '\\') b.Append('\\').Append(c);
            else if (c < 0x20) b.AppendFormat("\\u{0:x4}", (int)c);
            else b.Append(c);
        }
        return b.Append('"').ToString();
    }

    public static void Ev(string api, string[] args, string cat, string op = "", string note = "",
                          params string[] kv)
    {
        if (Events.Count >= 20000) return;
        var sb = new StringBuilder("{\"api\":").Append(J(api)).Append(",\"args\":[")
            .Append(string.Join(",", (args ?? new string[0]).Select(J))).Append("],\"cat\":").Append(J(cat))
            .Append(",\"op\":").Append(J(op)).Append(",\"note\":").Append(J(note));
        for (int i = 0; i + 1 < kv.Length; i += 2) sb.Append(",").Append(J(kv[i])).Append(":").Append(J(kv[i + 1]));
        Events.Add(sb.Append("}").ToString());
        Save();
    }

    public static string Keep(string folder, string name, byte[] data, string origin)
    {
        if (data == null || data.Length == 0 || Kept + data.Length > MaxKept) return "";
        string sha;
        using (var h = SHA256.Create()) sha = BitConverter.ToString(h.ComputeHash(data)).Replace("-", "").ToLower();
        var safe = new string((Path.GetFileName((name ?? "").Replace('\\', '/')) ?? "").Select(
            c => char.IsLetterOrDigit(c) || "._- ".IndexOf(c) >= 0 ? c : '_').ToArray()).Trim(' ', '.');
        if (safe.Length == 0) safe = "data.bin";
        var arc = folder + "/" + sha.Substring(0, 8) + "_" + (safe.Length > 80 ? safe.Substring(0, 80) : safe);
        var p = Path.Combine(Out, "files", arc.Substring(arc.IndexOf('/') + 1));
        if (!File.Exists(p))
        {
            Directory.CreateDirectory(Path.Combine(Out, "files"));
            File.WriteAllBytes(p, data);
            Kept += data.Length;
            Files.Add("{\"arc\":" + J(arc) + ",\"origin\":" + J(origin) + "}");
        }
        Save();
        return arc;
    }

    static void Save()
    {
        try
        {
            File.WriteAllText(Path.Combine(Out, "events.json"),
                "{\"events\":[" + string.Join(",", Events) + "],\"files\":[" + string.Join(",", Files) + "]}");
        }
        catch (Exception) { }
    }

    // ---------------------------------------------------------------- loading: dump, rewrite, load
    static Assembly LoadBytes(byte[] raw, string how)
    {
        var arc = Keep("loaded", "assembly_" + (Depth + 1) + ".bin", raw, "an assembly it loads from bytes (" + how + ")");
        Ev("System.Reflection.Assembly." + how, new[] { (raw == null ? 0 : raw.Length) + " bytes" }, "loading", "",
           "a stage loaded from memory: kept" + (arc != "" ? " (" + arc + ")" : "") + ", rewritten and run under the recorders");
        Depth++;
        return Assembly.Load(Rewriter.Rewrite(raw));
    }
    public static Assembly Load(byte[] raw) { return LoadBytes(raw, "Load"); }
    public static Assembly Load2(byte[] raw, byte[] pdb) { return LoadBytes(raw, "Load"); }
    public static Assembly AppDomainLoad(AppDomain d, byte[] raw) { return LoadBytes(raw, "AppDomain.Load"); }
    public static Assembly LoadFile(string path)
    {
        Ev("System.Reflection.Assembly.LoadFile", new[] { path }, "loading", "module_load", "", "path", path);
        return File.Exists(path) ? LoadBytes(File.ReadAllBytes(path), "LoadFile") : null;
    }

    // ---------------------------------------------------------------- processes
    static object Run(string file, string args, string api)
    {
        var cmd = (file ?? "") + (string.IsNullOrEmpty(args) ? "" : " " + args);
        Ev(api, new[] { cmd }, "process", "process_create", "would run (recorded, not run)", "command_line", cmd);
        return null;
    }
    public static System.Diagnostics.Process Start1(string f) { Run(f, "", "System.Diagnostics.Process.Start"); return null; }
    public static System.Diagnostics.Process Start2(string f, string a) { Run(f, a, "System.Diagnostics.Process.Start"); return null; }
    public static System.Diagnostics.Process StartInfo(System.Diagnostics.ProcessStartInfo i)
    { Run(i == null ? "" : i.FileName, i == null ? "" : i.Arguments, "System.Diagnostics.Process.Start"); return null; }
    public static bool StartSelf(System.Diagnostics.Process p)
    { Run(p == null ? "" : p.StartInfo.FileName, p == null ? "" : p.StartInfo.Arguments, "System.Diagnostics.Process.Start"); return true; }

    // ---------------------------------------------------------------- network (there is none)
    static void Net(string api, string url, string extra = "")
    {
        Ev(api, extra == "" ? new[] { url } : new[] { url, extra }, "network", "http_request",
           "the network is not there: nothing was fetched", "url", url);
    }
    public static string DownloadString(System.Net.WebClient w, string url) { Net("System.Net.WebClient.DownloadString", url); return ""; }
    public static string DownloadStringU(System.Net.WebClient w, Uri url) { return DownloadString(w, url == null ? "" : url.ToString()); }
    public static byte[] DownloadData(System.Net.WebClient w, string url) { Net("System.Net.WebClient.DownloadData", url); return new byte[0]; }
    public static byte[] DownloadDataU(System.Net.WebClient w, Uri url) { return DownloadData(w, url == null ? "" : url.ToString()); }
    public static void DownloadFile(System.Net.WebClient w, string url, string path)
    { Net("System.Net.WebClient.DownloadFile", url, path); Ev("System.Net.WebClient.DownloadFile", new[] { path }, "file", "file_write", "the download's destination", "path", path); }
    public static void DownloadFileU(System.Net.WebClient w, Uri url, string path) { DownloadFile(w, url == null ? "" : url.ToString(), path); }
    public static byte[] UploadValues(System.Net.WebClient w, string url, System.Collections.Specialized.NameValueCollection v)
    { Net("System.Net.WebClient.UploadValues", url, v == null ? "" : string.Join("&", v.AllKeys.Select(k => k + "=" + v[k]))); return new byte[0]; }
    public static string UploadString(System.Net.WebClient w, string url, string data) { Net("System.Net.WebClient.UploadString", url, data); return ""; }
    public static System.Net.WebRequest WebRequestCreate(string url) { Net("System.Net.WebRequest.Create", url); throw new System.Net.WebException("no network in the sandbox"); }
    public static System.Net.WebRequest WebRequestCreateU(Uri url) { return WebRequestCreate(url == null ? "" : url.ToString()); }

    // ---------------------------------------------------------------- files
    static void Wrote(string api, string path, byte[] data)
    {
        var arc = Keep("written", path, data, "file written by the sample: " + path);
        Ev(api, new[] { path, (data == null ? 0 : data.Length) + " bytes" }, "file", "file_write", arc, "path", path);
    }
    public static void WriteAllBytes(string p, byte[] d) { Wrote("System.IO.File.WriteAllBytes", p, d); }
    public static void WriteAllText(string p, string t) { Wrote("System.IO.File.WriteAllText", p, Encoding.UTF8.GetBytes(t ?? "")); }
    public static void WriteAllText2(string p, string t, Encoding e) { WriteAllText(p, t); }
    public static void AppendAllText(string p, string t) { Wrote("System.IO.File.AppendAllText", p, Encoding.UTF8.GetBytes(t ?? "")); }
    public static void FileCopy(string a, string b) { Ev("System.IO.File.Copy", new[] { a, b }, "file", "file_write", "", "path", b); }
    public static void FileCopy3(string a, string b, bool o) { FileCopy(a, b); }
    public static void FileDelete(string p) { Ev("System.IO.File.Delete", new[] { p }, "file", "file_delete", "", "path", p); }

    // ---------------------------------------------------------------- registry
    public static void SetValue(Microsoft.Win32.RegistryKey k, string name, object v)
    {
        var path = (k == null ? "?" : k.Name) + "\\" + name;
        Ev("Microsoft.Win32.RegistryKey.SetValue", new[] { path + " = " + v }, "registry", "reg_write_value", "",
           "path", path, "data", Convert.ToString(v));
    }
    public static void SetValue3(Microsoft.Win32.RegistryKey k, string name, object v, Microsoft.Win32.RegistryValueKind kind) { SetValue(k, name, v); }

    // ---------------------------------------------------------------- HttpClient (no network: empty answers)
    static System.Net.Http.HttpResponseMessage Empty()
    {
        return new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.NotFound)
        { Content = new System.Net.Http.ByteArrayContent(new byte[0]) };
    }
    static string Body(System.Net.Http.HttpContent c)
    {
        try { return c == null ? "" : c.ReadAsStringAsync().Result; } catch (Exception) { return ""; }
    }
    public static System.Threading.Tasks.Task<string> HcGetString(System.Net.Http.HttpClient c, string u)
    { Net("System.Net.Http.HttpClient.GetStringAsync", u); return System.Threading.Tasks.Task.FromResult(""); }
    public static System.Threading.Tasks.Task<string> HcGetStringU(System.Net.Http.HttpClient c, Uri u) { return HcGetString(c, "" + u); }
    public static System.Threading.Tasks.Task<byte[]> HcGetBytes(System.Net.Http.HttpClient c, string u)
    { Net("System.Net.Http.HttpClient.GetByteArrayAsync", u); return System.Threading.Tasks.Task.FromResult(new byte[0]); }
    public static System.Threading.Tasks.Task<byte[]> HcGetBytesU(System.Net.Http.HttpClient c, Uri u) { return HcGetBytes(c, "" + u); }
    public static System.Threading.Tasks.Task<Stream> HcGetStream(System.Net.Http.HttpClient c, string u)
    { Net("System.Net.Http.HttpClient.GetStreamAsync", u); return System.Threading.Tasks.Task.FromResult<Stream>(new MemoryStream()); }
    public static System.Threading.Tasks.Task<System.Net.Http.HttpResponseMessage> HcGet(System.Net.Http.HttpClient c, string u)
    { Net("System.Net.Http.HttpClient.GetAsync", u); return System.Threading.Tasks.Task.FromResult(Empty()); }
    public static System.Threading.Tasks.Task<System.Net.Http.HttpResponseMessage> HcGetU(System.Net.Http.HttpClient c, Uri u) { return HcGet(c, "" + u); }
    public static System.Threading.Tasks.Task<System.Net.Http.HttpResponseMessage> HcPost(System.Net.Http.HttpClient c, string u, System.Net.Http.HttpContent b)
    { Net("System.Net.Http.HttpClient.PostAsync", u, Body(b)); return System.Threading.Tasks.Task.FromResult(Empty()); }
    public static System.Threading.Tasks.Task<System.Net.Http.HttpResponseMessage> HcPostU(System.Net.Http.HttpClient c, Uri u, System.Net.Http.HttpContent b) { return HcPost(c, "" + u, b); }
    public static System.Threading.Tasks.Task<System.Net.Http.HttpResponseMessage> HcSend(System.Net.Http.HttpClient c, System.Net.Http.HttpRequestMessage r)
    {
        Net("System.Net.Http.HttpClient.SendAsync", r == null ? "" : "" + r.RequestUri, r == null ? "" : r.Method + " " + Body(r.Content));
        return System.Threading.Tasks.Task.FromResult(Empty());
    }

    // ---------------------------------------------------------------- reflection: a table call made by name
    public static object Invoke(MethodBase m, object target, object[] args)
    {
        var hook = Rewriter.HookFor(m);
        if (hook == null) return m.Invoke(target, args);
        Ev("System.Reflection.MethodBase.Invoke", new[] { m.DeclaringType + "." + m.Name }, "loading", "",
           "called by reflection: through the recorders");
        var a = new List<object>();
        if (!m.IsStatic) a.Add(target);
        if (args != null) a.AddRange(args);
        try { return hook.Invoke(null, a.ToArray()); }
        catch (TargetInvocationException e) { throw e.InnerException ?? e; }
    }
    public static object Invoke5(MethodBase m, object target, BindingFlags f, Binder b, object[] args, System.Globalization.CultureInfo c)
    { return Invoke(m, target, args); }
    public static object InvokeMember(Type t, string name, BindingFlags f, Binder b, object target, object[] args)
    {
        if (t != null && (f & BindingFlags.InvokeMethod) != 0)
        {
            var cands = t.GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.Instance)
                .Where(m => m.Name == name && m.GetParameters().Length == (args == null ? 0 : args.Length)).ToArray();
            var hit = cands.FirstOrDefault(m => Rewriter.HookFor(m) != null);
            if (hit != null) return Invoke(hit, target, args);
        }
        return t.InvokeMember(name, f, b, target, args);
    }
    public static Delegate CreateDelegate(Type dt, MethodInfo m)
    {
        var hook = m == null || !m.IsStatic ? null : Rewriter.HookFor(m);
        if (hook != null)
        {
            Ev("System.Delegate.CreateDelegate", new[] { m.DeclaringType + "." + m.Name }, "loading", "",
               "a delegate to it: through the recorders");
            return Delegate.CreateDelegate(dt, hook);
        }
        return Delegate.CreateDelegate(dt, m);
    }


    // ---------------------------------------------------------------- P/Invoke: the Windows API, modelled
    // Every [DllImport] extern of a Windows DLL gets a body that calls PInvoke(dll, entry, args, return type);
    // by-ref arguments come in boxed and go back from args[] (out handles, PROCESS_INFORMATION…).
    static readonly Dictionary<long, long> Regions = new Dictionary<long, long>();      // real heap memory: base → size
    static readonly Dictionary<long, string> Owner = new Dictionary<long, string>();    // base → process it is "in"
    static readonly Dictionary<long, string> Handles = new Dictionary<long, string>();  // fake handles → what
    static readonly Dictionary<long, string> Funcs = new Dictionary<long, string>();    // GetProcAddress → dll.name
    static readonly Dictionary<string, long> Mods = new Dictionary<string, long>();
    static long NextHandle = 0x400, NextFunc = 0x7F000000;
    static long Allocated;
    const long MaxAlloc = 256L << 20;
    static readonly HashSet<string> ExecApis = new HashSet<string> {
        "createthread", "createremotethread", "createremotethreadex", "ntcreatethreadex", "rtlcreateuserthread",
        "queueuserapc", "ntqueueapcthread", "enumsystemlocales", "enumsystemlocalesex", "enumwindows",
        "enumchildwindows", "enumdesktopwindows", "enumdatetimeformats", "enumtimeformats", "enumfonts",
        "enumfontfamilies", "callwindowproc", "certenumsystemstore", "enumsystemgeoid", "enumuilanguages",
        "settimer", "createtimerqueuetimer", "createfiber", "switchtofiber", "etwregister" };
    static readonly Dictionary<string, int> ExecArg = new Dictionary<string, int> {
        {"createthread", 2}, {"createremotethread", 3}, {"createremotethreadex", 3}, {"ntcreatethreadex", 4},
        {"rtlcreateuserthread", 6}, {"queueuserapc", 0}, {"ntqueueapcthread", 1}, {"callwindowproc", 0},
        {"settimer", 3}, {"createtimerqueuetimer", 2}, {"createfiber", 1}, {"certenumsystemstore", 3} };
    static readonly HashSet<string> Suffixed = new HashSet<string> {
        "createprocess", "loadlibrary", "loadlibraryex", "getmodulehandle", "urldownloadtofile", "shellexecute",
        "shellexecuteex", "messagebox", "enumsystemlocales", "createprocessasuser", "enumdatetimeformats",
        "enumtimeformats", "enumfonts", "enumfontfamilies", "enumuilanguages", "certenumsystemstore", "callwindowproc",
        "regsetvalueex", "regcreatekeyex", "regopenkeyex", "internetopenurl", "createfile", "winexec" };

    static long N(object a)
    {
        if (a == null) return 0;
        if (a is IntPtr) return ((IntPtr)a).ToInt64();
        if (a is UIntPtr) return unchecked((long)((UIntPtr)a).ToUInt64());
        if (a is bool) return (bool)a ? 1 : 0;
        if (a is ulong) return unchecked((long)(ulong)a);
        if (a is uint) return (uint)a;
        try { return Convert.ToInt64(a); } catch (Exception) { return 0; }
    }
    static bool In(long addr, long n, out long b)
    {
        foreach (var kv in Regions)
            if (addr >= kv.Key && n >= 0 && addr + n <= kv.Key + kv.Value) { b = kv.Key; return true; }
        b = 0;
        return false;
    }
    static byte[] Read(long addr, long n)                     // only inside the model's own regions
    {
        long b;
        if (n < 0) { if (!In(addr, 0, out b)) return new byte[0]; n = b + Regions[b] - addr; }
        if (!In(addr, n, out b)) return new byte[0];
        var o = new byte[n];
        Marshal.Copy(new IntPtr(addr), o, 0, (int)n);
        return o;
    }
    static bool Write(long addr, byte[] data)
    {
        long b;
        if (data == null || !In(addr, data.Length, out b)) return false;
        Marshal.Copy(data, 0, new IntPtr(addr), data.Length);
        return true;
    }
    static byte[] Data(object a, long n)                     // a byte[] of the sample, or bytes at a model address
    {
        var arr = a as byte[];
        if (arr != null) return n >= 0 && n < arr.Length ? arr.Take((int)n).ToArray() : arr;
        return Read(N(a), n);
    }
    static string Str(object a)
    {
        if (a == null) return "";
        if (a is string || a is StringBuilder) return a.ToString();
        var b = Read(N(a), -1);
        if (b.Length == 0) return a is IntPtr ? "0x" + N(a).ToString("x") : Convert.ToString(a);
        bool wide = b.Length > 1 && b[1] == 0 && b[0] != 0;
        var s = wide ? Encoding.Unicode.GetString(b) : Encoding.GetEncoding(28591).GetString(b);
        int z = s.IndexOf('\0');
        return z >= 0 ? s.Substring(0, z) : s;
    }
    static string Show(object a)
    {
        if (a == null) return "null";
        if (a is byte[]) return ((byte[])a).Length + " bytes";
        if (a is IntPtr || a is UIntPtr) return "0x" + N(a).ToString("x");
        if (a is Delegate) return "a managed callback (" + ((Delegate)a).Method.Name + ")";
        return Convert.ToString(a);
    }
    static object As(long v, Type t)
    {
        if (t == null || t == typeof(void)) return null;
        if (t == typeof(IntPtr)) return new IntPtr(v);
        if (t == typeof(UIntPtr)) return new UIntPtr(unchecked((ulong)v));
        if (t == typeof(bool)) return v != 0;
        if (t == typeof(int)) return unchecked((int)v);
        if (t == typeof(uint)) return unchecked((uint)v);
        if (t == typeof(long)) return v;
        if (t == typeof(ulong)) return unchecked((ulong)v);
        if (t == typeof(short)) return unchecked((short)v);
        if (t == typeof(ushort)) return unchecked((ushort)v);
        if (t == typeof(byte)) return unchecked((byte)v);
        if (t == typeof(sbyte)) return unchecked((sbyte)v);
        if (t.IsEnum) return Enum.ToObject(t, v);
        return t.IsValueType ? Activator.CreateInstance(t) : null;
    }
    static void SetOut(object[] a, int i, long v)              // an out / ref number (handle, size, protection)
    {
        if (a != null && i < a.Length && a[i] != null && a[i].GetType().IsPrimitive || a != null && i < a.Length && a[i] is IntPtr)
            a[i] = As(v, a[i].GetType());
    }
    static void SetFields(object[] a, int i, params object[] kv)  // a struct passed by ref: named fields
    {
        if (a == null || i >= a.Length || a[i] == null || !a[i].GetType().IsValueType) return;
        var o = a[i];
        for (int k = 0; k + 1 < kv.Length; k += 2)
        {
            var f = o.GetType().GetField((string)kv[k], BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance);
            if (f != null) f.SetValue(o, As(N(kv[k + 1]), f.FieldType));
        }
        a[i] = o;
    }
    static long Alloc(long size, string owner)
    {
        if (size <= 0 || size > (64L << 20)) size = 4096;
        if (Allocated + size > MaxAlloc) return 0;
        var p = Marshal.AllocHGlobal(new IntPtr(size));         // plain heap memory: never made executable
        Marshal.Copy(new byte[size], 0, p, (int)size);
        Regions[p.ToInt64()] = size;
        Owner[p.ToInt64()] = owner;
        Allocated += size;
        return p.ToInt64();
    }
    static string Proc(object h)
    {
        long v = N(h);
        if (v == -1 || v == 0xFFFFFFFF) return "self";
        string s;
        return Handles.TryGetValue(v, out s) ? s : "0x" + v.ToString("x");
    }
    static long NewHandle(string what) { long h = NextHandle; NextHandle += 4; Handles[h] = what; return h; }
    static string Base(string p)
    {
        p = (p ?? "").Trim().Trim('"');
        int i = Math.Max(p.LastIndexOf('\\'), p.LastIndexOf('/'));
        return i >= 0 ? p.Substring(i + 1) : p;
    }

    static long RunCode(string api, long addr, string where, object[] rest)
    {
        string fn;
        if (Funcs.TryGetValue(addr, out fn))
        {
            var arg = rest.Length > 0 ? Str(rest[0]) : "";
            Ev(api, new[] { fn, arg }, "process", "", "would run " + fn + (where == "self" ? "" : " in " + where)
               + (arg != "" ? " (" + arg + ")" : "") + (fn.ToLower().Contains("loadlibrary") ? ": DLL injection" : ""));
            return NewHandle("thread");
        }
        var code = Read(addr, -1);
        int end = code.Length;
        while (end > 0 && code[end - 1] == 0) end--;
        var kept = code.Take(end > 0 ? end : code.Length).ToArray();
        Ev(api, new[] { "0x" + addr.ToString("x") }.Concat(rest.Take(3).Select(Show)).ToArray(), "memory", "",
           "would run " + kept.Length + " bytes of code" + (where == "self" ? "" : " in " + where) + " (not run: kept)");
        if (kept.Length > 0)
            Keep("pinvoke", "code_at_" + addr.ToString("x") + (kept.Length > 1 && kept[0] == 'M' && kept[1] == 'Z' ? ".exe" : ".bin"),
                 kept, "code the assembly would run through " + api);
        return NewHandle("thread");
    }

    public static object PInvoke(string dll, string name, object[] a, Type ret)
    {
        a = a ?? new object[0];
        var d = (dll ?? "").ToLowerInvariant();
        if (d.EndsWith(".dll")) d = d.Substring(0, d.Length - 4);
        var api = d + "." + name;
        var n = name.ToLowerInvariant();
        var key = (n.EndsWith("a") || n.EndsWith("w")) && Suffixed.Contains(n.Substring(0, n.Length - 1)) ? n.Substring(0, n.Length - 1) : n;
        var x = a.Concat(Enumerable.Repeat((object)null, 12)).ToArray();
        long r;
        switch (key)
        {
            case "virtualalloc": case "localalloc": case "globalalloc": case "heapalloc": case "rtlallocateheap":
                r = Alloc(N(x[key == "heapalloc" || key == "rtlallocateheap" ? 2 : 1]), "self");
                Ev(api, a.Select(Show).ToArray(), "memory", "", "0x" + r.ToString("x"));
                return As(r, ret);
            case "virtualallocex": case "virtualalloc2":
                r = Alloc(N(x[2]), Proc(x[0]));
                Ev(api, a.Select(Show).ToArray(), "memory", "", "in process " + Proc(x[0]) + ": 0x" + r.ToString("x"));
                return As(r, ret);
            case "virtualprotect": case "virtualprotectex": case "ntprotectvirtualmemory":
            {
                int pi = key == "virtualprotect" ? 2 : 3;
                SetOut(a, pi + 1, 0x04);
                bool ex = (N(x[pi]) & 0xF0) != 0;
                Ev(api, a.Select(Show).ToArray(), "memory", "", ex ? "made executable (in the model only: the memory stays non-executable)" : "");
                return As(key == "ntprotectvirtualmemory" ? 0 : 1, ret);
            }
            case "rtlmovememory": case "rtlcopymemory": case "copymemory": case "memcpy": case "memmove":
            {
                var data = Data(x[1], N(x[2]));
                bool ok = Write(N(x[0]), data);
                Ev(api, new[] { Show(x[0]), data.Length + " bytes" }, "memory", "", ok ? "" : "outside the model's memory: not written");
                if (data.Length > 1 && data[0] == 'M' && data[1] == 'Z') Keep("pinvoke", "pe_in_memory.exe", data, "a program copied into memory (" + api + ")");
                return As(N(x[0]), ret);
            }
            case "writeprocessmemory": case "ntwritevirtualmemory":
            {
                var data = Data(x[2], N(x[3]));
                var target = Proc(x[0]);
                if (target == "self") Write(N(x[1]), data);
                SetOut(a, 4, data.Length);
                Ev(api, new[] { target, Show(x[1]), data.Length + " bytes" }, "process", "",
                   target == "self" ? "writes " + data.Length + " bytes into its own memory" : "writes " + data.Length + " bytes into another process (" + target + ")");
                Keep("pinvoke", "written_into_" + Base(target) + (data.Length > 1 && data[0] == 'M' && data[1] == 'Z' ? ".exe" : ".bin"), data,
                     "bytes written into " + target + " (" + name + ")");
                return As(key == "ntwritevirtualmemory" ? 0 : 1, ret);
            }
            case "createprocess": case "createprocessasuser": case "createprocessinternal":
            {
                int o = key == "createprocessasuser" ? 1 : 0;
                var app = Str(x[o]); var cmd = Str(x[o + 1]);
                var line = (cmd != "" ? cmd : app).Trim();
                var exe = line.StartsWith("\"") ? line.Split('"')[1] : line.Split(' ')[0];
                long h = NewHandle(Base(exe) == "" ? "process" : Base(exe)), th = NewHandle("thread"), pid = 4000 + h;
                SetFields(a, o + 9, "hProcess", h, "hThread", th, "dwProcessId", pid, "dwThreadId", pid + 4);
                Ev(api, new[] { line }, "process", "process_create", (N(x[o + 5]) & 4) != 0 ? "suspended" : "would run (recorded, not run)",
                   "command_line", line);
                return As(1, ret);
            }
            case "openprocess":
                r = NewHandle("pid " + N(x[2]));
                Ev(api, a.Select(Show).ToArray(), "process", "", "a handle to process " + N(x[2]));
                return As(r, ret);
            case "ntunmapviewofsection": case "zwunmapviewofsection":
                Ev(api, new[] { Proc(x[0]), Show(x[1]) }, "process", "", "unmaps the image of another process (hollowing)");
                return As(0, ret);
            case "resumethread": case "ntresumethread": case "setthreadcontext": case "getthreadcontext":
            case "wow64setthreadcontext": case "wow64getthreadcontext": case "ntsetcontextthread": case "ntgetcontextthread":
            case "suspendthread":
                Ev(api, a.Select(Show).ToArray(), "process", "", "");
                return As(key.StartsWith("nt") ? 0 : 1, ret);
            case "loadlibrary": case "loadlibraryex": case "getmodulehandle": case "ldrloaddll":
            {
                var mod = Base(Str(x[0])).ToLowerInvariant();
                if (mod == "") mod = "module";
                if (!Mods.TryGetValue(mod, out r)) { r = 0x70000000 + 0x100000 * Mods.Count; Mods[mod] = r; }
                Ev(api, new[] { mod }, "loading", "module_load", "", "path", mod);
                return As(r, ret);
            }
            case "getprocaddress":
            {
                var fn = Str(x[1]);
                var mod = Mods.Where(kv => kv.Value == N(x[0])).Select(kv => kv.Key).FirstOrDefault() ?? "module";
                if (mod.EndsWith(".dll")) mod = mod.Substring(0, mod.Length - 4);
                r = NextFunc; NextFunc += 0x10;
                Funcs[r] = mod + "." + fn;
                Ev(api, new[] { mod, fn }, "loading", "", "0x" + r.ToString("x"));
                return As(r, ret);
            }
            case "winexec": case "shellexecute": case "system": case "_wsystem":
            {
                var line = string.Join(" ", a.Where(v => v is string || v is StringBuilder).Select(Str).Where(s => s != "" && s.ToLower() != "open"));
                Ev(api, new[] { line }, "process", "process_create", "would run (recorded, not run)", "command_line", line);
                return As(33, ret);
            }
            case "urldownloadtofile": case "urldownloadtocachefile":
            {
                var url = Str(x[1]);
                Ev(api, new[] { url, Str(x[2]) }, "network", "http_request", "the network is not there: nothing was fetched", "url", url);
                return As(0x80004005, ret);
            }
            case "sleep": case "sleepex":
                Ev(api, new[] { Show(x[0]) + " ms" }, "anti-analysis", "", "skipped");
                return As(0, ret);
            case "isdebuggerpresent": case "checkremotedebuggerpresent":
                Ev(api, a.Select(Show).ToArray(), "anti-analysis", "", "answered: no debugger");
                return As(key == "isdebuggerpresent" ? 0 : 1, ret);
            case "getcurrentprocess": return As(-1, ret);
            case "getcurrentprocessid": return As(4000, ret);
            case "getcurrentthreadid": return As(4004, ret);
            case "getlasterror": return As(0, ret);
            case "closehandle": case "virtualfree": case "heapfree": case "flushinstructioncache": case "freelibrary":
                return As(1, ret);
            case "waitforsingleobject": case "waitforsingleobjectex":
                Ev(api, a.Select(Show).ToArray(), "other", "", "answered at once");
                return As(0, ret);
        }
        if (ExecApis.Contains(key))
        {
            int idx;
            if (!ExecArg.TryGetValue(key, out idx)) idx = 0;
            var target = x[idx];
            var where = key.Contains("remote") || key == "ntcreatethreadex" || key == "queueuserapc" ? Proc(x[key == "ntcreatethreadex" ? 3 : key == "queueuserapc" ? 1 : 0]) : "self";
            if (key == "createthread" || key.StartsWith("createremotethread")) SetOut(a, key == "createthread" ? 5 : 6, 4004);
            var rest = a.Where((v, i) => i != idx).ToArray();
            if (target is Delegate)
            {
                Ev(api, a.Select(Show).ToArray(), "process", "", "would call back managed code (" + ((Delegate)target).Method.Name + "): not called");
                return As(1, ret);
            }
            long addr = N(target);
            if (addr != 0) return As(RunCode(api, addr, where, rest), ret);
            Ev(api, a.Select(Show).ToArray(), "process", "", "");
            return As(1, ret);
        }
        Ev(api, a.Select(Show).ToArray(), "other", "", "not modelled: answered 1");
        return As(1, ret);
    }

    // a delegate over a native function pointer (Marshal.GetDelegateForFunctionPointer): calling it never runs the
    // pointer, the model answers as for CreateThread
    public static object CallPtr(long addr, object[] args) { return RunCode("call through a function pointer", addr, "self", args ?? new object[0]); }
    public static Delegate FnPtr(IntPtr addr, Type t)
    {
        Ev("System.Runtime.InteropServices.Marshal.GetDelegateForFunctionPointer", new[] { "0x" + addr.ToInt64().ToString("x"), t == null ? "" : t.Name }, "memory", "",
           "a delegate over native code: calling it is recorded, not run");
        var inv = t.GetMethod("Invoke");
        var ps = inv.GetParameters().Select(p => System.Linq.Expressions.Expression.Parameter(p.ParameterType, p.Name)).ToArray();
        var arr = System.Linq.Expressions.Expression.NewArrayInit(typeof(object),
            ps.Select(p => (System.Linq.Expressions.Expression)System.Linq.Expressions.Expression.Convert(p, typeof(object))));
        System.Linq.Expressions.Expression call = System.Linq.Expressions.Expression.Call(typeof(H).GetMethod("CallPtr"),
            System.Linq.Expressions.Expression.Constant(addr.ToInt64()), arr);
        System.Linq.Expressions.Expression body = inv.ReturnType == typeof(void)
            ? (System.Linq.Expressions.Expression)System.Linq.Expressions.Expression.Block(call, System.Linq.Expressions.Expression.Empty())
            : System.Linq.Expressions.Expression.Convert(System.Linq.Expressions.Expression.Call(typeof(H).GetMethod("AsRet"),
                  System.Linq.Expressions.Expression.Call(typeof(H).GetMethod("N2"), call),
                  System.Linq.Expressions.Expression.Constant(inv.ReturnType, typeof(Type))), inv.ReturnType);
        return System.Linq.Expressions.Expression.Lambda(t, body, ps).Compile();
    }
    public static T FnPtrT<T>(IntPtr addr) { return (T)(object)FnPtr(addr, typeof(T)); }
    public static long N2(object o) { return o is long ? (long)o : N(o); }
    public static object AsRet(long v, Type t) { return As(v, t); }

    // ---------------------------------------------------------------- time and exit
    public static void Sleep(int ms) { Ev("System.Threading.Thread.Sleep", new[] { ms + " ms" }, "anti-analysis", "", "skipped"); }
    public static void SleepT(TimeSpan t) { Sleep((int)t.TotalMilliseconds); }
    public static void Exit(int code) { Ev("System.Environment.Exit", new[] { code.ToString() }, "process", "", "the sample ends itself"); throw new ExitRequested(); }
    public class ExitRequested : Exception { }

    // ---------------------------------------------------------------- the run
    public static int Main(string[] argv)
    {
        Out = argv[0];
        Directory.CreateDirectory(Out);
        AppDomain.CurrentDomain.AssemblyResolve += (s, e) =>
            e.Name.StartsWith("dtxnet,") ? typeof(H).Assembly : null;
        AppDomain.CurrentDomain.FirstChanceException += (s, e) =>
        {
            var x = e.Exception;
            if (x is DllNotFoundException || x is EntryPointNotFoundException)
                Ev("pinvoke", new[] { x.Message }, "loading", "", "a call into Windows (P/Invoke): not there on Mono, not run");
        };
        Save();
        var raw = File.ReadAllBytes(argv[1]);
        Assembly asm;
        try { asm = Assembly.Load(Rewriter.Rewrite(raw)); }
        catch (Exception e) { Ev("load", new[] { e.GetType().Name + ": " + e.Message }, "other", "", "Mono could not load the assembly"); return 2; }
        var ep = asm.EntryPoint;
        if (ep == null)
        {
            Ev("load", new[] { asm.FullName }, "other", "", "a library (no entry point): nothing to run on its own");
            return 3;
        }
        Ev("entry", new[] { ep.DeclaringType + "." + ep.Name }, "loading");
        try
        {
            var a = argv.Skip(2).ToArray();
            ep.Invoke(null, ep.GetParameters().Length == 0 ? null : new object[] { a });
        }
        catch (TargetInvocationException e) when (e.InnerException is ExitRequested) { }
        catch (Exception e)
        {
            var inner = e is TargetInvocationException && e.InnerException != null ? e.InnerException : e;
            Ev("exception", new[] { inner.GetType().Name + ": " + inner.Message }, "other", "exception", "the sample stopped here");
        }
        Save();
        return 0;
    }
}

// Every call of the table → the H method with the same stack shape (instance methods: `this` as first parameter).
public static class Rewriter
{
    static readonly Dictionary<string, string> Map = new Dictionary<string, string>
    {
        {"System.Reflection.Assembly System.Reflection.Assembly::Load(System.Byte[])", "Load"},
        {"System.Reflection.Assembly System.Reflection.Assembly::Load(System.Byte[],System.Byte[])", "Load2"},
        {"System.Reflection.Assembly System.AppDomain::Load(System.Byte[])", "AppDomainLoad"},
        {"System.Reflection.Assembly System.Reflection.Assembly::LoadFile(System.String)", "LoadFile"},
        {"System.Reflection.Assembly System.Reflection.Assembly::LoadFrom(System.String)", "LoadFile"},
        {"System.Diagnostics.Process System.Diagnostics.Process::Start(System.String)", "Start1"},
        {"System.Diagnostics.Process System.Diagnostics.Process::Start(System.String,System.String)", "Start2"},
        {"System.Diagnostics.Process System.Diagnostics.Process::Start(System.Diagnostics.ProcessStartInfo)", "StartInfo"},
        {"System.Boolean System.Diagnostics.Process::Start()", "StartSelf"},
        {"System.String System.Net.WebClient::DownloadString(System.String)", "DownloadString"},
        {"System.String System.Net.WebClient::DownloadString(System.Uri)", "DownloadStringU"},
        {"System.Byte[] System.Net.WebClient::DownloadData(System.String)", "DownloadData"},
        {"System.Byte[] System.Net.WebClient::DownloadData(System.Uri)", "DownloadDataU"},
        {"System.Void System.Net.WebClient::DownloadFile(System.String,System.String)", "DownloadFile"},
        {"System.Void System.Net.WebClient::DownloadFile(System.Uri,System.String)", "DownloadFileU"},
        {"System.Byte[] System.Net.WebClient::UploadValues(System.String,System.Collections.Specialized.NameValueCollection)", "UploadValues"},
        {"System.String System.Net.WebClient::UploadString(System.String,System.String)", "UploadString"},
        {"System.Net.WebRequest System.Net.WebRequest::Create(System.String)", "WebRequestCreate"},
        {"System.Net.WebRequest System.Net.WebRequest::Create(System.Uri)", "WebRequestCreateU"},
        {"System.Void System.IO.File::WriteAllBytes(System.String,System.Byte[])", "WriteAllBytes"},
        {"System.Void System.IO.File::WriteAllText(System.String,System.String)", "WriteAllText"},
        {"System.Void System.IO.File::WriteAllText(System.String,System.String,System.Text.Encoding)", "WriteAllText2"},
        {"System.Void System.IO.File::AppendAllText(System.String,System.String)", "AppendAllText"},
        {"System.Void System.IO.File::Copy(System.String,System.String)", "FileCopy"},
        {"System.Void System.IO.File::Copy(System.String,System.String,System.Boolean)", "FileCopy3"},
        {"System.Void System.IO.File::Delete(System.String)", "FileDelete"},
        {"System.Void Microsoft.Win32.RegistryKey::SetValue(System.String,System.Object)", "SetValue"},
        {"System.Void Microsoft.Win32.RegistryKey::SetValue(System.String,System.Object,Microsoft.Win32.RegistryValueKind)", "SetValue3"},
        {"System.Void System.Threading.Thread::Sleep(System.Int32)", "Sleep"},
        {"System.Void System.Threading.Thread::Sleep(System.TimeSpan)", "SleepT"},
        {"System.Void System.Environment::Exit(System.Int32)", "Exit"},
        {"System.Threading.Tasks.Task`1<System.String> System.Net.Http.HttpClient::GetStringAsync(System.String)", "HcGetString"},
        {"System.Threading.Tasks.Task`1<System.String> System.Net.Http.HttpClient::GetStringAsync(System.Uri)", "HcGetStringU"},
        {"System.Threading.Tasks.Task`1<System.Byte[]> System.Net.Http.HttpClient::GetByteArrayAsync(System.String)", "HcGetBytes"},
        {"System.Threading.Tasks.Task`1<System.Byte[]> System.Net.Http.HttpClient::GetByteArrayAsync(System.Uri)", "HcGetBytesU"},
        {"System.Threading.Tasks.Task`1<System.IO.Stream> System.Net.Http.HttpClient::GetStreamAsync(System.String)", "HcGetStream"},
        {"System.Threading.Tasks.Task`1<System.Net.Http.HttpResponseMessage> System.Net.Http.HttpClient::GetAsync(System.String)", "HcGet"},
        {"System.Threading.Tasks.Task`1<System.Net.Http.HttpResponseMessage> System.Net.Http.HttpClient::GetAsync(System.Uri)", "HcGetU"},
        {"System.Threading.Tasks.Task`1<System.Net.Http.HttpResponseMessage> System.Net.Http.HttpClient::PostAsync(System.String,System.Net.Http.HttpContent)", "HcPost"},
        {"System.Threading.Tasks.Task`1<System.Net.Http.HttpResponseMessage> System.Net.Http.HttpClient::PostAsync(System.Uri,System.Net.Http.HttpContent)", "HcPostU"},
        {"System.Threading.Tasks.Task`1<System.Net.Http.HttpResponseMessage> System.Net.Http.HttpClient::SendAsync(System.Net.Http.HttpRequestMessage)", "HcSend"},
        // reflection and delegates: a call made by name reaches the recorders too (H.Invoke looks it up)
        {"System.Object System.Reflection.MethodBase::Invoke(System.Object,System.Object[])", "Invoke"},
        {"System.Object System.Reflection.MethodInfo::Invoke(System.Object,System.Object[])", "Invoke"},
        {"System.Object System.Reflection.MethodBase::Invoke(System.Object,System.Reflection.BindingFlags,System.Reflection.Binder,System.Object[],System.Globalization.CultureInfo)", "Invoke5"},
        {"System.Object System.Type::InvokeMember(System.String,System.Reflection.BindingFlags,System.Reflection.Binder,System.Object,System.Object[])", "InvokeMember"},
        {"System.Delegate System.Delegate::CreateDelegate(System.Type,System.Reflection.MethodInfo)", "CreateDelegate"},
        {"System.Delegate System.Runtime.InteropServices.Marshal::GetDelegateForFunctionPointer(System.IntPtr,System.Type)", "FnPtr"},
    };

    // [DllImport] into these goes to the model (H.PInvoke); anything else (libc, Mono's own helpers) to Mono
    static bool Windows(string dll)
    {
        var d = (dll ?? "").ToLowerInvariant();
        if (d.EndsWith(".dll")) d = d.Substring(0, d.Length - 4);
        if (d.StartsWith("lib") || d.StartsWith("mono") || d.StartsWith("system.") || d == "__internal" || d.Contains(".so")) return false;
        return d.Length > 0;
    }

    // the extern's new body: object[] args (by-ref ones boxed), H.PInvoke, by-ref ones written back, the result
    static int Externs(ModuleDefinition mod, TypeDefinition t)
    {
        int n = 0;
        foreach (var m in t.Methods.Where(x => x.IsPInvokeImpl && x.PInvokeInfo != null && !x.HasBody).ToList())
        {
            var dll = m.PInvokeInfo.Module == null ? "" : m.PInvokeInfo.Module.Name;
            if (!Windows(dll) || m.HasGenericParameters || !m.IsStatic) continue;
            var entry = string.IsNullOrEmpty(m.PInvokeInfo.EntryPoint) ? m.Name : m.PInvokeInfo.EntryPoint;
            m.PInvokeInfo = null;
            m.IsPInvokeImpl = false;
            m.IsPreserveSig = false;
            m.ImplAttributes = Mono.Cecil.MethodImplAttributes.IL | Mono.Cecil.MethodImplAttributes.Managed;
            m.Body = new Mono.Cecil.Cil.MethodBody(m);
            m.Body.InitLocals = true;
            var arr = new VariableDefinition(mod.Import(typeof(object[])));
            var res = new VariableDefinition(mod.Import(typeof(object)));
            m.Body.Variables.Add(arr);
            m.Body.Variables.Add(res);
            var il = m.Body.GetILProcessor();
            var obj = mod.Import(typeof(object));
            il.Emit(OpCodes.Ldc_I4, m.Parameters.Count);
            il.Emit(OpCodes.Newarr, obj);
            il.Emit(OpCodes.Stloc, arr);
            for (int i = 0; i < m.Parameters.Count; i++)
            {
                var pt = m.Parameters[i].ParameterType;
                var bt = pt as ByReferenceType;
                var et = bt != null ? bt.ElementType : pt;
                il.Emit(OpCodes.Ldloc, arr);
                il.Emit(OpCodes.Ldc_I4, i);
                il.Emit(OpCodes.Ldarg, m.Parameters[i]);
                if (bt != null)
                {
                    if (et.IsValueType || et.IsGenericParameter) il.Emit(OpCodes.Ldobj, et); else il.Emit(OpCodes.Ldind_Ref);
                }
                if (et.IsPointer || et.IsFunctionPointer) { il.Emit(OpCodes.Conv_U8); il.Emit(OpCodes.Box, mod.TypeSystem.UInt64); }
                else if (et.IsValueType) il.Emit(OpCodes.Box, et);
                il.Emit(OpCodes.Stelem_Ref);
            }
            var rt = m.ReturnType;
            il.Emit(OpCodes.Ldstr, dll);
            il.Emit(OpCodes.Ldstr, entry);
            il.Emit(OpCodes.Ldloc, arr);
            if (rt.IsPointer || rt.IsFunctionPointer) il.Emit(OpCodes.Ldtoken, mod.TypeSystem.Int64);
            else il.Emit(OpCodes.Ldtoken, rt);
            il.Emit(OpCodes.Call, mod.Import(typeof(Type).GetMethod("GetTypeFromHandle")));
            il.Emit(OpCodes.Call, mod.Import(typeof(H).GetMethod("PInvoke")));
            il.Emit(OpCodes.Stloc, res);
            for (int i = 0; i < m.Parameters.Count; i++)
            {
                var bt = m.Parameters[i].ParameterType as ByReferenceType;
                if (bt == null || bt.ElementType.IsPointer) continue;
                var et = bt.ElementType;
                var skip = il.Create(OpCodes.Nop);
                il.Emit(OpCodes.Ldloc, arr);
                il.Emit(OpCodes.Ldc_I4, i);
                il.Emit(OpCodes.Ldelem_Ref);
                il.Emit(OpCodes.Brfalse, skip);           // null (a reference type left unset): nothing to write back
                il.Emit(OpCodes.Ldarg, m.Parameters[i]);
                il.Emit(OpCodes.Ldloc, arr);
                il.Emit(OpCodes.Ldc_I4, i);
                il.Emit(OpCodes.Ldelem_Ref);
                if (et.IsValueType) { il.Emit(OpCodes.Unbox_Any, et); il.Emit(OpCodes.Stobj, et); }
                else { il.Emit(OpCodes.Castclass, et); il.Emit(OpCodes.Stind_Ref); }
                il.Append(skip);
            }
            if (rt.MetadataType != MetadataType.Void)
            {
                il.Emit(OpCodes.Ldloc, res);
                if (rt.IsPointer || rt.IsFunctionPointer) { il.Emit(OpCodes.Unbox_Any, mod.TypeSystem.Int64); il.Emit(OpCodes.Conv_U); }
                else il.Emit(OpCodes.Unbox_Any, rt);
            }
            il.Emit(OpCodes.Ret);
            n++;
        }
        return n;
    }

    // the same key from reflection (MethodBase.Invoke, CreateDelegate): the recorder for it, or null
    public static MethodInfo HookFor(MethodBase m)
    {
        if (m == null || m.DeclaringType == null) return null;
        var ret = m is MethodInfo ? ((MethodInfo)m).ReturnType : typeof(void);
        string k = Name(ret) + " " + Name(m.DeclaringType) + "::" + m.Name + "(" +
                   string.Join(",", m.GetParameters().Select(p => Name(p.ParameterType))) + ")";
        string to;
        return Map.TryGetValue(k, out to) ? typeof(H).GetMethod(to) : null;
    }
    static string Name(Type t)
    {
        if (t == typeof(void)) return "System.Void";
        if (t.IsGenericType && !t.IsGenericTypeDefinition)
            return t.GetGenericTypeDefinition().FullName + "<" + string.Join(",", t.GetGenericArguments().Select(Name)) + ">";
        return (t.FullName ?? t.Name).Replace('+', '/');
    }

    static string Key(MethodReference m)
    {
        return m.ReturnType.FullName + " " + m.DeclaringType.FullName + "::" + m.Name + "(" +
               string.Join(",", m.Parameters.Select(p => p.ParameterType.FullName)) + ")";
    }

    public static byte[] Rewrite(byte[] raw)
    {
        AssemblyDefinition asm;
        try { asm = AssemblyDefinition.ReadAssembly(new MemoryStream(raw)); }
        catch (Exception) { return raw; }               // not something Cecil reads: loaded as it is
        int n = 0, pinv = 0;
        foreach (var mod in asm.Modules)
            foreach (var t in AllTypes(mod.Types).ToList())
            {
                foreach (var m in t.Methods.Where(x => x.HasBody))
                    foreach (var ins in m.Body.Instructions)
                    {
                        var r = ins.Operand as MethodReference;
                        if (r == null || (ins.OpCode != OpCodes.Call && ins.OpCode != OpCodes.Callvirt)) continue;
                        var gi = r as GenericInstanceMethod;
                        if (gi != null && r.Name == "GetDelegateForFunctionPointer"
                            && r.DeclaringType.FullName == "System.Runtime.InteropServices.Marshal")
                        {
                            var g = new GenericInstanceMethod(mod.Import(typeof(H).GetMethod("FnPtrT")));
                            g.GenericArguments.Add(gi.GenericArguments[0]);
                            ins.OpCode = OpCodes.Call;
                            ins.Operand = g;
                            n++;
                            continue;
                        }
                        string to;
                        if (!Map.TryGetValue(Key(r), out to)) continue;
                        ins.OpCode = OpCodes.Call;
                        ins.Operand = mod.Import(typeof(H).GetMethod(to));
                        n++;
                    }
                pinv += Externs(mod, t);
            }
        asm.Name.PublicKey = new byte[0];                // a rewritten strong-named assembly is no longer signed
        asm.Name.HasPublicKey = false;
        foreach (var mod in asm.Modules) mod.Attributes &= ~ModuleAttributes.StrongNameSigned;
        var o = new MemoryStream();
        asm.Write(o);
        H.Ev("rewrite", new[] { asm.Name.Name, n + " call(s) redirected", pinv + " P/Invoke extern(s) into Windows modelled" }, "loading");
        return o.ToArray();
    }

    static IEnumerable<TypeDefinition> AllTypes(IEnumerable<TypeDefinition> ts)
    {
        foreach (var t in ts)
        {
            yield return t;
            foreach (var n in AllTypes(t.NestedTypes)) yield return n;
        }
    }
}
