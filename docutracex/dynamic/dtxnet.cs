// DocuTraceX — .NET in Dynamic: run an assembly on Mono with the calls that matter redirected to recorders.
//
// Before anything of the sample runs, its IL is rewritten (Mono.Cecil): every call to a method of the table below
// (Assembly.Load of bytes, Process.Start, WebClient / HttpClient / WebRequest, File writes, the registry,
// Thread.Sleep…) is pointed at a static method of H with the same stack shape. H records the call (events.json, in
// winmock's format), keeps what it carries (the bytes of an assembly it loads, a file it writes) and answers like a
// quiet Windows box (downloads return nothing: there is no network). An assembly loaded from bytes is dumped, then
// rewritten the same way before it is loaded, so every stage of a crypter chain runs under the recorders.
// Calls into Windows (P/Invoke) fail here (no kernel32): they are recorded from the exception, not run.
//
// Usage (inside the sandbox only): mono dtxnet.exe <out dir> <assembly> [arguments…]

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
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
    };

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
        int n = 0;
        foreach (var mod in asm.Modules)
            foreach (var t in AllTypes(mod.Types))
                foreach (var m in t.Methods.Where(x => x.HasBody))
                    foreach (var ins in m.Body.Instructions)
                    {
                        var r = ins.Operand as MethodReference;
                        if (r == null || (ins.OpCode != OpCodes.Call && ins.OpCode != OpCodes.Callvirt)) continue;
                        string to;
                        if (!Map.TryGetValue(Key(r), out to)) continue;
                        ins.OpCode = OpCodes.Call;
                        ins.Operand = mod.Import(typeof(H).GetMethod(to));
                        n++;
                    }
        asm.Name.PublicKey = new byte[0];                // a rewritten strong-named assembly is no longer signed
        asm.Name.HasPublicKey = false;
        foreach (var mod in asm.Modules) mod.Attributes &= ~ModuleAttributes.StrongNameSigned;
        var o = new MemoryStream();
        asm.Write(o);
        H.Ev("rewrite", new[] { asm.Name.Name, n + " call(s) redirected" }, "loading");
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
