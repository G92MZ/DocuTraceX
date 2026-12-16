// DocuTraceX — Java in Dynamic: a .jar runs on the JVM with this agent, which records what it does instead of doing it.
//
// Every class the sample loads (its own and those it defines from memory) is rewritten as it loads (ASM): calls to
// the methods of the table below go to static methods of DtxAgent with the same stack shape (instance methods: the
// object first). They record the call (events.json, in winmock's format) and keep what it carries — a class or jar
// built in memory, a file written — and answer like a quiet box with no network. Sockets are refused by a socket
// factory that records the address. Usage (inside the sandbox only):
//   java -javaagent:dtxagent.jar=<out dir> -jar sample.jar [arguments…]

import java.io.*;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.lang.reflect.Method;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.security.ProtectionDomain;
import java.util.*;
import org.objectweb.asm.*;

public final class DtxAgent {
    static String out = ".";
    static final List<String> events = new ArrayList<>();
    static final List<String> files = new ArrayList<>();
    static long kept;
    static int stage;

    // owner name desc → our method (same stack shape)
    static final Map<String, String[]> MAP = new HashMap<>();
    static void map(String owner, String name, String desc, String to, String toDesc) {
        MAP.put(owner + "." + name + desc, new String[] {to, toDesc});
    }
    static {
        String O = "Ljava/lang/Object;", S = "Ljava/lang/String;", C = "Ljava/lang/Class;";
        map("java/lang/Runtime", "exec", "(" + S + ")Ljava/lang/Process;", "exec1", "(Ljava/lang/Runtime;" + S + ")Ljava/lang/Process;");
        map("java/lang/Runtime", "exec", "([" + S + ")Ljava/lang/Process;", "execA", "(Ljava/lang/Runtime;[" + S + ")Ljava/lang/Process;");
        map("java/lang/ProcessBuilder", "start", "()Ljava/lang/Process;", "start", "(Ljava/lang/ProcessBuilder;)Ljava/lang/Process;");
        map("java/net/URL", "openStream", "()Ljava/io/InputStream;", "openStream", "(Ljava/net/URL;)Ljava/io/InputStream;");
        map("java/net/URL", "openConnection", "()Ljava/net/URLConnection;", "openConnection", "(Ljava/net/URL;)Ljava/net/URLConnection;");
        map("java/nio/file/Files", "write", "(Ljava/nio/file/Path;[B[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;", "filesWrite", "(Ljava/nio/file/Path;[B[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;");
        map("java/nio/file/Files", "writeString", "(Ljava/nio/file/Path;Ljava/lang/CharSequence;[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;", "filesWriteString", "(Ljava/nio/file/Path;Ljava/lang/CharSequence;[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;");
        map("java/io/FileOutputStream", "write", "([B)V", "fosWrite", "(Ljava/io/FileOutputStream;[B)V");
        map("java/io/FileOutputStream", "write", "([BII)V", "fosWrite3", "(Ljava/io/FileOutputStream;[BII)V");
        map("java/lang/Thread", "sleep", "(J)V", "sleep", "(J)V");
        map("java/lang/System", "exit", "(I)V", "exit", "(I)V");
        map("java/lang/Runtime", "halt", "(I)V", "halt", "(Ljava/lang/Runtime;I)V");
        // a class or a jar built in memory: kept, then defined for real (the transformer rewrites it too)
        String dc = "(" + S + "[BII)" + C;
        map("*", "defineClass", dc, "defineClass", "(Ljava/lang/ClassLoader;" + S + "[BII)" + C);
        map("java/lang/invoke/MethodHandles$Lookup", "defineClass", "([B)" + C, "lookupDefine", "(Ljava/lang/invoke/MethodHandles$Lookup;[B)" + C);
        // java.net.http (no network): the request is recorded, the call fails as with no connection
        map("java/net/http/HttpClient", "send", "(Ljava/net/http/HttpRequest;Ljava/net/http/HttpResponse$BodyHandler;)Ljava/net/http/HttpResponse;",
            "httpSend", "(Ljava/net/http/HttpClient;Ljava/net/http/HttpRequest;Ljava/net/http/HttpResponse$BodyHandler;)Ljava/net/http/HttpResponse;");
        map("java/net/http/HttpClient", "sendAsync", "(Ljava/net/http/HttpRequest;Ljava/net/http/HttpResponse$BodyHandler;)Ljava/util/concurrent/CompletableFuture;",
            "httpSendAsync", "(Ljava/net/http/HttpClient;Ljava/net/http/HttpRequest;Ljava/net/http/HttpResponse$BodyHandler;)Ljava/util/concurrent/CompletableFuture;");
        // files copied from a stream (a download saved) or from another file
        map("java/nio/file/Files", "copy", "(Ljava/io/InputStream;Ljava/nio/file/Path;[Ljava/nio/file/CopyOption;)J", "filesCopyIn", "(Ljava/io/InputStream;Ljava/nio/file/Path;[Ljava/nio/file/CopyOption;)J");
        map("java/nio/file/Files", "copy", "(Ljava/nio/file/Path;Ljava/nio/file/Path;[Ljava/nio/file/CopyOption;)Ljava/nio/file/Path;", "filesCopy", "(Ljava/nio/file/Path;Ljava/nio/file/Path;[Ljava/nio/file/CopyOption;)Ljava/nio/file/Path;");
        // native code: the DLL never loads on Linux; JNA's Windows calls go to the model (Win)
        map("java/lang/System", "loadLibrary", "(" + S + ")V", "loadLibrary", "(" + S + ")V");
        map("java/lang/System", "load", "(" + S + ")V", "loadFile", "(" + S + ")V");
        map("java/lang/Runtime", "loadLibrary", "(" + S + ")V", "rtLoadLibrary", "(Ljava/lang/Runtime;" + S + ")V");
        map("java/lang/Runtime", "load", "(" + S + ")V", "rtLoadFile", "(Ljava/lang/Runtime;" + S + ")V");
        for (String n : new String[] {"load", "loadLibrary"}) {
            for (String r : new String[] {"Lcom/sun/jna/Library;", O}) {
                map("com/sun/jna/Native", n, "(" + S + C + ")" + r, "jnaLoad", "(" + S + C + ")" + O);
                map("com/sun/jna/Native", n, "(" + S + C + "Ljava/util/Map;)" + r, "jnaLoadMap", "(" + S + C + "Ljava/util/Map;)" + O);
            }
        }
        map("com/sun/jna/Native", "register", "(" + S + ")V", "jnaRegister", "(" + S + ")V");
        map("com/sun/jna/Native", "register", "(" + C + S + ")V", "jnaRegister2", "(" + C + S + ")V");
        // reflection: a call made by name reaches the recorders too
        map("java/lang/reflect/Method", "invoke", "(" + O + "[" + O + ")" + O, "reflInvoke", "(Ljava/lang/reflect/Method;" + O + "[" + O + ")" + O);
    }

    static String j(String s) {
        if (s == null) return "null";
        if (s.length() > 4000) s = s.substring(0, 4000) + "…";
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.append('"').toString();
    }

    public static synchronized void ev(String api, String[] args, String cat, String op, String note, String... kv) {
        if (events.size() >= 20000) return;
        StringBuilder b = new StringBuilder("{\"api\":").append(j(api)).append(",\"args\":[");
        for (int i = 0; i < args.length; i++) b.append(i > 0 ? "," : "").append(j(args[i]));
        b.append("],\"cat\":").append(j(cat)).append(",\"op\":").append(j(op)).append(",\"note\":").append(j(note));
        for (int i = 0; i + 1 < kv.length; i += 2) b.append(",").append(j(kv[i])).append(":").append(j(kv[i + 1]));
        events.add(b.append("}").toString());
        save();
    }

    public static synchronized String keep(String folder, String name, byte[] data, String origin) {
        if (data == null || data.length == 0 || kept + data.length > (256L << 20)) return "";
        try {
            byte[] h = MessageDigest.getInstance("SHA-256").digest(data);
            StringBuilder hex = new StringBuilder();
            for (int i = 0; i < 4; i++) hex.append(String.format("%02x", h[i]));
            String base = new File(name == null ? "" : name.replace('\\', '/')).getName().replaceAll("[^A-Za-z0-9._ -]", "_");
            if (base.isEmpty()) base = "data.bin";
            if (base.length() > 80) base = base.substring(0, 80);
            String arc = folder + "/" + hex + "_" + base;
            File f = new File(new File(out, "files"), arc.substring(arc.indexOf('/') + 1));
            if (!f.exists()) {
                f.getParentFile().mkdirs();
                try (FileOutputStream o = new FileOutputStream(f)) { o.write(data); }
                kept += data.length;
                files.add("{\"arc\":" + j(arc) + ",\"origin\":" + j(origin) + "}");
            }
            save();
            return arc;
        } catch (Exception e) { return ""; }
    }

    static synchronized void save() {
        try (Writer w = new OutputStreamWriter(new FileOutputStream(new File(out, "events.json")), StandardCharsets.UTF_8)) {
            w.write("{\"events\":[" + String.join(",", events) + "],\"files\":[" + String.join(",", files) + "]}");
        } catch (IOException e) { }
    }

    // ---------------------------------------------------------------- processes
    static Process ran(String cmd, String api) {
        ev(api, new String[] {cmd}, "process", "process_create", "would run (recorded, not run)", "command_line", cmd);
        return null;
    }
    public static Process exec1(Runtime r, String c) { return ran(c, "java.lang.Runtime.exec"); }
    public static Process execA(Runtime r, String[] c) { return ran(String.join(" ", c), "java.lang.Runtime.exec"); }
    public static Process start(ProcessBuilder p) { return ran(String.join(" ", p.command()), "java.lang.ProcessBuilder.start"); }

    // ---------------------------------------------------------------- network (there is none)
    static void net(String api, String url) {
        ev(api, new String[] {url}, "network", "http_request", "the network is not there: nothing was fetched", "url", url);
    }
    public static InputStream openStream(URL u) throws IOException {
        if ("file".equals(u.getProtocol()) || "jar".equals(u.getProtocol())) return u.openStream();
        net("java.net.URL.openStream", u.toString());
        throw new IOException("no network in the sandbox");
    }
    public static URLConnection openConnection(URL u) throws IOException {
        if ("file".equals(u.getProtocol()) || "jar".equals(u.getProtocol())) return u.openConnection();
        net("java.net.URL.openConnection", u.toString());
        throw new IOException("no network in the sandbox");
    }

    // ---------------------------------------------------------------- files
    static void wrote(String api, String path, byte[] d) {
        String arc = keep("written", path, d, "file written by the sample: " + path);
        ev(api, new String[] {path, d.length + " bytes"}, "file", "file_write", arc, "path", path);
    }
    public static Path filesWrite(Path p, byte[] d, OpenOption... o) { wrote("java.nio.file.Files.write", p.toString(), d); return p; }
    public static Path filesWriteString(Path p, CharSequence s, OpenOption... o) {
        wrote("java.nio.file.Files.writeString", p.toString(), s.toString().getBytes(StandardCharsets.UTF_8)); return p; }
    static final Map<FileOutputStream, String> fos = Collections.synchronizedMap(new WeakHashMap<>());
    static String fosPath(FileOutputStream f) {
        try {
            java.lang.reflect.Field pf = FileOutputStream.class.getDeclaredField("path");
            pf.setAccessible(true);
            Object v = pf.get(f);
            return v == null ? "?" : v.toString();
        } catch (Exception e) { return "?"; }
    }
    public static void fosWrite(FileOutputStream f, byte[] d) throws IOException { fosWrite3(f, d, 0, d.length); }
    public static void fosWrite3(FileOutputStream f, byte[] d, int off, int len) throws IOException {
        wrote("java.io.FileOutputStream.write", fosPath(f), Arrays.copyOfRange(d, off, off + len));
    }

    // ---------------------------------------------------------------- java.net.http, Files.copy
    public static java.net.http.HttpResponse<?> httpSend(java.net.http.HttpClient c, java.net.http.HttpRequest r,
                                                         java.net.http.HttpResponse.BodyHandler<?> h) throws IOException {
        ev("java.net.http.HttpClient.send", new String[] {r.method() + " " + r.uri()}, "network", "http_request",
           "the network is not there: nothing was fetched", "url", String.valueOf(r.uri()));
        throw new IOException("no network in the sandbox");
    }
    public static java.util.concurrent.CompletableFuture<?> httpSendAsync(java.net.http.HttpClient c, java.net.http.HttpRequest r,
                                                                         java.net.http.HttpResponse.BodyHandler<?> h) {
        ev("java.net.http.HttpClient.sendAsync", new String[] {r.method() + " " + r.uri()}, "network", "http_request",
           "the network is not there: nothing was fetched", "url", String.valueOf(r.uri()));
        return java.util.concurrent.CompletableFuture.failedFuture(new IOException("no network in the sandbox"));
    }
    public static long filesCopyIn(InputStream in, Path p, CopyOption... o) throws IOException {
        byte[] d = in == null ? new byte[0] : in.readAllBytes();
        wrote("java.nio.file.Files.copy", p.toString(), d);
        return d.length;
    }
    public static Path filesCopy(Path a, Path b, CopyOption... o) {
        ev("java.nio.file.Files.copy", new String[] {a.toString(), b.toString()}, "file", "file_write", "", "path", b.toString());
        return b;
    }

    // ---------------------------------------------------------------- reflection
    public static Object reflInvoke(Method m, Object target, Object[] args) throws Exception {
        String owner = m.getDeclaringClass().getName().replace('.', '/');
        String desc = org.objectweb.asm.Type.getMethodDescriptor(m);
        String[] to = MAP.get(owner + "." + m.getName() + desc);
        if (to == null && !java.lang.reflect.Modifier.isStatic(m.getModifiers())) to = MAP.get("*." + m.getName() + desc);
        if (to == null || to[0].equals("reflInvoke")) return m.invoke(target, args);
        ev("java.lang.reflect.Method.invoke", new String[] {m.getDeclaringClass().getName() + "." + m.getName()},
           "loading", "", "called by reflection: through the recorders");
        Method hook = null;
        for (Method h : DtxAgent.class.getMethods())
            if (h.getName().equals(to[0]) && org.objectweb.asm.Type.getMethodDescriptor(h).equals(to[1])) hook = h;
        if (hook == null) return m.invoke(target, args);
        List<Object> a = new ArrayList<>();
        if (!java.lang.reflect.Modifier.isStatic(m.getModifiers())) a.add(target);
        if (args != null) a.addAll(Arrays.asList(args));
        Object[] call = a.toArray();
        if (hook.isVarArgs() && call.length == hook.getParameterCount() - 1)           // the empty options array
            call = Arrays.copyOf(call, call.length + 1);
        try { return hook.invoke(null, call); }
        catch (java.lang.reflect.InvocationTargetException e) {
            Throwable c = e.getCause();
            if (c instanceof Exception) throw (Exception) c;
            throw e;
        }
    }

    // ---------------------------------------------------------------- time and exit
    public static void sleep(long ms) { ev("java.lang.Thread.sleep", new String[] {ms + " ms"}, "anti-analysis", "", "skipped"); }
    public static void exit(int c) { ev("java.lang.System.exit", new String[] {"" + c}, "process", "", "the sample ends itself"); save(); Runtime.getRuntime().halt(0); }
    public static void halt(Runtime r, int c) { exit(c); }

    // ---------------------------------------------------------------- classes built in memory
    static Method define;
    public static Class<?> defineClass(ClassLoader cl, String name, byte[] b, int off, int len) throws Exception {
        byte[] code = Arrays.copyOfRange(b, off, off + len);
        String arc = keep("loaded", (name == null ? "class" + (++stage) : name.replace('.', '_')) + ".class", code,
                          "a class it defines from memory");
        ev("java.lang.ClassLoader.defineClass", new String[] {name == null ? "?" : name, len + " bytes"}, "loading", "",
           "a class built in memory: kept" + (arc.isEmpty() ? "" : " (" + arc + ")") + ", run under the recorders");
        if (define == null) {
            define = ClassLoader.class.getDeclaredMethod("defineClass", String.class, byte[].class, int.class, int.class);
            define.setAccessible(true);
        }
        return (Class<?>) define.invoke(cl, name, b, off, len);
    }
    public static Class<?> lookupDefine(java.lang.invoke.MethodHandles.Lookup l, byte[] b) throws Exception {
        keep("loaded", "lookup" + (++stage) + ".class", b, "a class it defines from memory (Lookup.defineClass)");
        ev("java.lang.invoke.MethodHandles.Lookup.defineClass", new String[] {b.length + " bytes"}, "loading", "", "kept");
        return l.defineClass(b);
    }

    // ---------------------------------------------------------------- the rewriter
    // ---------------------------------------------------------------- native code (JNI, JNA)
    public static void loadLibrary(String lib) {
        ev("java.lang.System.loadLibrary", new String[] {lib}, "loading", "module_load",
           "a native library (JNI): never loaded on Linux; its native methods are answered by the model", "path", lib);
    }
    public static void loadFile(String path) {
        File f = new File(path == null ? "" : path);
        String arc = "";
        try { if (f.isFile() && f.length() < (64 << 20)) arc = keep("native", f.getName(), Files.readAllBytes(f.toPath()), "the native library it loads: " + path); }
        catch (IOException e) { }
        ev("java.lang.System.load", new String[] {path}, "loading", "module_load",
           "a native library (JNI): never loaded" + (arc.isEmpty() ? "" : "; kept (" + arc + ")"), "path", path);
    }
    public static void rtLoadLibrary(Runtime r, String lib) { loadLibrary(lib); }
    public static void rtLoadFile(Runtime r, String p) { loadFile(p); }
    static final Map<String, String> registered = new HashMap<>();
    public static void jnaRegister(String lib) {
        ev("com.sun.jna.Native.register", new String[] {lib}, "loading", "module_load", "JNA direct mapping: its native methods go to the model");
    }
    public static void jnaRegister2(Class<?> c, String lib) { registered.put(c.getName(), lib); jnaRegister(lib); }
    public static Object jnaLoadMap(String lib, Class<?> iface, Map<?, ?> opts) { return jnaLoad(lib, iface); }
    public static Object jnaLoad(String lib, Class<?> iface) {
        ev("com.sun.jna.Native.load", new String[] {lib, iface == null ? "?" : iface.getName()}, "loading", "module_load",
           "JNA: every call of " + (iface == null ? "the interface" : iface.getSimpleName()) + " goes to the model of " + lib, "path", lib);
        return java.lang.reflect.Proxy.newProxyInstance(iface.getClassLoader(), new Class<?>[] {iface}, (proxy, m, a) -> {
            if (m.getDeclaringClass() == Object.class) {
                switch (m.getName()) {
                    case "hashCode": return System.identityHashCode(proxy);
                    case "equals": return proxy == a[0];
                    default: return "JNA(" + lib + ")";
                }
            }
            return Win.call(lib, m.getName(), a == null ? new Object[0] : a, m.getReturnType());
        });
    }
    // a JNI native method (its DLL is not there): a JNA direct mapping of a Windows API goes to the model, anything
    // else is recorded with its arguments (a byte[] it hands over is kept) and answered with a default value
    public static Object nativeCall(String cls, String name, String desc, Object[] a) {
        String lib = registered.get(cls.replace('/', '.'));
        org.objectweb.asm.Type ret = org.objectweb.asm.Type.getReturnType(desc);
        Class<?> rc = Win.cls(ret);
        if (lib != null || Win.knows(name)) return Win.call(lib == null ? "kernel32" : lib, name, a, rc);
        List<String> shown = new ArrayList<>();
        for (Object o : a) {
            if (o instanceof byte[]) {
                byte[] b = (byte[]) o;
                String arc = keep("native", cls.replace('/', '_') + "_" + name + ".bin", b, "bytes handed to the native method " + name);
                shown.add(b.length + " bytes" + (arc.isEmpty() ? "" : " (" + arc + ")"));
            } else shown.add(Win.show(o));
        }
        ev("jni." + cls.replace('/', '.') + "." + name, shown.toArray(new String[0]), "loading", "",
           "a native method (JNI): its DLL never loads here; answered with a default value");
        return Win.as(0, rc);
    }

    // a small model of the Windows API for JNA / JNI calls (memory, threads, processes), as winmock / the .NET model
    static final class Win {
        static long nextAddr = 0x20000000L, nextHandle = 0x100;
        static final TreeMap<Long, byte[]> mem = new TreeMap<>();
        static final Map<Long, String> handles = new HashMap<>();
        static final Set<String> KNOWN = new HashSet<>(Arrays.asList("virtualalloc", "virtualallocex", "localalloc",
            "globalalloc", "heapalloc", "virtualprotect", "virtualprotectex", "rtlmovememory", "rtlcopymemory", "copymemory",
            "writeprocessmemory", "ntwritevirtualmemory", "createthread", "createremotethread", "ntcreatethreadex",
            "queueuserapc", "ntqueueapcthread", "createprocess", "openprocess", "loadlibrary", "getprocaddress",
            "getmodulehandle", "resumethread", "setthreadcontext", "waitforsingleobject", "closehandle",
            "shellexecute", "winexec", "regsetvalueex", "regcreatekeyex", "urldownloadtofile", "sleep"));
        static String key(String n) {
            String k = n.toLowerCase(Locale.ROOT);
            if ((k.endsWith("a") || k.endsWith("w")) && KNOWN.contains(k.substring(0, k.length() - 1))) k = k.substring(0, k.length() - 1);
            return k;
        }
        static boolean knows(String n) { return KNOWN.contains(key(n)); }
        static long n(Object o) {
            if (o == null) return 0;
            if (o instanceof Number) return ((Number) o).longValue();
            if (o instanceof Boolean) return ((Boolean) o) ? 1 : 0;
            try {                                   // a JNA Pointer / PointerType: its address
                for (Class<?> c = o.getClass(); c != null; c = c.getSuperclass())
                    for (String f : new String[] {"peer", "pointer"}) {
                        try {
                            java.lang.reflect.Field fl = c.getDeclaredField(f);
                            fl.setAccessible(true);
                            Object v = fl.get(o);
                            return v instanceof Number ? ((Number) v).longValue() : n(v);
                        } catch (NoSuchFieldException e) { }
                    }
            } catch (Exception e) { }
            return 0;
        }
        static String str(Object o) {
            if (o == null) return "";
            if (o instanceof String) return (String) o;
            if (o instanceof char[]) return new String((char[]) o);
            String c = o.getClass().getName();
            return c.endsWith("WString") ? o.toString() : "";
        }
        static String show(Object o) {
            if (o == null) return "null";
            if (o instanceof byte[]) return ((byte[]) o).length + " bytes";
            if (o instanceof Number) {
                long v = ((Number) o).longValue();
                return handles.containsKey(v) ? handles.get(v) : (v > 0xFFFF ? "0x" + Long.toHexString(v) : String.valueOf(v));
            }
            String s = str(o);
            return s.isEmpty() ? o.getClass().getSimpleName() : s;
        }
        static Class<?> cls(org.objectweb.asm.Type t) {
            switch (t.getSort()) {
                case org.objectweb.asm.Type.VOID: return void.class;
                case org.objectweb.asm.Type.BOOLEAN: return boolean.class;
                case org.objectweb.asm.Type.INT: return int.class;
                case org.objectweb.asm.Type.LONG: return long.class;
                case org.objectweb.asm.Type.SHORT: return short.class;
                case org.objectweb.asm.Type.BYTE: return byte.class;
                case org.objectweb.asm.Type.CHAR: return char.class;
                case org.objectweb.asm.Type.FLOAT: return float.class;
                case org.objectweb.asm.Type.DOUBLE: return double.class;
                default: return Object.class;
            }
        }
        static Object as(long v, Class<?> rc) {
            if (rc == void.class || rc == Void.class) return null;
            if (rc == boolean.class || rc == Boolean.class) return v != 0;
            if (rc == int.class || rc == Integer.class) return (int) v;
            if (rc == long.class || rc == Long.class) return v;
            if (rc == short.class || rc == Short.class) return (short) v;
            if (rc == byte.class || rc == Byte.class) return (byte) v;
            if (rc == char.class || rc == Character.class) return (char) v;
            if (rc == float.class || rc == Float.class) return (float) v;
            if (rc == double.class || rc == Double.class) return (double) v;
            if (rc.getName().startsWith("com.sun.jna.") && v != 0) {
                try { return rc.getConstructor(long.class).newInstance(v); } catch (Exception e) { return null; }
            }
            return null;
        }
        static long alloc(long size, String where) {
            long a = nextAddr;
            nextAddr += Math.max(0x1000, (size + 0xFFF) & ~0xFFFL);
            if (where.equals("self")) mem.put(a, new byte[(int) Math.min(Math.max(size, 1), 64 << 20)]);
            return a;
        }
        static boolean write(long addr, byte[] d) {
            Map.Entry<Long, byte[]> e = mem.floorEntry(addr);
            if (e == null || addr - e.getKey() + d.length > e.getValue().length) return false;
            System.arraycopy(d, 0, e.getValue(), (int) (addr - e.getKey()), d.length);
            return true;
        }
        static byte[] read(long addr) {
            Map.Entry<Long, byte[]> e = mem.floorEntry(addr);
            if (e == null || addr - e.getKey() >= e.getValue().length) return new byte[0];
            byte[] b = Arrays.copyOfRange(e.getValue(), (int) (addr - e.getKey()), e.getValue().length);
            int end = b.length;
            while (end > 0 && b[end - 1] == 0) end--;
            return Arrays.copyOf(b, end);
        }
        static byte[] data(Object o, long len) {
            if (o instanceof byte[]) {
                byte[] b = (byte[]) o;
                return len > 0 && len < b.length ? Arrays.copyOf(b, (int) len) : b;
            }
            long a = n(o);
            byte[] r = read(a);
            return len > 0 && len < r.length ? Arrays.copyOf(r, (int) len) : r;
        }
        static long handle(String what) { long h = nextHandle; nextHandle += 4; handles.put(h, what); return h; }
        static String proc(Object o) {
            long v = n(o);
            return v == -1 || v == 0xFFFFFFFFL || v == 0 ? "self" : handles.getOrDefault(v, "process 0x" + Long.toHexString(v));
        }
        static long runCode(String api, long addr, String where) {
            byte[] code = where.equals("self") ? read(addr) : new byte[0];
            String arc = code.length == 0 ? "" : keep("native", "code_at_" + Long.toHexString(addr)
                + (code.length > 1 && code[0] == 'M' && code[1] == 'Z' ? ".exe" : ".bin"), code, "code it would run through " + api);
            ev(api, new String[] {"0x" + Long.toHexString(addr)}, "memory", "", "would run " + code.length + " bytes of code"
               + (where.equals("self") ? "" : " in " + where) + " (not run: kept" + (arc.isEmpty() ? "" : ", " + arc) + ")");
            return handle("thread");
        }
        static Object call(String lib, String name, Object[] a, Class<?> rc) {
            String l = lib == null ? "" : lib.toLowerCase(Locale.ROOT).replaceAll("\\.dll$", "");
            String api = l + "." + name, k = key(name);
            Object[] x = Arrays.copyOf(a, Math.max(a.length, 12));
            List<String> shown = new ArrayList<>();
            for (Object o : a) shown.add(show(o));
            String[] args = shown.toArray(new String[0]);
            long r;
            switch (k) {
                case "virtualalloc": case "localalloc": case "globalalloc": case "heapalloc":
                    r = alloc(n(x[k.equals("heapalloc") ? 2 : 1]), "self");
                    ev(api, args, "memory", "", "0x" + Long.toHexString(r));
                    return as(r, rc);
                case "virtualallocex":
                    r = alloc(n(x[2]), proc(x[0]));
                    ev(api, args, "memory", "", "in " + proc(x[0]) + ": 0x" + Long.toHexString(r));
                    return as(r, rc);
                case "virtualprotect": case "virtualprotectex": {
                    long prot = n(x[k.equals("virtualprotect") ? 2 : 3]);
                    ev(api, args, "memory", "", (prot & 0xF0) != 0 ? "made executable (in the model only)" : "");
                    return as(1, rc);
                }
                case "rtlmovememory": case "rtlcopymemory": case "copymemory": {
                    byte[] d = data(x[1], n(x[2]));
                    boolean ok = write(n(x[0]), d);
                    ev(api, new String[] {show(x[0]), d.length + " bytes"}, "memory", "", ok ? "" : "outside the model's memory: not written");
                    return as(n(x[0]), rc);
                }
                case "writeprocessmemory": case "ntwritevirtualmemory": {
                    byte[] d = data(x[2], n(x[3]));
                    String t = proc(x[0]);
                    if (t.equals("self")) write(n(x[1]), d);
                    keep("native", "written_into_" + t.replace(' ', '_') + ".bin", d, "bytes written into " + t + " (" + name + ")");
                    ev(api, new String[] {t, show(x[1]), d.length + " bytes"}, "process", "",
                       t.equals("self") ? "writes into its own memory" : "writes " + d.length + " bytes into another process (" + t + ")");
                    return as(k.equals("ntwritevirtualmemory") ? 0 : 1, rc);
                }
                case "createthread": return as(runCode(api, n(x[2]), "self"), rc);
                case "createremotethread": return as(runCode(api, n(x[3]), proc(x[0])), rc);
                case "ntcreatethreadex": return as(runCode(api, n(x[4]), proc(x[3])) * 0, rc);
                case "queueuserapc": case "ntqueueapcthread": return as(runCode(api, n(x[k.equals("queueuserapc") ? 0 : 1]), "a thread") > 0 ? 1 : 0, rc);
                case "createprocess": {
                    String line = (str(x[1]).isEmpty() ? str(x[0]) : str(x[1])).trim();
                    ev(api, new String[] {line}, "process", "process_create", (n(x[5]) & 4) != 0 ? "suspended" : "would run (recorded, not run)",
                       "command_line", line);
                    return as(1, rc);
                }
                case "shellexecute": {
                    String line = (str(x[2]) + " " + str(x[3])).trim();
                    ev(api, new String[] {line}, "process", "process_create", "would run (recorded, not run)", "command_line", line);
                    return as(42, rc);
                }
                case "winexec": {
                    ev(api, new String[] {str(x[0])}, "process", "process_create", "would run (recorded, not run)", "command_line", str(x[0]));
                    return as(33, rc);
                }
                case "urldownloadtofile": {
                    ev(api, new String[] {str(x[1]), str(x[2])}, "network", "http_request", "the network is not there: nothing was fetched", "url", str(x[1]));
                    return as(0, rc);
                }
                case "openprocess":
                    r = handle("pid " + n(x[2]));
                    ev(api, args, "process", "", "a handle to process " + n(x[2]));
                    return as(r, rc);
                case "loadlibrary": case "getmodulehandle":
                    r = handle(str(x[0]).isEmpty() ? "module" : str(x[0]));
                    ev(api, args, "loading", "module_load", "", "path", str(x[0]));
                    return as(r, rc);
                case "getprocaddress":
                    r = handle(show(x[0]) + "!" + str(x[1]));
                    ev(api, args, "loading", "", "");
                    return as(r, rc);
                case "regsetvalueex": {
                    String path = show(x[0]) + "\\" + str(x[1]);
                    ev(api, new String[] {path}, "registry", "reg_write_value", "", "path", path);
                    return as(0, rc);
                }
                case "sleep":
                    ev(api, args, "anti-analysis", "", "skipped");
                    return as(0, rc);
                default:
                    ev(api, args, "loading", "", "a Windows call through JNA / JNI: recorded, answered with a default value");
                    return as(k.startsWith("close") || k.startsWith("wait") ? 0 : 1, rc);
            }
        }
    }

    // a native method gets a body: its arguments boxed into Object[], nativeCall, the result unboxed
    static void nativeBody(MethodVisitor mv, int acc, String owner, String name, String desc) {
        org.objectweb.asm.Type[] at = org.objectweb.asm.Type.getArgumentTypes(desc);
        org.objectweb.asm.Type rt = org.objectweb.asm.Type.getReturnType(desc);
        mv.visitCode();
        mv.visitLdcInsn(owner);
        mv.visitLdcInsn(name);
        mv.visitLdcInsn(desc);
        mv.visitLdcInsn(at.length);
        mv.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/Object");
        int slot = (acc & Opcodes.ACC_STATIC) != 0 ? 0 : 1;
        for (int i = 0; i < at.length; i++) {
            mv.visitInsn(Opcodes.DUP);
            mv.visitLdcInsn(i);
            mv.visitVarInsn(at[i].getOpcode(Opcodes.ILOAD), slot);
            box(mv, at[i]);
            mv.visitInsn(Opcodes.AASTORE);
            slot += at[i].getSize();
        }
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "DtxAgent", "nativeCall",
                           "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/Object;", false);
        if (rt.getSort() == org.objectweb.asm.Type.VOID) {
            mv.visitInsn(Opcodes.POP);
            mv.visitInsn(Opcodes.RETURN);
        } else {
            unbox(mv, rt);
            mv.visitInsn(rt.getOpcode(Opcodes.IRETURN));
        }
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }
    static final String[][] BOX = {
        {"Z", "java/lang/Boolean", "booleanValue"}, {"C", "java/lang/Character", "charValue"},
        {"B", "java/lang/Byte", "byteValue"}, {"S", "java/lang/Short", "shortValue"}, {"I", "java/lang/Integer", "intValue"},
        {"J", "java/lang/Long", "longValue"}, {"F", "java/lang/Float", "floatValue"}, {"D", "java/lang/Double", "doubleValue"}};
    static void box(MethodVisitor mv, org.objectweb.asm.Type t) {
        for (String[] b : BOX)
            if (t.getDescriptor().equals(b[0])) {
                mv.visitMethodInsn(Opcodes.INVOKESTATIC, b[1], "valueOf", "(" + b[0] + ")L" + b[1] + ";", false);
                return;
            }
    }
    static void unbox(MethodVisitor mv, org.objectweb.asm.Type t) {
        for (String[] b : BOX)
            if (t.getDescriptor().equals(b[0])) {
                mv.visitTypeInsn(Opcodes.CHECKCAST, b[1]);
                mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, b[1], b[2], "()" + b[0], false);
                return;
            }
        mv.visitTypeInsn(Opcodes.CHECKCAST, t.getInternalName());
    }

    static byte[] rewrite(byte[] cls) {
        ClassReader r = new ClassReader(cls);
        ClassWriter w = new ClassWriter(r, ClassWriter.COMPUTE_MAXS);
        final int[] n = {0};
        final String owner = r.getClassName();
        r.accept(new ClassVisitor(Opcodes.ASM9, w) {
            @Override public MethodVisitor visitMethod(int acc, String name, String desc, String sig, String[] ex) {
                if ((acc & Opcodes.ACC_NATIVE) != 0) {         // JNI: a body that asks the model
                    n[0]++;
                    nativeBody(super.visitMethod(acc & ~Opcodes.ACC_NATIVE, name, desc, sig, ex), acc, owner, name, desc);
                    return null;
                }
                return new MethodVisitor(Opcodes.ASM9, super.visitMethod(acc, name, desc, sig, ex)) {
                    @Override public void visitMethodInsn(int op, String owner, String nm, String d, boolean itf) {
                        String[] to = MAP.get(owner + "." + nm + d);
                        if (to == null && op != Opcodes.INVOKESTATIC) to = MAP.get("*." + nm + d);
                        if (to != null) {
                            n[0]++;
                            super.visitMethodInsn(Opcodes.INVOKESTATIC, "DtxAgent", to[0], to[1], false);
                        } else super.visitMethodInsn(op, owner, nm, d, itf);
                    }
                };
            }
        }, 0);
        if (n[0] > 0) ev("rewrite", new String[] {r.getClassName(), n[0] + " call(s) redirected"}, "loading", "", "");
        return w.toByteArray();
    }

    public static void premain(String args, Instrumentation inst) {
        out = args == null || args.isEmpty() ? "." : args;
        try {                                   // the real defineClass / FileOutputStream.path, reached by reflection
            Module me = DtxAgent.class.getModule();
            inst.redefineModule(Object.class.getModule(), Set.of(), Map.of(),
                                Map.of("java.lang", Set.of(me), "java.io", Set.of(me)), Set.of(), Map.of());
        } catch (Exception e) { }
        new File(out).mkdirs();
        save();
        try {                                   // sockets: the address is recorded, the connection refused
            Socket.setSocketImplFactory(NoNet::new);
        } catch (Exception e) { }
        inst.addTransformer(new ClassFileTransformer() {
            @Override public byte[] transform(ClassLoader cl, String name, Class<?> c, ProtectionDomain pd, byte[] b) {
                if (cl == null || name == null || name.startsWith("DtxAgent") || name.startsWith("org/objectweb/asm/")
                    || name.startsWith("java/") || name.startsWith("javax/") || name.startsWith("jdk/")
                    || name.startsWith("sun/") || name.startsWith("com/sun/")) return null;
                try { return rewrite(b); } catch (Throwable t) {
                    ev("rewrite", new String[] {name, t.toString()}, "other", "", "not rewritten: runs as it is");
                    return null;
                }
            }
        });
        Thread.setDefaultUncaughtExceptionHandler((t, e) ->
            ev("exception", new String[] {e.toString()}, "other", "exception", "the sample stopped here"));
        Runtime.getRuntime().addShutdownHook(new Thread(DtxAgent::save));
    }

    static final class NoNet extends SocketImpl {
        IOException no(String where) {
            ev("java.net.Socket.connect", new String[] {where}, "network", "connect",
               "the network is not there: the connection was refused", "url", where);
            return new IOException("no network in the sandbox");
        }
        @Override protected void create(boolean stream) { }
        @Override protected void connect(String host, int port) throws IOException { throw no(host + ":" + port); }
        @Override protected void connect(InetAddress a, int port) throws IOException { throw no(a.getHostAddress() + ":" + port); }
        @Override protected void connect(SocketAddress a, int t) throws IOException {
            if (a instanceof InetSocketAddress) {
                InetSocketAddress i = (InetSocketAddress) a;
                throw no(i.getHostString() + ":" + i.getPort());
            }
            throw no(String.valueOf(a));
        }
        @Override protected void bind(InetAddress h, int p) throws IOException { throw new IOException("no network"); }
        @Override protected void listen(int b) throws IOException { throw new IOException("no network"); }
        @Override protected void accept(SocketImpl s) throws IOException { throw new IOException("no network"); }
        @Override protected InputStream getInputStream() throws IOException { throw new IOException("no network"); }
        @Override protected OutputStream getOutputStream() throws IOException { throw new IOException("no network"); }
        @Override protected int available() { return 0; }
        @Override protected void close() { }
        @Override protected void sendUrgentData(int d) throws IOException { throw new IOException("no network"); }
        @Override public void setOption(int o, Object v) { }
        @Override public Object getOption(int o) { return null; }
    }
}
