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
    static byte[] rewrite(byte[] cls) {
        ClassReader r = new ClassReader(cls);
        ClassWriter w = new ClassWriter(r, 0);
        final int[] n = {0};
        r.accept(new ClassVisitor(Opcodes.ASM9, w) {
            @Override public MethodVisitor visitMethod(int acc, String name, String desc, String sig, String[] ex) {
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
