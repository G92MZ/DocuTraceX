# Java

`.jar` `.war` `.ear` `.class` `.jsp`. Archives are extracted and every entry — nested jars
included — analysed. Every class is read by DocuTraceX's own class-file reader, which rebuilds
pseudo-code from the bytecode without a JVM: each call with its arguments
(`Runtime.getRuntime().exec(new String[]{"cmd.exe", "/c", …})`), strings concatenated in pieces
folded back into one URL or command line, lambdas, field values. Suspicious classes are also
decompiled with CFR when a JVM is available; the two run side by side and the *Code* view says
what only one of them found.

The **Java** tab shows the **manifest** (`Main-Class`, and `Premain-Class` / `Agent-Class`: a
Java agent), signing, servlets and JSPs, and flags dangerous behaviour: command execution
(`Runtime.exec`, `ProcessBuilder`), reflection and class loading (`defineClass`), scripting
engines, JNDI lookups (Log4Shell), deserialization, cryptography and **webshells** (request
input reaching `exec`).

![Java tab of sample_app.jar](../assets/shots/java/java.webp){ .shot }
