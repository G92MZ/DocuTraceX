# Java

`.jar` `.war` `.ear` `.class` `.jsp`. Archives are extracted and every entry — nested jars
included — analysed. Every class is read by DocuTraceX's own class-file reader, which rebuilds
pseudo-code from the bytecode without a JVM: each call with its arguments
(`Runtime.getRuntime().exec(new String[]{"cmd.exe", "/c", …})`), strings concatenated in pieces
folded back into one URL or command line, lambdas, field values. Suspicious classes are also
decompiled with Kuna (no Java needed); the two run side by side and the *Code* view says
what only one of them found.

The **Java** tab shows the **manifest** (`Main-Class`, and `Premain-Class` / `Agent-Class`: a
Java agent), signing, servlets and JSPs, and flags dangerous behaviour: command execution
(`Runtime.exec`, `ProcessBuilder`), reflection and class loading (`defineClass`), scripting
engines, JNDI lookups (Log4Shell), deserialization, cryptography and **webshells** (request
input reaching `exec`).

**What a JAR hides is opened with what the JAR itself says**, without running it:

- the **strings** under Allatori, or a copy of it (`java_strings_decrypted`): the values of each decoder are the ones that turn all its
  strings into text. They go to Nested as `decrypted_strings.txt`, so their addresses reach IOCs;
- the **program** a loader carries under AES or DES (`java_encrypted_payload`): the key is looked for among the texts of the JAR, in the
  settings opened before, or under RSA when the private key is there too. An answer only counts if it proves itself (the tag of
  AES-GCM, or a real header and padding). Each layer goes to Nested and is analysed the same way;
- the **settings** of STRRAT (its variant with AES-GCM too) and of jRAT / Adwind / QRat, in the C2 tab.

![Java tab of sample_app.jar](../assets/shots/java/java.webp){ .shot }
