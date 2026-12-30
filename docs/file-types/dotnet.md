# .NET

Managed assemblies get their own **.NET** tab on top of the [PE triage](windows-pe.md). Their
code is CIL: it is disassembled and read, never run.

Loading another assembly by its name is how any program with plug-ins works, so it is low; loading it from bytes in memory
(`Assembly.Load(byte[])`) is medium. A program that decrypts data or connects, and then loads an assembly and calls its entry
point, is a loader and is high. Programs put in one file with ILMerge, ILRepack or Costura are noted, not flagged.

??? abstract ".NET — identity, code of interest, strings and resources"

    - **Identity**: assembly name and version, runtime, entry point, references, and the
      **obfuscator** that protected it (ConfuserEx, .NET Reactor, SmartAssembly, KoiVM…).
    - **P/Invoke** native APIs (`VirtualAlloc` + `CreateThread`: shellcode loading) and the
      framework APIs it uses (`WebClient`, `Assembly.Load`, `RegistryKey`, cryptography).
    - **Methods of interest**: the loader, network and persistence methods first, each with its
      calls, literals and static arrays — and **C# on demand** (ILSpy, after a de4dot clean-up of
      names and control flow when it was obfuscated; without de4dot — e.g. on Linux / macOS —
      DocuTraceX's own renamer gives the obfuscated types, methods, fields and parameters readable
      names in a copy, without moving anything in the file, and rebuilds ConfuserEx's flattened control flow — the
      `switch` dispatcher followed state by state, whichever predicate turns a block's value into the
      state (Normal `xor` key, an IL Expression, or a native x86 method run under Unicorn), the blocks
      laid out in execution order, the dispatcher and state variable removed; methods with exception
      handlers or a state it cannot follow are left as they are).
    - **Strings decrypted statically**: the assembly's own decryptors (XOR, AES, DES, RC4,
      Base64 chains) are recognised and applied to its literals and static arrays, with the
      routine and key that did it.
    - **ConfuserEx constants**: the literals ConfuserEx moves into its encrypted array come
      back. The usual (Normal mode) layout is read by its pattern; **mutated builds** —
      control flow flattened into a `switch`, the key derivation inlined in `<Module>.cctor`,
      jumps between the id and the getter call — are handled by **emulating the CIL**: the
      module initializer and the getters run on a model of the runtime (stack, arrays,
      static fields, `Buffer.BlockCopy`, `Encoding.GetString`, `MemoryStream`…; LZMA answered
      natively), never on the machine — reflection, `AppDomain` and P/Invoke answer *unknown*,
      and step / time budgets bound it. Getters with no call site of their own — reached
      through a **reference proxy** (a proxy method, a delegate made with `ldftn`,
      `Module.ResolveMethod` / `Delegate.CreateDelegate`) — are caught as they return: every
      method is run once and what a decoder hands back on the way is kept. An assembly the
      module `Assembly.Load`s at start (ConfuserEx's embedded resources / compressor) becomes a
      Nested child, and so does a **payload kept in the constants**: a base64 file, or one the
      other constants open (3DES / AES with a base64 key and IV, as the DarkCloud chain's
      injector keeps the stealer).
    - **Obfuscators of their own**: the same emulation runs when the literals read as encoded
      text (no spaces, many symbols, long runs of capitals) or when an assembly with almost no
      literals reads a resource, decrypts it and turns bytes into text (a .NET Reactor-like
      **string table**): the class initializers run on first use, the decoders the assembly
      calls are caught as they return (*string decoder (CIL emulation)*), with `List` /
      `Dictionary`, `BinaryReader`, the manifest resources and the framework's AES / DES /
      3DES, MD5 / SHA and PBKDF2 modelled.
    - **.NET Reactor**: its string decoder and the handler that brings back the resources it hides are
      interpreted from their CIL, including the virtual machine it runs them on: every string, the
      hidden assembly, the stage they open (3DES / AES with a key kept among the strings) and the
      method bodies it took out of the program, as a Nested child with them back in place.
      With **NecroBit** the methods are empty and their bodies are only handed to the .NET compiler while the program
      runs (a memory dump does not have them either): they are read from the table it opens at the start and put back,
      so the program in Nested can be decompiled.
    - **Crypters that cut the program in pictures** (2025-26, in front of Formbook, DarkCloud, Agent Tesla or Remcos):
      a resource disguised as `.json` or `.png` under a key made of a *number*, a sealed resource whose own HMAC
      confirms the password, and the final program in dozens of numbered pictures. All of it is opened, and the
      finding **dotnet:crypter** says how the crypter was set up: Run key, file name, virtual machine check, delay.
    - **Babel .NET**: its encrypted resources (strings, hidden assemblies, methods that are built when
      they are needed) are opened by its own routines, interpreted in the same way.
    - **Packers with the payload compiled in**: a large static array that reads as encrypted
      makes the emulation run the methods that pass static fields to the assembly's own code
      (`Main`, a `Decrypt(payload, key)`) with a large budget; an array that comes out as a PE
      becomes a Nested child (`packed_payload_N.exe`). String decoders that take a string and a
      key (`Decode("…", 0x15)`) are run on each call site too. The same happens when a large
      encrypted **resource** is read by code that loads or runs what it gets: the methods that read
      it run again with a large budget, and a PE handed to (or returned by) the assembly's own code
      becomes the Nested child — a crypter stage's payload before it is injected.
    - **Resources**: `.resources` files opened entry by entry; encrypted entries decrypted with
      the keys the assembly holds (in the method, its class or the whole assembly), images
      read pixel by pixel, files stored from the last byte to the first, and data under AES or 3DES whose key is
      written in base64 among the strings.

    None of this runs the program: the interpreter is DocuTraceX's own, works on a model of the runtime and
    cannot reach the files, the network or the processes of the computer. An assembly gets 150 seconds at
    most, and a case 8 minutes.

    ![.NET tab of sample_dotnet_loader.exe](../assets/shots/dotnet/dotnet.webp){ .shot }

## Crypters: following the stages

Many .NET loaders are layers of a crypter: stage 2 hidden in an encrypted resource, stage 3
in the pixels of a Bitmap, the final payload behind them. Each stage DocuTraceX decrypts is a
nested child, analysed again as .NET — and the [C2](../engines/c2.md) tab reads the
implant's configuration from the last one.

![The stages of sample_dotnet_crypter_chain.exe](../assets/shots/dotnet/stages.webp){ .shot }

!!! note "When a stage cannot be decrypted statically"
    Virtualised or heavily protected code (KoiVM, ConfuserEx's Dynamic / x86 constants modes, its
    anti-tamper, a version of .NET Reactor or Babel that changes its virtual machine) keeps its secrets until it runs. Dump the process in your lab VM and
    analyse the [memory dump](memdump.md): the stage is there in clear.
