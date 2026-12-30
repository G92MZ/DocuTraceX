# Vendored third-party code

| Package | Version | License | Why it is here |
| --- | --- | --- | --- |
| `qrcodegen.py` | 1.8.0 (unmodified) | MIT (in the file) | Project Nayuki's QR encoder: the QR of two-step sign-in is drawn on the server, so the key never leaves it. |
| `autoit_ripper` | 1.2.0, with three changes marked `DocuTraceX` in `utils.py` and `decompress.py` (a made-up date does not stop it, scripts up to 128 MB, faster reading of bits) | MIT (`autoit_ripper/LICENSE`) | Recovers the script of compiled AutoIt files (EXEs, `.a3x`, blobs with junk in front). Bundled so compiled AutoIt is always decompiled, also when the portable Python has no `autoit-ripper`; it runs in its own child process with a time limit (`run_autoit_ripper.py`, which makes it read the numbers of the script as signed). |
