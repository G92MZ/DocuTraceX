"""Decryption routines of a program, run alone on an emulated CPU (Settings → Isolation; off unless it is turned on).

Only the stretch that decrypts is run: the instructions that prepare a call to a decryption routine and the routine
itself, or a loader up to the first byte it decrypted. There is no Windows: no API, no process, no file, no network.
``formbook_worker.py`` goes further, for one family only: a Formbook decrypts its own code first, and that code holds what
decrypts its servers. It is run piece by piece, against a made-up process with nothing behind it.
``find.py`` chooses what to run, ``worker.py`` runs it in a process of its own with limits, ``decrypt.py`` judges the result.
"""
