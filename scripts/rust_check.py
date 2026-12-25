#!/usr/bin/env python3
"""How well the code analysis tells an author's Rust from the libraries', on a program built here with its symbols.

    python scripts/rust_check.py                 # a small program that uses well-known crates
    python scripts/rust_check.py --lto           # the same, small and in one piece, as malware is usually built

The symbols say whose each function is; the analysis only sees the copy without them. It fails when a function of
the author would be hidden among the library ones, or too many of those are shown as his. Needs cargo; the crates
come from crates.io. Nothing it builds is run."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

MANIFEST = """[package]
name = "visor"
version = "0.1.0"
edition = "2021"
[dependencies]
serde = { version = "1", features = ["derive"] }
serde_json = "1"
regex = "1"
clap = { version = "4", features = ["derive"] }
tokio = { version = "1", features = ["rt-multi-thread", "net", "time", "io-util"] }
walkdir = "2"
base64 = "0.22"
[profile.release]
"""
LTO = 'lto = "fat"\ncodegen-units = 1\nopt-level = "z"\npanic = "abort"\n'
SOURCE = r'''
mod red;
use base64::Engine;
use clap::Parser;
use serde::Deserialize;

#[derive(Parser)]
struct Args { #[arg(default_value = "factura.json")] fichero: String }
#[derive(Deserialize)]
struct Linea { concepto: String, importe: f64 }
#[derive(Deserialize)]
struct Factura { numero: String, carpeta: String, lineas: Vec<Linea> }

trait Paso { fn nombre(&self) -> String; fn hacer(&mut self, f: &Factura) -> usize; }
struct Suma { total: f64 }
struct Lista { vistos: Vec<String> }
impl Paso for Suma {
    fn nombre(&self) -> String { format!("suma {:.2}", self.total) }
    fn hacer(&mut self, f: &Factura) -> usize { for l in &f.lineas { self.total += l.importe; } f.lineas.len() }
}
impl Paso for Lista {
    fn nombre(&self) -> String { format!("{} ficheros", self.vistos.len()) }
    fn hacer(&mut self, f: &Factura) -> usize { self.vistos = buscar(&f.carpeta); self.vistos.len() }
}

#[inline(never)]
fn buscar(raiz: &str) -> Vec<String> {
    let re = regex::Regex::new(r"(?i)^factura[_-]\d{4}-\d+\.(pdf|xml)$").unwrap();
    let mut v: Vec<String> = walkdir::WalkDir::new(raiz).into_iter().flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| re.is_match(n)).collect();
    v.sort_by_key(|n| huella(n.as_bytes()));
    v
}
#[inline(never)]
fn huella(d: &[u8]) -> u32 { d.iter().fold(7, |a, b| a.rotate_left(5) ^ (*b as u32).wrapping_mul(0x9E37_79B1)) }
#[inline(never)]
fn leer(ruta: &str) -> Factura {
    let mut f: Factura = serde_json::from_str(&std::fs::read_to_string(ruta).unwrap()).expect("factura");
    f.lineas[0].concepto = f.lineas[0].concepto.trim().to_uppercase();
    f
}
fn main() {
    let f = leer(&Args::parse().fichero);
    let mut pasos: Vec<Box<dyn Paso>> = vec![Box::new(Suma { total: 0.0 }), Box::new(Lista { vistos: vec![] })];
    for p in pasos.iter_mut() { let n = p.hacer(&f); println!("{} {}", p.nombre(), n); }
    let sello = base64::engine::general_purpose::STANDARD.encode(&f.numero);
    tokio::runtime::Runtime::new().unwrap().block_on(red::avisar(sello)).unwrap();
}
'''
RED = r'''
use tokio::{io::AsyncWriteExt, net::TcpStream, time::{sleep, timeout, Duration}};
pub async fn avisar(sello: String) -> std::io::Result<()> {
    for i in 0..3u64 { sleep(Duration::from_millis(20 * i)).await; }
    let mut s = timeout(Duration::from_secs(1), TcpStream::connect(("192.0.2.10", 8443))).await??;
    s.write_all(&(sello.len() as u32).to_be_bytes()).await?;
    s.write_all(sello.as_bytes()).await
}
'''
_CRATE = re.compile(r"C(?:s[0-9A-Za-z]*_)?(\d+)_?")


def owner(symbol: str) -> str | None:
    """The crate a function was written in, from its (v0) symbol."""
    s = symbol.lstrip("_").removeprefix("R")
    for m in _CRATE.finditer(s):
        name = s[m.end():m.end() + int(m.group(1))]
        if re.fullmatch(r"[a-z_][a-z0-9_]*", name) and len(name) == int(m.group(1)):
            return name
    return None


def build(folder: Path, lto: bool) -> Path:
    (folder / "src").mkdir()
    (folder / "Cargo.toml").write_text(MANIFEST + (LTO if lto else ""), encoding="utf-8")
    (folder / "src" / "main.rs").write_text(SOURCE, encoding="utf-8")
    (folder / "src" / "red.rs").write_text(RED, encoding="utf-8")
    linker = " -Clink-arg=/MAP:visor.map" if os.name == "nt" else ""
    subprocess.run(["cargo", "build", "--release", "-q"], cwd=folder, check=True,
                   env={**os.environ, "RUSTFLAGS": f"-Csymbol-mangling-version=v0{linker}"})
    return folder / "target" / "release" / ("visor.exe" if os.name == "nt" else "visor")


def symbols(exe: Path) -> dict[int, str]:
    if os.name == "nt":                                  # the linker's map: a stripped PE and a .pdb say nothing here
        out = {}
        text = next(p for p in (exe.parents[2] / "visor.map", exe.parent / "visor.map", exe.parent / "deps" / "visor.map")
                    if p.is_file()).read_text(errors="replace")
        for m in re.finditer(r"^ \d{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{16}) f", text, re.MULTILINE):
            out[int(m.group(2), 16)] = m.group(1)
        return out
    lines = subprocess.run(["nm", str(exe)], capture_output=True, text=True, check=True).stdout.splitlines()
    return {int(p[0], 16): p[2] for line in lines if len(p := line.split()) == 3 and p[1] in "tT"}


def check(lto: bool) -> bool:
    from docutracex.codeanalysis import _Reader, pe_function_starts, rustlib
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        exe = build(Path(tmp), lto)
        names = symbols(exe)
        truth = {a: owner(s) for a, s in names.items()}
        if os.name != "nt":
            subprocess.run(["strip", str(exe)], check=True)
        data = exe.read_bytes()
    reader = _Reader(data)
    starts = rustlib.elf_function_starts(data) or sorted({*pe_function_starts(data, 1 << 20), *rustlib.pe_leaf_starts(data, reader)})
    functions: dict = {a: {"user": True} for a in starts}
    rustlib.classify(functions, reader, starts=starts, known=rustlib.split(reader, starts, set()), entry=set())
    mine = {a for a, c in truth.items() if c == "visor"}
    lost = sorted(a for a in mine if not functions.get(a, {}).get("user"))
    shown = sum(f["user"] for f in functions.values())
    good = bool(mine) and not lost and shown < len(starts) // 5
    print(f"[{'+' if good else '!'}] {'LTO, size' if lto else 'release'}: {len(starts)} functions, {len(mine)} the author's, "
          f"{len(lost)} of them hidden or not found; {shown} shown as the program's")
    for a in lost[:20]:
        print(f"    {a:#x} {'found' if a in functions else 'not found'} {functions.get(a, {}).get('origin', '')} {names[a][-70:]}")
    return good


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--lto", action="store_true")
    return 0 if check(ap.parse_args().lto) else 1


if __name__ == "__main__":
    raise SystemExit(main())
