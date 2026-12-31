#!/usr/bin/env python3
"""
chrome_real_fetcher.py
Descarga chrome.dll del instalador real de Chrome via Omaha API.
Extrae:
  - salt (de chrome.dll)
  - 10 claves HMAC X-Browser-Validation (de chrome_platform_runtime.dll)

Requisitos: pip install requests pefile py7zr capstone
"""
import sys, io, uuid, json, struct, re, zipfile, tempfile, os, hashlib
import requests, pefile, py7zr
import os, glob

MAGIC_7Z = b"7z\xbc\xaf\x27\x1c"

# ── Omaha API ────────────────────────────────────────────────────────────────

COMPONENT_ID = "jidecimafobogahglicpmeajcaaaibib"
OMAHA_URL    = "https://update.googleapis.com/service/update2/json"
CHROME_APPID = "{8a69d345-d564-463c-aff1-a69d9e530f96}"

CHANNELS = {
    "stable": "",
    "beta":   "1.1-beta",
    "dev":    "2.0-dev",
    "canary": "3.0-canary",
}

RUNTIME_NAME = "chrome_platform_runtime.dll"

def _chrome_app_dirs():
    cands = [
        os.path.expandvars(r"%ProgramFiles%\Google\Chrome\Application"),
        os.path.expandvars(r"%ProgramFiles(x86)%\Google\Chrome\Application"),
        os.path.expandvars(r"%LocalAppData%\Google\Chrome\Application"),
    ]
    return [d for d in cands if os.path.isdir(d)]

def _ver_key(v):               # "2026.12.28.0" -> (2026,12,28,0)
    out = []
    for p in os.path.basename(v).split("."):
        out.append(int(p) if p.isdigit() else -1)
    return out

def find_runtime_locally(component_id=COMPONENT_ID):
    """Devuelve (bytes, ruta) del chrome_platform_runtime.dll más nuevo instalado, o (None, None)."""
    best = None
    for app in _chrome_app_dirs():
        comp = os.path.join(app, component_id)
        if not os.path.isdir(comp):
            continue
        for vdir in glob.glob(os.path.join(comp, "*")):
            if not os.path.isdir(vdir):
                continue
            dll = os.path.join(vdir, RUNTIME_NAME)
            if os.path.isfile(dll):
                if best is None or _ver_key(vdir) > _ver_key(best[0]):
                    best = (vdir, dll)
    if best:
        with open(best[1], "rb") as f:
            return f.read(), best[1]
    return None, None

def query_omaha(channel="stable", current_version="0.0.0.0"):
    """Consulta Omaha y retorna (version, url_del_paquete)."""
    payload = {
        "request": {
            "@os": "win",
            "@updater": "GoogleUpdater",
            "acceptformat": "crx3,download,puff,run,xz,zucc",
            "app": [
                {
                    "appid":       CHROME_APPID,
                    "ap":          CHANNELS[channel],
                    "version":     current_version,
                    "lang":        "en-US",
                    "brand":       "GGLS",
                    "updatecheck": {}
                }
            ],
            "arch": "x86",
            "dedup": "cr",
            "domainjoined": False,
            "hw": {
                "avx": True,
                "physmemory": 16,
                "sse": True,
                "sse2": True,
                "sse3": True,
                "sse41": True,
                "sse42": True,
                "ssse3": True
            },
            "ismachine": False,
            "os": {
                "arch": "x86_64",
                "deviceformfactor": "desktop",
                "platform": "Windows",
                "version": "10.0.19045.6466"
            },
            "prodversion": "160.0.8193.0",
            "protocol": "4.0",
            "requestid": "{" + str(uuid.uuid4()).upper() + "}",
            "sessionid": "{" + str(uuid.uuid4()).upper() + "}",
            "updaterversion": "160.0.8193.0",
            "wow64": True,
        }
    }
    r = requests.post(OMAHA_URL, json=payload, timeout=30)
    r.raise_for_status()

    # Omaha antepone )]}'  para prevenir JSON hijacking
    text = r.text.lstrip()
    if text.startswith(")]}'"):
        text = text[4:]
    data = json.loads(text)

    app = data["response"]["apps"][0]

    if app.get("updatecheck", {}).get("status") == "noupdate":
        print(f"  [{channel}] Ya en la última versión: {current_version}")
        return current_version, None

    version = app["updatecheck"]["nextversion"]
    pipeline = app["updatecheck"]["pipelines"][1]
    url = pipeline["operations"][0]["urls"][0]["url"]

    return version, url

def query_omaha_component(chrome_version, component_id, current_version="0.0.0.0"):
    """Consulta Omaha para un COMPONENTE (no Chrome) y retorna (version, url)."""
    payload = {
        "request": {
            "@os": "win",
            "@updater": "chrome",
            "acceptformat": "crx3,download,puff,run,xz,zucc",
            "app": [{
                "appid": component_id,     # <-- el string de 32 letras a–p
                "version": current_version,  # 0.0.0.0 => fuerza la última
                "cached_items": [
                    {
                    "sha256": "cdc4c5ac52c8ea80b64bfd75dd72f490ffe8244b4f47fb5b9a592b429868a862"
                    }
                ],
                "lang": "en-US",
                "enabled": True,
                "updatecheck": {}
            }],
            "arch": "x64",
            "dedup": "cr",
            "domainjoined": False,
            "ismachine": False,
            "hw": {
                "avx": True,
                "physmemory": 16,
                "sse": True,
                "sse2": True,
                "sse3": True,
                "sse41": True,
                "sse42": True,
                "ssse3": True
            },
            "os": {
                "arch": "x86_64",
                "deviceformfactor": "desktop",
                "platform": "Windows",
                "version": "10.0.19045.6466"
            },
            "prodversion": chrome_version,
            "protocol": "4.0",
            "requestid": "{" + str(uuid.uuid4()).upper() + "}",
            "sessionid": "{" + str(uuid.uuid4()).upper() + "}",
            "updaters": {
                "autoupdatecheckenabled": True,
                "ismachine": False,
                "name": "ChromiumUpdater",
                "updatepolicy": -1,
                "version": "160.0.8193.0"
            },
            "updaterversion": chrome_version,
        }
    }
    r = requests.post(OMAHA_URL, json=payload, timeout=30)
    r.raise_for_status()
    text = r.text.lstrip()
    if text.startswith(")]}'"):
        text = text[4:]
    app = json.loads(text)["response"]["apps"][0]
    uc = app.get("updatecheck", {})
    if uc.get("status") != "ok":
        print(f"  [componente] status={uc.get('status')} (¿appid correcto / disponible?)")
        return None, None

    version = app["updatecheck"]["nextversion"]
    pipeline = app["updatecheck"]["pipelines"][1]
    url = pipeline["operations"][0]["urls"][0]["url"]

    return version, url

# ── Descarga ─────────────────────────────────────────────────────────────────

def download_with_progress(url: str, session) -> bytes:
    r = session.get(url, stream=True, timeout=300)
    r.raise_for_status()
    total = int(r.headers.get("Content-Length", 0))
    buf   = bytearray()
    for chunk in r.iter_content(512 * 1024):
        buf += chunk
        if total:
            pct = min(len(buf) / total * 100, 100.0) if total else 0.0
            mb  = len(buf) / 1024 / 1024
            tot = total / 1024 / 1024
            print(f"\r  Descargando... {pct:5.1f}%  ({mb:.0f}/{tot:.0f} MB)",
                  end="", flush=True)
        else:
            mb = len(buf) / 1024 / 1024
            print(f"\r  Descargando... {mb:.0f} MB", end="", flush=True)
    print()
    return bytes(buf)

# ── CRX3 parser ──────────────────────────────────────────────────────────────

CRX3_MAGIC = b"Cr24"

def crx3_to_zip(data: bytes) -> bytes | None:
    if data[:4] != CRX3_MAGIC:
        return None
    hdr_size = struct.unpack_from("<I", data, 8)[0]
    zip_offset = 12 + hdr_size
    payload = data[zip_offset:]
    if payload[:2] == b"PK":
        print(f"  [+] CRX3 parseado: ZIP @ offset {zip_offset:#x} "
              f"({len(payload)/1024/1024:.1f} MB)")
        return payload
    return None

# ── Extractor principal ───────────────────────────────────────────────────────

TARGET_DLLS = ("chrome.dll", "chrome_platform_runtime.dll")


def _is_target_dll(name: str) -> str | None:
    low = name.lower()
    for t in TARGET_DLLS:
        if low.endswith(t):
            return t
    return None


def _looks_like_archive(name, blob):
    low = name.lower()
    if low.endswith((".crx3", ".crx", ".7z", ".zip")):
        return True
    if low.endswith(".exe") and MAGIC_7Z in blob[:1 << 20]:
        return True
    return blob[:4] == CRX3_MAGIC or blob[:2] == b"PK" or blob[:6] == MAGIC_7Z

def extract_dlls_from_zip(zip_data: bytes) -> dict:
    found = {}
    try:
        with zipfile.ZipFile(io.BytesIO(zip_data)) as z:
            names = z.namelist()
            print(f"  [+] ZIP con {len(names)} archivos")

            # 1) DLLs objetivo directos
            for n in names:
                t = _is_target_dll(n)
                if t:
                    print(f"  [+] {t} directo en ZIP: {n}")
                    found[t] = z.read(n)
            if len(found) == len(TARGET_DLLS):
                return found

            # 2) recursión en CUALQUIER contenedor anidado (¡incluye .crx3!)
            for n in names:
                if n.endswith("/") or _is_target_dll(n):
                    continue
                blob = z.read(n)
                if _looks_like_archive(n, blob):
                    print(f"  [+] Entrando en contenedor anidado: {n}")
                    for k, v in extract_dlls(blob).items():   # <- maneja CRX3/ZIP/7z/PE
                        found.setdefault(k, v)
                    if len(found) == len(TARGET_DLLS):
                        return found
    except Exception as e:
        print(f"  [!] Error leyendo ZIP: {e}")
    return found

def extract_dlls_from_7z(data: bytes, depth: int = 0) -> dict:
    """Busca los DLLs objetivo recursivamente en 7z anidados."""
    prefix = "  " * (depth + 1)
    found = {}
    try:
        with py7zr.SevenZipFile(io.BytesIO(data), mode="r") as z:
            names = z.getnames()
            print(f"{prefix}7z nivel {depth}: {len(names)} archivos")

            dll_names = [n for n in names if _is_target_dll(n)]
            inner_7z  = [n for n in names if n.lower().endswith(".7z")]
            targets   = dll_names + inner_7z

            if not targets:
                print(f"{prefix}[!] Sin DLLs objetivo ni .7z internos")
                return found

            with tempfile.TemporaryDirectory() as tmpdir:
                with py7zr.SevenZipFile(io.BytesIO(data), mode="r") as z2:
                    z2.extract(path=tmpdir, targets=targets)

                for n in dll_names:
                    fpath = os.path.join(tmpdir, n.replace("/", os.sep))
                    if os.path.exists(fpath):
                        with open(fpath, "rb") as f:
                            content = f.read()
                        t = _is_target_dll(n)
                        found[t] = content
                        print(f"{prefix}✓ {t}: {len(content)/1024/1024:.1f} MB")

                for n in inner_7z:
                    if len(found) == len(TARGET_DLLS):
                        break
                    fpath = os.path.join(tmpdir, n.replace("/", os.sep))
                    if os.path.exists(fpath):
                        print(f"{prefix}→ Abriendo {n}...")
                        with open(fpath, "rb") as f:
                            inner_data = f.read()
                        sub = extract_dlls_from_7z(inner_data, depth + 1)
                        for k, v in sub.items():
                            found.setdefault(k, v)
    except Exception as e:
        print(f"{prefix}[!] Error 7z: {e}")
    return found


def extract_dlls_from_pe(pe_data: bytes) -> dict:
    """Extrae payload 7z embebido en un mini_installer.exe."""
    MAGIC_7Z = b"7z\xbc\xaf\x27\x1c"
    try:
        pe = pefile.PE(data=pe_data)
        if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            for rtype in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                if rtype.id in (0xB7, 183, 10):
                    for rname in rtype.directory.entries:
                        for rlang in rname.directory.entries:
                            rva  = rlang.data.struct.OffsetToData
                            size = rlang.data.struct.Size
                            res  = pe.get_data(rva, size)
                            if res.startswith(MAGIC_7Z):
                                print(f"  [+] Recurso 7z en PE ({size/1024/1024:.1f}MB)")
                                return extract_dlls_from_7z(res)
    except Exception as e:
        print(f"  [!] pefile: {e}")

    idx = pe_data.find(MAGIC_7Z)
    if idx != -1:
        print(f"  [+] 7z por scan @ offset {idx:#x}")
        return extract_dlls_from_7z(pe_data[idx:])
    return {}


def extract_dlls(pkg_data: bytes) -> dict:
    """
    Punto de entrada: devuelve {nombre_dll: bytes} con todos los DLLs
    objetivo encontrados en el paquete (CRX3/ZIP/7z/PE).
    """
    if pkg_data[:4] == CRX3_MAGIC:
        zip_data = crx3_to_zip(pkg_data)
        if zip_data:
            return extract_dlls_from_zip(zip_data)
        print("  [!] CRX3 parseado pero payload no es ZIP")
        return {}
    if pkg_data[:2] == b"PK":
        return extract_dlls_from_zip(pkg_data)
    if pkg_data[:6] == b"7z\xbc\xaf\x27\x1c":
        return extract_dlls_from_7z(pkg_data)
    return extract_dlls_from_pe(pkg_data)


# Wrapper retro-compatible
def extract_chrome_dll(pkg_data: bytes):
    return extract_dlls(pkg_data).get("chrome.dll")

# ── Salt extractor (v2) ───────────────────────────────────────────────────────

ANCHOR_STR  = b"X-Browser-Validation\x00"
SALT_RE     = re.compile(rb"[0-9a-f]{16}\x00")
EXCLUDE     = {b"0000000000000000", b"ffffffffffffffff",
               b"0123456789abcdef", b"f8f9fafbfcfdfeff"}
PROXIMITY   = 0x1000
SCAN_RADIUS = 0x6000

def extract_salt_from_bytes(dll_bytes):
    import capstone
    from capstone.x86 import X86_OP_MEM, X86_REG_RIP

    # ── 1. Parsear PE ────────────────────────────────────────────────────────
    try:
        pe = pefile.PE(data=dll_bytes)
    except Exception as e:
        print(f"  [!] pefile falló: {e}")
        return None

    base = pe.OPTIONAL_HEADER.ImageBase
    secs = [(s.Name.rstrip(b'\x00').decode(errors='replace'),
             base + s.VirtualAddress, s.get_data())
            for s in pe.sections]
    print(f"  [d] PE base={base:#x}, secciones: "
          f"{[n for n,_,_ in secs]}")

    # ── 2. Buscar anchor ─────────────────────────────────────────────────────
    anchor_va = None
    for name, va, data in secs:
        off = data.find(ANCHOR_STR)
        if off != -1:
            anchor_va = va + off
            print(f"  [d] Anchor en sección '{name}' @ {anchor_va:#x}")
            break

    if not anchor_va:
        raw_off = dll_bytes.find(ANCHOR_STR)
        print(f"  [!] Anchor no encontrado en secciones PE.")
        if raw_off != -1:
            print(f"      ¿Encontrado raw @ offset {raw_off:#x}? "
                  f"Puede que pefile no esté leyendo bien las secciones.")
        else:
            print(f"      Tampoco en raw — ¿es esta la chrome.dll correcta?")
        return None

    # ── 3. Candidatos a salt ─────────────────────────────────────────────────
    all_hex = {}
    for _, va, data in secs:
        for m in SALT_RE.finditer(data):
            all_hex[va + m.start()] = m.group(0)[:-1]

    candidates = {
        va: v for va, v in all_hex.items()
        if abs(va - anchor_va) <= PROXIMITY and v not in EXCLUDE
    }
    print(f"  [d] {len(all_hex)} strings hex-16 totales, "
          f"{len(candidates)} dentro de ±{PROXIMITY:#x} del anchor")

    if not candidates:
        nearest = sorted(all_hex.items(),
                         key=lambda x: abs(x[0] - anchor_va))[:5]
        print(f"  [d] Más cercanos al anchor:")
        for va, v in nearest:
            print(f"      {va:#x}  ({va - anchor_va:+#x})  {v.decode()}")
        candidates = {va: v for va, v in all_hex.items() if v not in EXCLUDE}
        print(f"  [!] Usando todos los candidatos ({len(candidates)}), "
              f"considera aumentar PROXIMITY")

    # ── 4. Buscar referencias en .text ───────────────────────────────────────
    text_entry = next(((n, va, d) for n, va, d in secs
                       if b".text" in n.encode()), None)
    if not text_entry:
        print(f"  [!] Sección .text no encontrada")
        return None

    _, text_va, text_data = text_entry
    text_end = text_va + len(text_data)

    def find_lea_refs(data, sec_va, target):
        for i in range(len(data) - 7):
            if (data[i] & 0xF8 == 0x48 and data[i+1] == 0x8D
                    and (data[i+2] & 0xC7) == 0x05):
                va = sec_va + i
                d  = struct.unpack_from("<i", data, i+3)[0]
                if va + 7 + d == target:
                    yield va

    refs = list(find_lea_refs(text_data, text_va, anchor_va))
    print(f"  [d] {len(refs)} referencias LEA al anchor en .text")
    if not refs:
        print(f"  [!] Sin referencias — puede que el anchor esté en .rdata2 "
              f"o el compilador usó otra instrucción")
        return None

    # ── 5. Buscar referencias directas al salt en todo .text ─────────────────
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    for salt_va, salt_bytes in candidates.items():
        print(f"  [d] Buscando refs al salt {salt_bytes.decode()} "
              f"@ {salt_va:#x} en todo .text ({len(text_data)//1024//1024}MB)...")

        hit_offsets = []
        target = salt_va
        for i in range(len(text_data) - 4):
            insn_end_va = text_va + i + 4
            disp = struct.unpack_from("<i", text_data, i)[0]
            if insn_end_va + disp == target:
                hit_offsets.append(text_va + i)

        print(f"  [d] {len(hit_offsets)} posibles refs raw al salt")

        for hit_va in hit_offsets:
            scan_start = max(text_va, hit_va - 11)
            chunk = text_data[scan_start - text_va : hit_va - text_va + 8]
            for insn in md.disasm(chunk, scan_start):
                insn_end = insn.address + insn.size
                if insn_end - 4 <= hit_va < insn_end:
                    for op in insn.operands:
                        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                            resolved = insn.address + insn.size + op.mem.disp
                            if resolved == target:
                                print(f"  [d] Confirmado por Capstone: "
                                      f"{insn.address:#x} {insn.mnemonic} {insn.op_str}")
                                return salt_bytes.decode(), salt_va, insn

    return None

# ── Key extractor (integrado de key_extractor.py) ────────────────────────────

B64 = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")

def _rdata_span(data: bytes):
    """Devuelve (off, size) de .rdata via cabeceras PE; si falla, escanea todo."""
    try:
        pe = data.index(b"PE\0\0")
        nsec = struct.unpack_from("<H", data, pe + 6)[0]
        opt  = struct.unpack_from("<H", data, pe + 20)[0]
        sect = pe + 24 + opt
        for i in range(nsec):
            o = sect + i * 40
            name = data[o:o+8].rstrip(b"\0")
            vsz, va, rsz, raw = struct.unpack_from("<IIII", data, o + 8)
            if name == b".rdata":
                return raw, rsz
    except Exception:
        pass
    return 0, len(data)


def _decode_window(buf, off):
    """5 tablas de 65 bytes -> 10 claves; None si no valida."""
    if off + 5 * 65 > len(buf):
        return None
    keys = []
    for t in range(5):
        for base in (0, 32):
            k = bytes(
                (buf[off + t * 65 + base + i] ^ ((85 * (base + i) - 86) & 0xFF))
                for i in range(32)
            )
            if not all(c in B64 for c in k):
                return None
            keys.append(k.decode("ascii"))
    return keys


def extract_keys_from_bytes(data: bytes):
    """Escanea .rdata buscando las 5 tablas de 65 bytes -> 10 claves HMAC."""
    off0, size = _rdata_span(data)
    hits = []
    end = min(off0 + size, len(data)) - 324
    for off in range(off0, end):
        ks = _decode_window(data, off)
        if ks:
            hits.append((off, ks))
    return hits


def extract_keys_to_dict(dll_bytes: bytes):
    """Devuelve un dict con metadatos + las 10 claves (o None si falla)."""
    hits = extract_keys_from_bytes(dll_bytes)
    if not hits:
        return None
    if len(hits) > 1:
        print(f"  [aviso] {len(hits)} regiones candidatas; usando la primera")
    off, keys = hits[0]
    labels = ["t0/0","t0/32","t1/0","t1/32","t2/0","t2/32",
              "t3/0","t3/32","t4/0","t4/32"]
    return {
        "table_offset": f"0x{off:x}",
        "sha256": hashlib.sha256(dll_bytes).hexdigest(),
        "keys": keys,
        "labels": labels,
    }

# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--channel", choices=CHANNELS, default="stable",
                   help="Canal de Chrome (default: stable)")
    p.add_argument("--save-dll",  metavar="FILE", help="Guardar chrome.dll")
    p.add_argument("--save-runtime", metavar="FILE",
                   help="Guardar chrome_platform_runtime.dll")
    p.add_argument("--save-pkg",  metavar="FILE",
                   help="Guardar paquete descargado (CRX3/ZIP)")
    args = p.parse_args()

    session = requests.Session()
    session.headers["User-Agent"] = "GoogleUpdate/1.3.36.352"

    # 1. Consultar Omaha
    print(f"[*] Consultando Omaha API (canal: {args.channel})...")
    version, url = query_omaha(args.channel)
    if not url:
        sys.exit(0)
    print(f"[+] Versión : {version}")
    print(f"[+] URL     : {url}")
    print(f"[+] Formato : {url.split('.')[-1].upper()}")

    # 2. Descargar
    print(f"[*] Descargando paquete...")
    pkg_bytes = download_with_progress(url, session)
    print(f"[+] Descargado: {len(pkg_bytes)/1024/1024:.1f} MB  "
          f"(magic: {pkg_bytes[:4]})")

    if args.save_pkg:
        with open(args.save_pkg, "wb") as f:
            f.write(pkg_bytes)
        print(f"[+] Guardado en {args.save_pkg}")

    # 3. Extraer DLLs
    print(f"[*] Extrayendo DLLs del paquete...")
    dlls = extract_dlls(pkg_bytes)
    if not dlls:
        print("[-] No se encontró ningún DLL objetivo")
        print("    Usa --save-pkg para inspeccionar el paquete manualmente")
        sys.exit(1)
    for name, data in dlls.items():
        print(f"  [+] {name}: {len(data)/1024/1024:.1f} MB")

    chrome_dll  = dlls.get("chrome.dll")
    runtime_dll = dlls.get("chrome_platform_runtime.dll")

    if args.save_dll and chrome_dll:
        with open(args.save_dll, "wb") as f:
            f.write(chrome_dll)
        print(f"[+] chrome.dll guardado en {args.save_dll}")

    if args.save_runtime and runtime_dll:
        with open(args.save_runtime, "wb") as f:
            f.write(runtime_dll)
        print(f"[+] chrome_platform_runtime.dll guardado en {args.save_runtime}")

    # 4. Extraer salt (de chrome.dll)
    if chrome_dll:
        print(f"[*] Extrayendo salt de chrome.dll...")
        result = extract_salt_from_bytes(chrome_dll)
        if result:
            salt, salt_va, insn = result
            print(f"\n{'='*55}")
            print(f"  Chrome version  : {version}  [{args.channel}]")
            print(f"  Salt            : {salt}")
            print(f"  VA del string   : {salt_va:#x}")
            print(f"  Instrucción     : {insn.address:#x}  {insn.mnemonic} {insn.op_str}")
            print(f"{'='*55}")
        else:
            print("[-] Salt no encontrado en chrome.dll")
    else:
        print("[-] chrome.dll no encontrado en el paquete")

    # 5. Obtener chrome_platform_runtime.dll (componente aparte)
    runtime_dll = dlls.get("chrome_platform_runtime.dll")
    if not runtime_dll:
        print("[*] No está en el instalador; es un componente. Pidiéndolo a Omaha...")
        try:
            cver, curl = query_omaha_component(version, COMPONENT_ID)
            if curl:
                print(f"[+] Componente {cver}: {curl}")
                runtime_dll = extract_dlls(download_with_progress(curl, session)) \
                                  .get("chrome_platform_runtime.dll")
        except Exception as e:
            print(f"  [!] Omaha componente falló: {e}")
    if not runtime_dll:
        print("[*] Fallback: buscando en la instalación local de Chrome...")
        runtime_dll, rpath = find_runtime_locally()
        if runtime_dll:
            print(f"[+] Encontrado localmente: {rpath}")

    if runtime_dll:
        print("[*] Extrayendo claves HMAC de chrome_platform_runtime.dll...")
        key_info = extract_keys_to_dict(runtime_dll)
        print(key_info)
    else:
        print("[-] chrome_platform_runtime.dll no disponible (ni componente ni local)")


if __name__ == "__main__":
    main()
