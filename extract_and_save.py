import json, datetime, requests
from chrome_real_fetcher import (
    query_omaha,
    query_omaha_component,
    download_with_progress,
    extract_dlls,
    extract_salt_from_bytes,
    extract_keys_to_dict,
)
try:
    from chrome_real_fetcher import COMPONENT_ID
except ImportError:
    COMPONENT_ID = "jidecimafobogahglicpmeajcaaaibib"

CHANNELS = ["stable", "beta", "dev", "canary"]

def _load(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}

def _migrate_channel(entry):
    if not entry:
        return {}
    if "history" in entry and "current" in entry:
        return entry
    if "version" in entry and "salt" in entry:
        old = {
            "version": entry["version"],
            "salt": entry["salt"],
            "date": entry.get("date", datetime.date.today().isoformat()),
        }
        return {"current": old, "history": [old]}
    return entry

def _append_channel_history(results, channel, version, salt):
    channel_data = _migrate_channel(results.get(channel, {}))
    history = channel_data.get("history", [])

    if any(e.get("version") == version for e in history):
        print(f"[=] {channel}: {version} ya registrado en historial")
        return False

    entry = {
        "version": version,
        "salt": salt,
        "date": datetime.date.today().isoformat(),
    }
    history.insert(0, entry)  # más reciente primero

    results[channel] = {
        "current": entry,
        "history": history,
    }
    return True

def _append_component_history(keys_data, component_id, cver, key_info):
    comp_data = keys_data.get("component", {})
    if "history" in comp_data and "current" in comp_data:
        history = comp_data["history"]
    elif "version" in comp_data:
        old = {
            "component_id":   comp_data.get("component_id", component_id),
            "version":        comp_data["version"],
            "table_offset":   comp_data.get("table_offset"),
            "runtime_sha256": comp_data.get("runtime_sha256"),
            "keys":           comp_data.get("keys", {}),
            "labels":         comp_data.get("labels", {}),
            "date":           comp_data.get("date", datetime.date.today().isoformat()),
        }
        history = [old]
    else:
        history = []

    if any(e.get("version") == cver for e in history):
        print(f"[=] componente: {cver} ya registrado en historial")
        return False

    entry = {
        "component_id":   component_id,
        "version":        cver,
        "table_offset":   key_info["table_offset"],
        "runtime_sha256": key_info["sha256"],
        "keys":           key_info["keys"],
        "labels":         key_info["labels"],
        "date":           datetime.date.today().isoformat(),
    }
    history.insert(0, entry)

    keys_data["component"] = {
        "current": entry,
        "history": history,
    }
    return True

results   = _load("data.json")
keys_data = _load("keys.json")

session = requests.Session()
session.headers["User-Agent"] = "GoogleUpdater 160.0.8193.0"
version = None

for channel in CHANNELS:
    try:
        version, url = query_omaha(channel)
        if not url:
            print(f"[=] {channel}: sin actualización")
            continue

        pkg = download_with_progress(url, session)
        chrome_dll = extract_dlls(pkg).get("chrome.dll")
        if not chrome_dll:
            print(f"[!] {channel}: chrome.dll ausente")
            continue

        result = extract_salt_from_bytes(chrome_dll)
        if result:
            salt, _, _ = result
            if _append_channel_history(results, channel, version, salt):
                print(f"[✓] {channel}: {version} → salt {salt}")
        else:
            print(f"[!] {channel}: salt no encontrado")
    except Exception as e:
        print(f"[!] {channel}: {e}")

try:
    major = version.split(".")[0]
    session.headers.update({
        "User-Agent": f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36",
        "X-Goog-Update-AppId": COMPONENT_ID,
        "X-Goog-Update-Interactivity": "fg",
        "X-Goog-Update-Updater": f"chrome-{version}"
    })
    cver, curl = query_omaha_component(version, COMPONENT_ID)
    if not curl:
        print("[=] componente: sin actualización / appid no disponible")
    else:
        comp = download_with_progress(curl, session)
        runtime_dll = extract_dlls(comp).get("chrome_platform_runtime.dll")  # CRX3 anidado
        if not runtime_dll:
            print("[!] componente: chrome_platform_runtime.dll ausente en el CRX")
        else:
            key_info = extract_keys_to_dict(runtime_dll)
            if key_info:
                if _append_component_history(keys_data, COMPONENT_ID, cver, key_info):
                    print(f"[✓] componente {cver} → {len(key_info['keys'])} claves")
            else:
                print(f"[!] componente {cver}: claves no encontradas (¿cambió el esquema?)")
except Exception as e:
    print(f"[!] componente: {e}")

now = datetime.datetime.now(datetime.timezone.utc).isoformat()
results["updated_at"]   = now
keys_data["updated_at"] = now

with open("data.json", "w") as f:
    json.dump(results, f, indent=2)
with open("keys.json", "w") as f:
    json.dump(keys_data, f, indent=2)

print("\n[+] Guardado: data.json (salt por canal) y keys.json (claves del componente)")
