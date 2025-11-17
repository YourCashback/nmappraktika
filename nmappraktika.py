import nmap
import time
import json
import os
from concurrent.futures import ThreadPoolExecutor, as_completed

IP_FILE = "/home/kali/Downloads/ip_list.txt"
OUTPUT_FILE = "/home/kali/Downloads/tls_scan_results.txt"
STATE_FILE = "/home/kali/Downloads/tls_scan_results.json"
LOG_CHANGES_FILE = "/home/kali/Downloads/scan_changes.log"

def read_ip_list(filename):
    ip_map = {}
    with open(filename, "r") as f:
        for line in f:
            parts = line.strip().split()
            if not parts:
                continue
            ip = parts[0]
            hostname = parts[1] if len(parts) > 1 else "имя не указано"
            ip_map[ip] = hostname  # сохраняем последнее имя хоста
    return [{"ip": ip, "hostname": hostname} for ip, hostname in ip_map.items()]

def extract_tls_versions(script_output):
    versions = []
    for line in script_output.splitlines():
        line = line.strip()
        if line.startswith("TLSv") or line.startswith("SSLv"):
            versions.append(line.split(":")[0])
    return sorted(set(versions))

def scan_single_host(entry):
    ip = entry["ip"]
    hostname = entry["hostname"]
    print(f"[~] Сканирование: {ip} ({hostname})")

    scanner = nmap.PortScanner()
    result = {"hostname": hostname, "ports": {}}

    try:
        scanner.scan(hosts=ip, arguments='-p- -T4 --script ssl-enum-ciphers')

        if ip not in scanner.all_hosts():
            result["error"] = "Хост не отвечает"
            return ip, result

        for proto in scanner[ip].all_protocols():
            for port in scanner[ip][proto]:
                port_data = scanner[ip][proto][port]
                if port_data['state'] == 'open':
                    service = port_data.get('name', 'unknown')
                    tls_versions = []

                    script_output = port_data.get('script', {})
                    if 'ssl-enum-ciphers' in script_output:
                        tls_versions = extract_tls_versions(script_output['ssl-enum-ciphers'])

                    result["ports"][port] = {
                        "service": service,
                        "ssl_tls_versions": tls_versions
                    }

    except Exception as e:
        result["error"] = f"Ошибка: {e}"

    return ip, result

def scan_all_hosts(ip_list):
    results = {}
    with ThreadPoolExecutor(max_workers=len(ip_list)) as executor:
        futures = {executor.submit(scan_single_host, entry): entry for entry in ip_list}
        for future in as_completed(futures):
            ip, result = future.result()
            results[ip] = result
    return results

def normalize_entry(entry):
    # Извлечь только "порты" с нормализацией версий TLS/SSL (пустые заменяем на "........")
    ports_norm = {}
    if "ports" in entry:
        for port, info in entry["ports"].items():
            tls_versions = info.get("ssl_tls_versions") or []
            # Если пусто — заменяем на ['........']
            if not tls_versions:
                tls_versions = ["........"]
            ports_norm[int(port)] = {
                "service": info.get("service", "unknown"),
                "ssl_tls_versions": sorted(tls_versions)
            }
    return ports_norm

def compare_results(old_data, new_data):
    changes = []

    for ip, new_entry in new_data.items():
        hostname = new_entry.get("hostname", "имя не указано")
        if "error" in new_entry:
            continue

        old_entry = old_data.get(ip, {})
        old_ports = normalize_entry(old_entry)
        new_ports = normalize_entry(new_entry)

        old_port_set = set(old_ports)
        new_port_set = set(new_ports)

        for port in new_port_set - old_port_set:
            svc = new_ports[port]["service"]
            tls = ", ".join(new_ports[port]["ssl_tls_versions"])
            changes.append(f"[{ip} ({hostname})] Появился новый порт: {port} ({svc}) {tls}")

        for port in old_port_set - new_port_set:
            svc = old_ports[port]["service"]
            changes.append(f"[{ip} ({hostname})] Порт {port} больше не обнаружен")

        for port in new_port_set & old_port_set:
            old_tls = set(old_ports[port]["ssl_tls_versions"])
            new_tls = set(new_ports[port]["ssl_tls_versions"])
            if old_tls != new_tls:
                old_str = ", ".join(sorted(old_tls))
                new_str = ", ".join(sorted(new_tls))
                changes.append(f"[{ip} ({hostname})] Обновлены версии TLS на порту {port}: {old_str} → {new_str}")

    # Запишем изменения в лог для отладки
    with open(LOG_CHANGES_FILE, "a", encoding="utf-8") as logf:
        logf.write(f"\n=== Сканирование {time.strftime('%Y-%m-%d %H:%M:%S')} ===\n")
        if changes:
            for line in changes:
                logf.write(line + "\n")
        else:
            logf.write("Изменений не обнаружено\n")

    return changes

def write_results(results, filename, elapsed_minutes, changes):
    with open(filename, "w", encoding="utf-8") as f:
        for ip, data in results.items():
            hostname = data.get("hostname", "имя не указано")
            f.write(f"\n=== ХОСТ: {ip} ({hostname}) ===\n")

            if "error" in data:
                f.write(f"{data['error']}\n")
                continue

            for port, info in sorted(data["ports"].items()):
                service = info["service"]
                tls_info = ", ".join(info['ssl_tls_versions']) if info['ssl_tls_versions'] else "........"
                f.write(f"Порт {str(port).ljust(5)}\t{service:<20}{tls_info}\n")

        if changes:
            f.write("\n=== ИЗМЕНЕНИЯ ПО СРАВНЕНИЮ С ПРЕДЫДУЩИМ СКАНИРО-ВАНИЕМ ===\n")
            for line in changes:
                f.write(line + "\n")

        f.write(f"\n=== ВРЕМЯ ВЫПОЛНЕНИЯ: {elapsed_minutes:.2f} мин ===\n")

def save_state_json(results, filename):
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)

def load_previous_state(filename):
    if not os.path.exists(filename):
        return {}
    with open(filename, "r", encoding="utf-8") as f:
        return json.load(f)

if __name__ == "__main__":
    start_time = time.time()
    ip_list = read_ip_list(IP_FILE)

    previous_state = load_previous_state(STATE_FILE)
    current_state = scan_all_hosts(ip_list)

    changes = compare_results(previous_state, current_state)
    elapsed = time.time() - start_time
    elapsed_minutes = elapsed / 60

    write_results(current_state, OUTPUT_FILE, elapsed_minutes, changes)
    save_state_json(current_state, STATE_FILE)

    print(f"\n✅ Готово! Отчёт сохранён в {OUTPUT_FILE}")
    if changes:
        print(f"🔄 Обнаружено {len(changes)} изменений по сравнению с предыдущим за-пуском")
    else:
        print("ℹ️ Изменений не обнаружено")
    print(f"⏱️ Время выполнения: {elapsed_minutes:.2f} минут")
