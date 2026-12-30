import os
import sys
import json
import time
import base64
import random
import urllib.parse
import subprocess
import requests
from queue import Queue
from concurrent.futures import ThreadPoolExecutor, as_completed

SOURCES = [
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2",
    "https://raw.githubusercontent.com/mianfeifq/share/main/README.md"
]

def get_base64_decoded(text):
    try:
        padded = text + '=' * (-len(text) % 4)
        return base64.b64decode(padded).decode('utf-8')
    except Exception:
        return text

def parse_proxy(link):
    link = link.strip()
    if not link:
        return None
    
    try:
        if link.startswith('vmess://'):
            b64 = link[8:]
            try:
                data = json.loads(get_base64_decoded(b64))
                return {
                    'protocol': 'vmess',
                    'address': data.get('add'),
                    'port': int(data.get('port')),
                    'uuid': data.get('id'),
                    'network': data.get('net', 'tcp'),
                    'security': data.get('tls', 'none'),
                    'sni': data.get('sni', data.get('add', '')),
                    'path': data.get('path', ''),
                    'host': data.get('host', ''),
                    'name': data.get('ps', 'VMess'),
                    'original_b64': b64
                }
            except Exception:
                return None
                
        elif link.startswith('vless://'):
            parsed = urllib.parse.urlparse(link)
            params = urllib.parse.parse_qs(parsed.query)
            def get_param(key, default=''):
                return params.get(key, [default])[0]
            
            return {
                'protocol': 'vless',
                'address': parsed.hostname,
                'port': parsed.port,
                'uuid': parsed.username,
                'network': get_param('type', 'tcp'),
                'security': get_param('security', 'none'),
                'sni': get_param('sni', parsed.hostname),
                'pbk': get_param('pbk', ''),
                'sid': get_param('sid', ''),
                'fp': get_param('fp', 'chrome'),
                'path': get_param('path', ''),
                'host': get_param('host', ''),
                'serviceName': get_param('serviceName', ''),
                'name': urllib.parse.unquote(parsed.fragment) or 'VLESS'
            }
            
        elif link.startswith('trojan://'):
            parsed = urllib.parse.urlparse(link)
            params = urllib.parse.parse_qs(parsed.query)
            def get_param(key, default=''):
                return params.get(key, [default])[0]
            
            return {
                'protocol': 'trojan',
                'address': parsed.hostname,
                'port': parsed.port,
                'password': parsed.username,
                'network': get_param('type', 'tcp'),
                'security': 'tls',
                'sni': get_param('sni', parsed.hostname),
                'path': get_param('path', ''),
                'host': get_param('host', ''),
                'name': urllib.parse.unquote(parsed.fragment) or 'Trojan'
            }
            
        elif link.startswith('ss://'):
            parsed = urllib.parse.urlparse(link)
            userinfo = parsed.username
            method, password = '', ''
            
            try:
                decoded = get_base64_decoded(userinfo)
                if ':' in decoded:
                    method, password = decoded.split(':', 1)
                else:
                    method, password = userinfo.split(':', 1)
            except Exception:
                if ':' in userinfo:
                    method, password = userinfo.split(':', 1)
                else:
                    return None
            
            return {
                'protocol': 'shadowsocks',
                'address': parsed.hostname,
                'port': parsed.port,
                'method': method,
                'password': password,
                'name': urllib.parse.unquote(parsed.fragment) or 'SS'
            }
    except Exception:
        return None
    
    return None

def build_config(data, socks_port):
    inbound = {
        "port": socks_port,
        "listen": "127.0.0.1",
        "protocol": "socks",
        "settings": {"auth": "noauth", "udp": False},
        "sniffing": {"enabled": True, "destOverride": ["http", "tls"]}
    }

    outbound = {"protocol": data['protocol'], "settings": {}, "streamSettings": {}}

    if data['protocol'] == 'vless':
        outbound["settings"] = {
            "vnext": [{
                "address": data['address'],
                "port": data['port'],
                "users": [{"id": data['uuid'], "encryption": "none", "level": 0}]
            }]
        }
        stream = outbound["streamSettings"]
        stream["network"] = data['network']
        stream["security"] = data['security']
        
        if data['security'] == 'tls':
            stream["tlsSettings"] = {"serverName": data['sni'], "allowInsecure": False}
        elif data['security'] == 'reality':
            stream["realitySettings"] = {
                "serverName": data['sni'],
                "publicKey": data['pbk'],
                "shortId": data['sid'],
                "fingerprint": data['fp']
            }

        if data['network'] == 'ws':
            stream["wsSettings"] = {"path": data['path'], "headers": {"Host": data['host']} if data['host'] else {}}
        elif data['network'] == 'grpc':
            stream["grpcSettings"] = {"serviceName": data['serviceName']}

    elif data['protocol'] == 'vmess':
        outbound["settings"] = {
            "vnext": [{
                "address": data['address'],
                "port": data['port'],
                "users": [{"id": data['uuid'], "alterId": 0, "security": "auto", "level": 0}]
            }]
        }
        stream = outbound["streamSettings"]
        stream["network"] = data['network']
        stream["security"] = data['security']
        if data['security'] == 'tls':
            stream["tlsSettings"] = {"serverName": data['sni'], "allowInsecure": False}
        if data['network'] == 'ws':
            stream["wsSettings"] = {"path": data['path'], "headers": {"Host": data['host']} if data['host'] else {}}

    elif data['protocol'] == 'trojan':
        outbound["settings"] = {
            "servers": [{"address": data['address'], "port": data['port'], "password": data['password'], "level": 0}]
        }
        stream = outbound["streamSettings"]
        stream["network"] = data['network']
        stream["security"] = "tls"
        stream["tlsSettings"] = {"serverName": data['sni'], "allowInsecure": False}
        if data['network'] == 'ws':
            stream["wsSettings"] = {"path": data['path'], "headers": {"Host": data['host']} if data['host'] else {}}

    elif data['protocol'] == 'shadowsocks':
        outbound["settings"] = {
            "servers": [{"address": data['address'], "port": data['port'], "method": data['method'], "password": data['password'], "level": 0}]
        }

    return {
        "log": {"loglevel": "none"},
        "inbounds": [inbound],
        "outbounds": [outbound]
    }

def test_proxy(link, data, socks_port, port_queue):
    config_path = f"/tmp/xray_config_{socks_port}.json"
    with open(config_path, 'w') as f:
        json.dump(build_config(data, socks_port), f)

    proc = None
    try:
        proc = subprocess.Popen(
            ['./xray', 'run', '-c', config_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        time.sleep(0.4)
        start_time = time.time()

        proxies = {
            'http': f'socks5h://127.0.0.1:{socks_port}',
            'https': f'socks5h://127.0.0.1:{socks_port}'
        }
        
        for _ in range(2):
            try:
                response = requests.get(
                    'http://www.gstatic.com/generate_204',
                    proxies=proxies,
                    timeout=3.0
                )
                if response.status_code in (200, 204):
                    ping = int((time.time() - start_time) * 1000)
                    return {
                        'link': link, 
                        'name': data.get('name', 'Proxy'), 
                        'ping': ping,
                        'protocol': data['protocol'],
                        'original_b64': data.get('original_b64', '')
                    }
            except requests.exceptions.RequestException:
                time.sleep(0.3)

    except Exception:
        pass
    finally:
        port_queue.put(socks_port)
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                proc.kill()
        if os.path.exists(config_path):
            os.remove(config_path)

    return None

def main():
    print("Fetching proxy lists...")
    raw_links = set()
    for url in SOURCES:
        try:
            resp = requests.get(url, timeout=10)
            text = resp.text
            try:
                decoded = get_base64_decoded(text)
                raw_links.update(decoded.splitlines())
            except Exception:
                raw_links.update(text.splitlines())
        except Exception as e:
            print(f"Failed to fetch {url}: {e}")

    print(f"Total raw lines fetched: {len(raw_links)}")
    
    valid_links = []
    for link in raw_links:
        data = parse_proxy(link)
        if data and data.get('address') and data.get('port'):
            valid_links.append((link, data))

    print(f"Valid parsed proxies: {len(valid_links)}")
    
    random.shuffle(valid_links)
    to_test = valid_links[:300]
    print(f"Testing top {len(to_test)} random proxies...")

    results = []
    port_queue = Queue()
    for i in range(20000, 20100):
        port_queue.put(i)

    with ThreadPoolExecutor(max_workers=25) as executor:
        futures = []
        for link, data in to_test:
            port = port_queue.get()
            futures.append(executor.submit(test_proxy, link, data, port, port_queue))

        for future in as_completed(futures):
            res = future.result()
            if res:
                results.append(res)

    print(f"Working proxies found: {len(results)}")
    
    if len(results) < 5:
        print("Less than 5 working proxies found. Keeping old sub.txt if it exists.")
        if os.path.exists('sub.txt'):
            sys.exit(0)
        else:
            print("Warning: No old sub.txt found and less than 5 proxies working.")
            sys.exit(1)

    results.sort(key=lambda x: x['ping'])
    top_30 = results[:30]

    print("Writing top 30 to sub.txt...")
    with open('sub.txt', 'w', encoding='utf-8') as f:
        for res in top_30:
            clean_name = "".join(c for c in res['name'] if c.isalnum() or c in (' ', '-', '_')).strip()
            ping_str = f"{clean_name} [{res['ping']}ms]"
            
            if res['protocol'] == 'vmess':
                try:
                    b64_data = res['original_b64']
                    padded = b64_data + '=' * (-len(b64_data) % 4)
                    vmess_dict = json.loads(base64.b64decode(padded).decode('utf-8'))
                    vmess_dict['ps'] = ping_str
                    new_b64 = base64.b64encode(json.dumps(vmess_dict, ensure_ascii=False).encode('utf-8')).decode('utf-8')
                    new_link = f"vmess://{new_b64}"
                except Exception:
                    new_link = f"{res['link']}#{urllib.parse.quote(ping_str)}"
            else:
                parsed = urllib.parse.urlparse(res['link'])
                new_parsed = parsed._replace(fragment=urllib.parse.quote(ping_str))
                new_link = urllib.parse.urlunparse(new_parsed)
            
            f.write(new_link + '\n')

    print("Done!")

if __name__ == '__main__':
    main()
