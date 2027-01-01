import os
import sys
import json
import time
import base64
import random
import urllib.parse
import subprocess
import threading
from queue import Queue
from concurrent.futures import ThreadPoolExecutor, as_completed

SOURCES = [
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2",
    "https://raw.githubusercontent.com/mianfeifq/share/main/README.md"
]

curl_error_lock = threading.Lock()
curl_error_count = 0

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
                    'security': data.get('tls') or 'none',
                    'sni': data.get('sni') or data.get('host') or data.get('add') or '',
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
            method, password, address, port = '', '', '', ''
            
            # Попытка 1: SIP002 (userinfo закодирован как base64(method:password))
            try:
                decoded_user = get_base64_decoded(parsed.username)
                if ':' in decoded_user:
                    method, password = decoded_user.split(':', 1)
                    address = parsed.hostname
                    port = parsed.port
            except Exception:
                pass

            # Попытка 2: Legacy формат (вся строка после ss:// до # закодирована как base64(method:password@host:port))
            if not method or not password or not address:
                try:
                    payload = link[5:]
                    if '#' in payload:
                        payload = payload.split('#')[0]
                    
                    decoded_legacy = get_base64_decoded(payload)
                    if '@' in decoded_legacy:
                        user_part, host_part = decoded_legacy.rsplit('@', 1)
                        if ':' in user_part:
                            method, password = user_part.split(':', 1)
                        
                        if ':' in host_part:
                            if host_part.startswith('[') and ']' in host_part:
                                address = host_part.split(']')[0] + ']'
                                port = int(host_part.split(']:')[-1])
                            else:
                                address, port_str = host_part.rsplit(':', 1)
                                port = int(port_str)
                except Exception:
                    pass

            if method and password and address and port:
                return {
                    'protocol': 'shadowsocks',
                    'address': address,
                    'port': int(port),
                    'method': method,
                    'password': password,
                    'name': urllib.parse.unquote(parsed.fragment) or 'SS'
                }
                
    except Exception:
        return None
    
    return None

def build_config(data, socks_port):
    # Убран sniffing, так как он часто вызывает нестабильность в кастомных сборках Xray
    inbound = {
        "port": socks_port,
        "listen": "127.0.0.1",
        "protocol": "socks",
        "settings": {"auth": "noauth", "udp": False}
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
            stream["tlsSettings"] = {"serverName": data['sni'], "allowInsecure": True}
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
            stream["tlsSettings"] = {"serverName": data['sni'], "allowInsecure": True}
        if data['network'] == 'ws':
            stream["wsSettings"] = {"path": data['path'], "headers": {"Host": data['host']} if data['host'] else {}}

    elif data['protocol'] == 'trojan':
        outbound["settings"] = {
            "servers": [{"address": data['address'], "port": data['port'], "password": data['password'], "level": 0}]
        }
        stream = outbound["streamSettings"]
        stream["network"] = data['network']
        stream["security"] = "tls"
        stream["tlsSettings"] = {"serverName": data['sni'], "allowInsecure": True}
        if data['network'] == 'ws':
            stream["wsSettings"] = {"path": data['path'], "headers": {"Host": data['host']} if data['host'] else {}}

    elif data['protocol'] == 'shadowsocks':
        outbound["settings"] = {
            "servers": [{
                "address": data['address'], 
                "port": data['port'], 
                "method": data['method'], 
                "password": data['password'], 
                "level": 0
            }]
        }

    return {
        "log": {"loglevel": "warning"},
        "inbounds": [inbound],
        "outbounds": [outbound]
    }

def test_proxy(link, data, socks_port, port_queue):
    global curl_error_count
    config_path = f"/tmp/xray_config_{socks_port}.json"
    config_dict = None
    
    try:
        config_dict = build_config(data, socks_port)
        with open(config_path, 'w') as f:
            json.dump(config_dict, f)
    except Exception as e:
        print(f"[{socks_port}] Config write error: {e}")
        port_queue.put(socks_port)
        return None

    proc = None
    try:
        # ВАЖНО: Перехватываем И stdout, И stderr, чтобы не пропустить ошибку, 
        # если Xray выводит её в stdout (что объясняет пустой stderr в логах)
        proc = subprocess.Popen(
            ['./xray', 'run', '-c', config_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True
        )
        
        time.sleep(1.5)
        
        if proc.poll() is not None:
            output = proc.stdout.read() if proc.stdout else ""
            print(f"[{socks_port}] Xray crashed immediately. Target: {data['address']}:{data['port']} ({data['protocol']})")
            print(f"  -> ReturnCode: {proc.returncode}")
            print(f"  -> Output: {repr(output)}")
            if config_dict:
                print(f"  -> Full Config: {json.dumps(config_dict, indent=2)}")
            return None

        test_urls = [
            'http://www.gstatic.com/generate_204',
            'http://cp.cloudflare.com/generate_204',
            'http://connectivitycheck.platform.hicloud.com/generate_204',
            'http://clients3.google.com/generate_204'
        ]
        
        valid_codes = ('200', '204', '301', '302')
        
        for url in test_urls:
            try:
                start_time = time.time()
                
                result = subprocess.run(
                    [
                        'curl', '-s', '-o', '/dev/null', '-w', '%{http_code}',
                        '-x', f'socks5h://127.0.0.1:{socks_port}',
                        '--connect-timeout', '4',
                        '--max-time', '5',
                        url
                    ],
                    capture_output=True,
                    text=True,
                    timeout=6
                )
                
                ping = int((time.time() - start_time) * 1000)
                http_code = result.stdout.strip()
                
                if http_code in valid_codes:
                    return {
                        'link': link, 
                        'name': data.get('name', 'Proxy'), 
                        'ping': ping,
                        'protocol': data['protocol'],
                        'original_b64': data.get('original_b64', '')
                    }
                else:
                    with curl_error_lock:
                        if curl_error_count < 5:
                            curl_error_count += 1
                            current_count = curl_error_count
                            print(f"[CURL FAIL #{current_count}] Port: {socks_port}, Target: {data['address']}:{data['port']}, URL: {url}")
                            print(f"  -> ReturnCode: {result.returncode}, HTTP: {http_code}, Stderr: {result.stderr.strip()}")
                            
            except subprocess.TimeoutExpired:
                with curl_error_lock:
                    if curl_error_count < 5:
                        curl_error_count += 1
                        print(f"[CURL FAIL #{curl_error_count}] Port: {socks_port}, Target: {data['address']}:{data['port']}, Error: Subprocess Timeout (6s)")
            except Exception as e:
                with curl_error_lock:
                    if curl_error_count < 5:
                        curl_error_count += 1
                        print(f"[CURL FAIL #{curl_error_count}] Port: {socks_port}, Target: {data['address']}:{data['port']}, Error: {str(e)}")

    except Exception as e:
        print(f"[{socks_port}] Test proxy exception: {e}")
    finally:
        # 1. ГАРАНТИРОВАННО завершаем процесс Xray ПЕРЕД возвратом порта
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=1)
                except Exception:
                    pass
        
        # 2. Удаляем временный файл
        if os.path.exists(config_path):
            try:
                os.remove(config_path)
            except Exception:
                pass
        
        # 3. Возвращаем порт в очередь строго в самой последней строке блока finally
        port_queue.put(socks_port)

    return None

def main():
    print("="*60)
    print("DIAGNOSTIC: Checking environment...")
    print(f"Current directory: {os.getcwd()}")
    print(f"Files in directory: {os.listdir('.')}")
    
    xray_path = './xray'
    if os.path.exists(xray_path):
        size = os.path.getsize(xray_path)
        print(f"Xray binary found. Size: {size} bytes.")
        try:
            os.chmod(xray_path, 0o755)
            version_result = subprocess.run([xray_path, 'version'], capture_output=True, text=True, timeout=5)
            print(f"Xray version check: returncode={version_result.returncode}")
            print(f"  stdout: {version_result.stdout.strip()}")
            print(f"  stderr: {version_result.stderr.strip()}")
        except Exception as e:
            print(f"Failed to run Xray version: {e}")
    else:
        print("ERROR: ./xray binary NOT FOUND!")
        sys.exit(1)

    print("Checking for curl...")
    curl_check = subprocess.run(['curl', '--version'], capture_output=True, text=True)
    if curl_check.returncode != 0:
        print("WARNING: curl might not be installed or working correctly.")
    else:
        print("curl is available.")
    print("="*60)

    print("Fetching proxy lists...")
    raw_links = set()
    for url in SOURCES:
        try:
            resp = subprocess.run(['curl', '-s', '-m', '10', url], capture_output=True, text=True)
            text = resp.stdout
            if not text:
                continue
                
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
    if valid_links:
        print("Sample parsed proxy:", valid_links[0][1])
    
    random.shuffle(valid_links)
    to_test = valid_links[:500]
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
