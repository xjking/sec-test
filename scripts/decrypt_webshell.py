#!/usr/bin/env python3
"""
Webshell 加密通信解密工具
==============================
支持：AES (CBC/ECB/CTR) / DES / XOR / Base64 / Hex / Rot13

用法：
    python3 decrypt_webshell.py --pcap /path/to/xxx.pcap --config '{"encrypt_type":"aes","aes_key":"...","aes_iv":"..."}'
    python3 decrypt_webshell.py --pcap /path/to/xxx.pcap --mode interactive
"""
import argparse
import base64
import json
import os
import re
import subprocess
import sys
import textwrap
from urllib.parse import unquote

# ─── 依赖检查 ────────────────────────────────────────────────────
try:
    from Crypto.Cipher import AES, DES, DES3
    from Crypto.Util.Padding import unpad
except ImportError:
    print("[ERROR] 缺少 pycryptodome，请运行: pip install pycryptodome")
    sys.exit(1)

# ─── 颜色输出 ────────────────────────────────────────────────────
RED = '\033[91m'
GREEN = '\033[92m'
YELLOW = '\033[93m'
BLUE = '\033[94m'
RESET = '\033[0m'


def cprint(msg, color='green'):
    color_map = {'red': RED, 'green': GREEN, 'yellow': YELLOW, 'blue': BLUE}
    print(f"{color_map.get(color, '')}{msg}{RESET}")


# ─── 解密核心函数 ────────────────────────────────────────────────

def decode_aes(encrypted_data: bytes, key: bytes, iv: bytes = None,
               mode_str: str = "CBC") -> bytes:
    """AES 解密，支持 CBC/ECB/CTR"""
    mode = getattr(AES, f"MODE_{mode_str.upper()}", AES.MODE_CBC)
    if mode == AES.MODE_CBC:
        cipher = AES.new(key, mode, iv or b'\x00' * 16)
    elif mode == AES.MODE_ECB:
        cipher = AES.new(key, mode)
    elif mode == AES.MODE_CTR:
        from Crypto.Util import Counter
        ctr = Counter.new(128, initial_value=int.from_bytes(iv or b'\x00' * 16, 'big'))
        cipher = AES.new(key, mode, counter=ctr)
    else:
        cipher = AES.new(key, mode, iv or b'\x00' * 16)

    decrypted = cipher.decrypt(encrypted_data)
    try:
        decrypted = unpad(decrypted, AES.block_size)
    except Exception:
        pass
    return decrypted


def decode_des(encrypted_data: bytes, key: bytes, iv: bytes = None,
                mode_str: str = "CBC") -> bytes:
    """DES 解密"""
    mode = getattr(DES, f"MODE_{mode_str.upper()}", DES.MODE_CBC)
    cipher = DES.new(key, mode, iv or b'\x00' * 8)
    decrypted = cipher.decrypt(encrypted_data)
    try:
        decrypted = unpad(decrypted, DES.block_size)
    except Exception:
        pass
    return decrypted


def decode_xor(data: bytes, key) -> bytes:
    """XOR 解密（支持单字节或多字节 key）"""
    if isinstance(key, int):
        return bytes(b ^ key for b in data)
    key_bytes = key if isinstance(key, bytes) else key.encode()
    return bytes(data[i] ^ key_bytes[i % len(key_bytes)] for i in range(len(data)))


def decode_rot13(data: bytes) -> bytes:
    """Rot13 解密"""
    table = bytes.maketrans(
        b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz',
        b'NOPQRSTUVWXYZABCDEFGHIJKLMNopqrstuvwxyzabcdefghijklm'
    )
    return data.translate(table)


def decode_payload(raw_data: bytes, config: dict) -> str:
    """
    统一解密入口
    raw_data: 密文字节
    返回: 解密后的明文字符串
    """
    et = config.get("encrypt_type", "base64").lower()
    try:
        if et == "aes":
            key = config["aes_key"]
            if isinstance(key, str):
                key = key.encode('utf-8')
            dec = decode_aes(raw_data, key,
                             config.get("aes_iv", b'\x00' * 16),
                             config.get("aes_mode", "CBC"))
        elif et == "des":
            key = config["des_key"]
            if isinstance(key, str):
                key = key.encode('utf-8')
            dec = decode_des(raw_data, key,
                             config.get("des_iv", b'\x00' * 8),
                             config.get("des_mode", "CBC"))
        elif et == "xor":
            dec = decode_xor(raw_data, config.get("xor_key", 0xFF))
        elif et == "rot13":
            dec = decode_rot13(raw_data)
        elif et == "hex":
            dec = bytes.fromhex(raw_data.decode('utf-8', errors='ignore'))
        elif et == "base64":
            dec = base64.b64decode(raw_data)
        else:
            dec = raw_data

        # 尝试多种编码还原明文
        for enc in ['utf-8', 'gbk', 'latin-1', 'ascii']:
            try:
                return dec.decode(enc).strip('\x00\n\r ')
            except UnicodeDecodeError:
                continue
        return dec.hex()

    except Exception as e:
        return f"[DECODE_ERROR: {e}]"


def detect_encoding(raw_bytes: bytes) -> str:
    """检测编码类型（Base64 / Hex / Plain）"""
    text = raw_bytes.decode('utf-8', errors='ignore').strip()
    # Base64 特征
    if re.fullmatch(r'[A-Za-z0-9+/]{20,}={0,2}', text):
        return 'base64'
    # Hex 特征
    if re.fullmatch(r'[a-fA-F0-9]{20,}', text) and len(text) % 2 == 0:
        return 'hex'
    return 'plain'


# ─── pcap 提取 ──────────────────────────────────────────────────

def extract_http_from_pcap(pcap_path: str, filter_expr: str = None) -> list:
    """从 pcap 中提取 HTTP 数据"""
    base_cmd = ['tshark', '-r', pcap_path, '-Y', 'http', '-T', 'fields']
    fields = ['frame.time_relative', 'ip.src', 'ip.dst',
              'http.request.method', 'http.request.uri',
              'http.host', 'http.response.code',
              'http.content_type', 'http.file_data',
              'http.cookie', 'http.user_agent']

    cmd = base_cmd + ['-e', 'frame.time_relative',
                       '-e', 'ip.src', '-e', 'ip.dst',
                       '-e', 'http.request.method',
                       '-e', 'http.request.uri',
                       '-e', 'http.host',
                       '-e', 'http.response.code',
                       '-e', 'http.content_type',
                       '-e', 'http.file_data',
                       '-e', 'http.cookie',
                       '-e', 'http.user_agent']
    if filter_expr:
        cmd[3:3] = ['-Y', filter_expr]

    result = subprocess.run(cmd, capture_output=True, text=True)
    rows = []
    for line in result.stdout.strip().split('\n'):
        if not line.strip():
            continue
        parts = line.split('\t')
        while len(parts) < 11:
            parts.append('')
        rows.append({
            'time': parts[0],
            'src': parts[1],
            'dst': parts[2],
            'method': parts[3],
            'uri': parts[4],
            'host': parts[5],
            'response_code': parts[6],
            'content_type': parts[7],
            'body': parts[8],
            'cookie': parts[9],
            'user_agent': parts[10],
        })
    return rows


def find_webshell_payload(rows: list) -> dict:
    """从 HTTP 流量中识别并提取 webshell 载荷"""
    results = {
        'bx3': [],   # 冰蝎 3.x
        'gsl': [],   # 哥斯拉
        'yjian': [],  # 蚁剑
        'upload': [], # 文件上传
        'other_post': [],
    }

    for r in rows:
        if not r['body']:
            continue

        uri = r['uri'].lower()
        cookie = r['cookie'].lower()

        # 冰蝎特征
        if 'isession' in cookie or '/encrypt.do' in uri:
            results['bx3'].append(r)
        # 哥斯拉特征
        elif r['content_type'] == 'application/octet-stream' and r['response_code'] == '200':
            results['gsl'].append(r)
        # 蚁剑特征
        elif 'base64' in cookie or re.search(r'[A-Za-z0-9+/]{50,}={0,2}', r['body']):
            results['yjian'].append(r)
        # POST 文件上传
        elif r['method'] == 'POST' and ('upload' in uri or 'file' in uri):
            results['upload'].append(r)
        elif r['method'] == 'POST':
            results['other_post'].append(r)

    return results


def analyze_webshell_code(code_bytes: bytes) -> dict:
    """从 webshell 代码中提取加密算法和密钥"""
    results = {'type': 'unknown', 'key': None, 'iv': None, 'algorithm': []}

    try:
        code = code_bytes.decode('utf-8', errors='ignore')
    except Exception:
        code = code_bytes.decode('latin-1', errors='ignore')

    # PHP webshell
    php_patterns = {
        'eval': len(re.findall(r'\beval\s*\(', code)),
        'assert': len(re.findall(r'\bassert\s*\(', code)),
        'system': len(re.findall(r'\bsystem\s*\(', code)),
        'exec': len(re.findall(r'\bexec\s*\(', code)),
        'shell_exec': len(re.findall(r'\bshell_exec\s*\(', code)),
        'base64_decode': len(re.findall(r'\bbase64_decode\s*\(', code)),
        'openssl_decrypt': len(re.findall(r'\bopenssl_decrypt\s*\(', code)),
        'openssl_encrypt': len(re.findall(r'\bopenssl_encrypt\s*\(', code)),
    }
    if any(v > 0 for v in php_patterns.values()):
        results['type'] = 'php'

    # AES key 提取（PHP openssl）
    for p in [
        r'["\']([a-f0-9]{32})["\']',           # 128-bit hex key
        r'["\']([A-Za-z0-9+/]{43}[=]{0,2})["\''],  # Base64 key
        r'\$key\s*=\s*"([^"]{8,32})"',
        r'openssl_decrypt\([^,]+,[^,]+,\s*"([^"]+)"',
    ]:
        m = re.search(p, code)
        if m:
            results['algorithm'].append(f'key_pattern:{p}')
            if results['key'] is None:
                results['key'] = m.group(1)

    # IV 提取
    for p in [
        r'["\']iv["\']\s*=>\s*"([^"]{8,16})"',
        r'IV["\s]*=["\']([^"\']{8,16})["\']',
        r'openssl_decrypt\([^,]+,[^,]+,[^,]+,\s*"([^"]+)"',
    ]:
        m = re.search(p, code)
        if m:
            results['iv'] = m.group(1)

    # JSP webshell
    if '<%@' in code or 'Runtime.getRuntime()' in code or 'ProcessBuilder' in code:
        results['type'] = 'jsp'

    # 哥斯拉特定
    if 'class Session' in code and 'AES' in code:
        results['algorithm'].append('gsl_aes')
        m = re.search(r'password["\s]*=["\']([^"\']+)["\']', code)
        if m:
            results['key'] = m.group(1)

    return results


# ─── 主解密逻辑 ──────────────────────────────────────────────────

def decrypt_traffic(pcap_path: str, config: dict,
                    uri_filter: str = None,
                    show_raw: bool = False) -> list:
    """从 pcap 解密指定 URI 的 HTTP POST 请求"""
    rows = extract_http_from_pcap(pcap_path, 'http.request.method==POST')
    results = []

    for r in rows:
        if uri_filter and uri_filter.lower() not in r['uri'].lower():
            continue

        b64_body = r['body']
        if not b64_body:
            continue

        try:
            raw_enc = base64.b64decode(b64_body)
        except Exception:
            continue

        plaintext = decode_payload(raw_enc, config)
        row_result = {
            'time': r['time'],
            'src': r['src'],
            'uri': r['uri'],
            'host': r['host'],
            'cookie': r['cookie'],
            'encrypt_type': config.get('encrypt_type'),
            'decrypted': plaintext,
            'raw_hex': raw_enc.hex()[:100],
        }
        if show_raw:
            row_result['raw_bytes'] = raw_enc
        results.append(row_result)

    return results


def interactive_analyze(pcap_path: str):
    """交互式分析：自动识别 + 引导解密"""
    cprint("[*] 开始交互式分析...", 'blue')
    cprint(f"[*] 文件: {pcap_path}\n", 'blue')

    rows = extract_http_from_pcap(pcap_path)
    cprint(f"[+] 共提取 {len(rows)} 条 HTTP 记录", 'green')

    findings = find_webshell_payload(rows)

    # 显示识别结果
    for category, items in findings.items():
        if items:
            cprint(f"\n[!] 发现可疑流量 [{category}]: {len(items)} 条", 'yellow')
            for item in items[:3]:
                print(f"    T={item['time']} {item['method']} {item['uri']} "
                      f"→ {item['host']} (cookie存在: {'是' if item['cookie'] else '否'})")
            if len(items) > 3:
                print(f"    ... 还有 {len(items) - 3} 条")

    # 自动分析上传的 webshell 代码
    for item in findings.get('upload', [])[:2]:
        if item['body']:
            try:
                raw = base64.b64decode(item['body'])
                analysis = analyze_webshell_code(raw)
                cprint(f"\n[+] Webshell 代码分析结果:", 'green')
                for k, v in analysis.items():
                    print(f"    {k}: {v}")
            except Exception:
                pass

    # 引导用户配置解密
    print("\n" + "=" * 60)
    cprint("请配置解密参数（参考上方分析结果填写）", 'yellow')
    print("=" * 60)
    encrypt_type = input("加密类型 [aes/base64/xor/hex/rot13] (默认 aes): ").strip() or "aes"

    config = {"encrypt_type": encrypt_type}

    if encrypt_type == "aes":
        key = input("AES Key (字符串或 hex 如 0123456789abcdef): ").strip()
        iv = input("AES IV (字符串或 hex, 可留空): ").strip()
        mode = input("AES Mode [CBC/ECB/CTR] (默认 CBC): ").strip() or "CBC"
        key_bytes = key.encode('utf-8') if len(key) > 16 else bytes.fromhex(key) if len(key) == 16 else key.encode('utf-8')
        config.update({
            "aes_key": key_bytes,
            "aes_iv": iv.encode('utf-8') if iv else b'\x00' * 16,
            "aes_mode": mode,
        })
    elif encrypt_type == "xor":
        k = input("XOR Key (十进制数字或字符串, 默认 0xFF): ").strip()
        config["xor_key"] = int(k, 0) if k.startswith('0x') else ord(k) if len(k) == 1 else k

    uri_filter = input("URI 过滤关键词 (可选, 直接回车跳过): ").strip()

    print()
    results = decrypt_traffic(pcap_path, config,
                              uri_filter=uri_filter if uri_filter else None,
                              show_raw=True)

    if results:
        cprint(f"\n[+] 解密成功，共 {len(results)} 条记录:", 'green')
        print()
        for r in results:
            cprint(f"  [{r['time']}] {r['method'] if 'method' in r else 'POST'} {r['uri']}", 'blue')
            print(f"  → {r['decrypted'][:200]}")
            if show_raw:
                print(f"  (原始 hex: {r['raw_hex']}...)")
            print()
    else:
        cprint("[-] 未解密到任何内容，请检查 key/iv/encrypt_type 是否正确", 'red')

    return results


# ─── CLI 入口 ──────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Webshell 加密通信解密工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""
示例：
  # 交互式分析
  python3 decrypt_webshell.py --pcap /tmp/capture.pcap --mode interactive

  # 指定密钥解密冰蝎流量
  python3 decrypt_webshell.py --pcap /tmp/capture.pcap \\
    --config '{"encrypt_type":"aes","aes_key":"0123456789abcdef","aes_iv":"initializedvect","aes_mode":"CBC"}' \\
    --uri encrypt

  # Base64 解密蚁剑流量
  python3 decrypt_webshell.py --pcap /tmp/capture.pcap \\
    --config '{"encrypt_type":"base64"}'

  # XOR 解密
  python3 decrypt_webshell.py --pcap /tmp/capture.pcap \\
    --config '{"encrypt_type":"xor","xor_key":255}'
        """)
    )
    parser.add_argument('--pcap', required=True, help='pcap 文件路径')
    parser.add_argument('--mode', default='decrypt',
                        choices=['decrypt', 'interactive'],
                        help='decrypt: 直接解密; interactive: 交互式分析')
    parser.add_argument('--config', help='JSON 格式解密配置')
    parser.add_argument('--uri', help='仅解密匹配此 URI 的请求')
    parser.add_argument('--output', help='结果输出文件路径')
    parser.add_argument('--show-raw', action='store_true', help='显示原始 hex')

    args = parser.parse_args()

    if not os.path.exists(args.pcap):
        print(f"[ERROR] 文件不存在: {args.pcap}")
        sys.exit(1)

    if args.mode == 'interactive':
        interactive_analyze(args.pcap)
        return

    if not args.config:
        print("[ERROR] --config 必须指定（使用 --mode interactive 可自动引导）")
        parser.print_help()
        sys.exit(1)

    try:
        config = json.loads(args.config)
    except json.JSONDecodeError as e:
        print(f"[ERROR] JSON 配置解析失败: {e}")
        sys.exit(1)

    results = decrypt_traffic(args.pcap, config,
                              uri_filter=args.uri,
                              show_raw=args.show_raw)

    if not results:
        cprint("[-] 未找到匹配的加密流量或解密失败", 'red')
        sys.exit(1)

    output = []
    for r in results:
        line = (f"[{r['time']}] {r['src']} → {r['uri']}\n"
                f"  decrypted: {r['decrypted']}\n"
                f"  raw_hex: {r['raw_hex']}\n")
        output.append(line)
        print(line)

    if args.output:
        with open(args.output, 'w', encoding='utf-8') as f:
            f.write('\n'.join(output))
        cprint(f"[+] 结果已保存到: {args.output}", 'green')


if __name__ == '__main__':
    main()
