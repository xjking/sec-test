---
name: sec-test
description: PCAP/网络流量安全分析技能。对 .pcap 文件进行安全事件分析，定位攻击行为、提取 IOC、生成应急响应报告。触发场景：分析 pcap、流量安全分析、网络入侵检测、CTF 流量题、恶意流量溯源。当用户要求分析网络流量、还原攻击链、提取 webshell、识别恶意流量时使用。
---

# sec-test — PCAP 安全分析技能

## 概述

对网络抓包文件（.pcap / .pcapng）进行系统化安全分析，识别攻击行为、提取攻击载荷、解码混淆命令、**分析 webshell/内存马加密通信协议并解密**、生成结构化应急响应报告。

---

## 分析流程（7步法）

### Step 1 — 宏观流量分析

```bash
# 确认文件格式
file /path/to/xxx.pcap

# 协议栈概览
tshark -r /path/to/xxx.pcap -q -z io,phs

# IP 端点统计（快速锁定可疑 IP）
tshark -r /path/to/xxx.pcap -q -z endpoints,ipv4

# TCP 会话统计
tshark -r /path/to/xxx.pcap -q -z conversations,tcp

# 时间区间内流量统计（发现异常时间窗口）
tshark -r /path/to/xxx.pcap -q -z 'io,stat,0.1' | tail -20
```

**关注点**：
- 协议层级是否异常（如 HTTP over TCP 但数据量异常）
- 端点 IP 是否涉及内网（如 192.168.x.x、10.x.x.x）
- 双向流量是否不对称（攻击者→服务器 少量包但大流量返回 = 数据外传特征）
- 异常时间戳（深夜、节假日的大量流量）

---

### Step 2 — HTTP 请求全量提取

```bash
# 提取所有 HTTP 请求（方法 + URI + Host）
tshark -r /path/to/xxx.pcap -Y "http.request" \
  -T fields \
  -e frame.time_relative \
  -e ip.src \
  -e http.request.method \
  -e http.request.uri \
  -e http.host \
  -e http.user_agent 2>/dev/null

# 仅看 POST 请求（文件上传、命令注入高发区）
tshark -r /path/to/xxx.pcap -Y "http.request.method==POST" \
  -T fields \
  -e frame.time_relative \
  -e http.host \
  -e http.request.uri \
  -e http.content_length 2>/dev/null

# HTTP 响应码统计
tshark -r /path/to/xxx.pcap -Y "http" \
  -T fields \
  -e frame.time_relative \
  -e http.response.code 2>/dev/null | grep -v "^$"
```

**关注点**：
- 异常路径：`/upload`、`/api`、`/admin`、`/debug`、`/shell`
- 非预期方法：PUT/DELETE 在非 REST API 场景
- `uiduserid`、`uuid` 等参数出现在 URL 中 = 攻击者标记会话
- `2000` / `6015` 等非标准 HTTP 状态码 = 后门通信协议特征

---

### Step 3 — 恶意载荷深度提取

```bash
# 提取 POST 请求的完整文件内容（攻击载荷）
tshark -r /path/to/xxx.pcap -Y "http.request.method==POST" \
  -T fields \
  -e frame.time_relative \
  -e http.host \
  -e http.request.uri \
  -e http.file_data 2>/dev/null

# 提取 multipart/form-data 中的文件名
tshark -r /path/to/xxx.pcap -Y "http" \
  -T fields \
  -e http.file_data 2>/dev/null | grep -i "filename=
```

**关注点**：
- `filename` 字段：伪装成图片的 `.sh`、`.php`、`.jsp`、`.asp`
- `Content-Type: image/jpeg` 但文件内容是脚本 = 文件上传绕过
- Base64 编码串：`aW1wb3J0IG9z` → `echo "..." | base64 -d` 解码
- 命令注入字符：`;`、`|`、`$()`、反引号、`` ` ``、`&&`、`&`

---

### Step 3.5 — Webshell / 内存马 / 恶意代码注入检测与代码逻辑分析

> ⚠️ **重点增强模块**：当发现疑似 webshell 上传或加密通信流量时，执行此步骤。

#### 3.5.1 识别可疑 webshell 上传

```bash
# 提取所有上传文件内容（按请求时间排序）
tshark -r /path/to/xxx.pcap -Y "http.request.method==POST" \
  -T fields \
  -e frame.time_relative \
  -e http.host \
  -e http.request.uri \
  -e http.file_data \
  -e http.content_type 2>/dev/null

# 重点关注这些路径的 POST 请求
# /shell, /backdoor, /admin, /upload, /api, /debug, /login, /main, /manager
```

#### 3.5.2 Webshell 代码静态分析

**检测关键词模式**：

| webshell 类型 | 危险函数 | 特征关键词 |
|-------------|---------|-----------|
| PHP | `eval`, `assert`, `system`, `exec`, `shell_exec`, `passthru` | `<?php`, `$_GET`, `$_POST`, `$_(GET\|POST)`, `@eval` |
| JSP | `Runtime.getRuntime().exec`, `ProcessBuilder` | `<%@`, `request.getParameter`, `Process`, `ProcessBuilder` |
| ASP.NET | `Process.Start`, `eval` | `<%@`, `Process`, `RunCmd`, `Request.Form` |
| 内存马（Java Filter/Listener） | 无文件落地，通过 ClassLoader 加载 | 连续的类加载、byte[] 解码、Instrumentation.attach |

**分析命令**：
```bash
# 提取并保存上传的 webshell 原始内容到文件
tshark -r /path/to/xxx.pcap -Y 'http.request.method==POST and http.request.uri contains "shell"' \
  -T fields -e http.file_data 2>/dev/null | head -1 | base64 -d > /tmp/webshell_raw.bin

# PHP webshell 检测
cat /tmp/webshell_raw.bin | grep -Eo '(eval|assert|system|exec|shell_exec|passthru|\$_(G|P|O|E)(ET|OST|ETWORK|nviron)\[)' | sort | uniq -c

# 识别 Base64 或 Hex 编码的 webshell
cat /tmp/webshell_raw.bin | grep -Eo '[A-Za-z0-9+/]{50,}={0,2}' > /tmp/b64_candidates.txt
# 人工确认是否为 base64 编码的 PHP 代码

# 十六进制检测（冰蝎、哥斯拉等特征）
cat /tmp/webshell_raw.bin | xxd | grep -E '4d5a|7f45|504b'   # PE/ZIP/JAR 特征
```

#### 3.5.3 加密协议识别（冰蝎、哥斯拉、蚁剑等）

**主流加密 webshell 特征**：

| webshell 类型 | 协议特征 | 加密方式 |
|-------------|---------|---------|
| **冰蝎 3.x** | Content-Type: `application/octet-stream`，固定 POST `/encrypt.do` 或相同路径 | AES128/256，密钥在 Cookie/请求头中传递，第一次请求获取密钥 |
| **哥斯拉** | POST 固定路径，分块传输，响应含固定前缀 `3c25...`（HTML 注释） | AES + Base64，密钥在请求体中 |
| **蚁剑** | 请求参数中含 `0x...` Hex 编码或 Base64，参数名混淆 | Base64 / Hex / Rot13 |
| **weevely3** | User-Agent 含 PHP 类型，参数加密 | Base64 + XOR |

**检测加密通信流量**：
```bash
# 冰蝎 3.x 特征检测（固定 Cookie 头 + AES 加密）
tshark -r /path/to/xxx.pcap -Y 'http' \
  -T fields -e http.cookie -e http.request.uri \
  -e http.file_data 2>/dev/null | head -50

# 检测异常长的 POST 请求体（加密载荷通常较大）
tshark -r /path/to/xxx.pcap -Y 'http.request.method==POST' \
  -T fields -e frame.time_relative -e http.content_length \
  -e http.request.uri 2>/dev/null | awk -F'\t' '$2>1000 {print}'

# 检测非标准 Content-Type（加密流量常伪装）
tshark -r /path/to/xxx.pcap -Y 'http' \
  -T fields -e http.content_type 2>/dev/null | sort | uniq -c | sort -rn

# 哥斯拉固定响应前缀
tshark -r /path/to/xxx.pcap -Y 'http.response' \
  -T fields -e http.file_data 2>/dev/null | grep -o '3c25[a-f0-9]*' | head -5
```

#### 3.5.4 代码逻辑分析 — 提取加解密算法

> 当发现加密 webshell 通信时，需要从上传的 webshell 代码或客户端流量中**逆向提取加密算法和密钥**，再用于解密后续通信。

**典型分析流程**：

**场景 A：从 webshell 代码提取密钥**

```python
# /tmp/decrypt_webshell.py
# 分析 webshell 源码中的加解密逻辑

import re
import sys

def analyze_php_webshell(content: str):
    """从 PHP webshell 代码中提取 AES/DES/Base64 加解密逻辑"""
    results = {}

    # 1. 提取 Base64 加解密函数
    b64_funcs = re.findall(r'base64_decode\s*\(', content)
    if b64_funcs:
        results['base64_decode'] = len(b64_funcs)

    # 2. 提取 AES 加解密（openssl 或 mcrypt）
    aes_keys = re.findall(r'openssl_(decrypt|encrypt|aes)', content, re.IGNORECASE)
    if aes_keys:
        results['openssl_aes'] = aes_keys

    # 3. 提取固定密钥字符串
    key_patterns = [
        r'["\']([a-f0-9]{32})["\']',   # 128-bit AES key (hex)
        r'["\']([A-Za-z0-9+/]{32})["\']',  # 256-bit key
        r'key["\s]*=["\']([^"\']{8,})["\''],  # $key = "..."
        r'\$key\s*=\s*"([^"]{8,})"',  # $key = "..."
    ]
    for p in key_patterns:
        keys = re.findall(p, content)
        if keys:
            results['found_keys'] = keys

    # 4. 提取 IV（初始化向量）
    iv_patterns = [
        r'IV["\s]*=["\']([^"\']{8,16})["\']',
        r'iv["\s]*=\s*"([^"]{8,16})"',
        r'openssl_(decrypt|encrypt)\([^,]+,[^,]+,\s*"([^"]+)"',
    ]
    for p in iv_patterns:
        ivs = re.findall(p, content)
        if ivs:
            results['found_iv'] = ivs

    # 5. 提取 XOR 密钥
    xor_keys = re.findall(r'\$([a-zA-Z_][a-zA-Z0-9_]*)[\s]*=\s*"([^"]{1,32})"[^>]*[\s]*;.*?str_replace\s*\([^,]+,\s*\$', content)
    if not xor_keys:
        xor_keys = re.findall(r'chr\s*\(\s*(\d+)\s*\)', content)[:16]  # 单字节 XOR
        if xor_keys:
            results['xor_bytes'] = [int(x) for x in xor_keys]

    return results

# 使用示例
if __name__ == '__main__':
    with open('/tmp/webshell_raw.bin', 'rb') as f:
        content = f.read().decode('utf-8', errors='ignore')
    result = analyze_php_webshell(content)
    print("=== Webshell 加密分析结果 ===")
    for k, v in result.items():
        print(f"  {k}: {v}")
```

**场景 B：从冰蝎流量中提取密钥**

冰蝎 3.x 的密钥由客户端在请求头中传递：
```
Cookie: ISESSION=base64(something); path=/
```
第一次请求通常在 Cookie 或 URI 中携带密钥信息：
```bash
# 提取冰蝎 ISESSION Cookie（第一次请求）
tshark -r /path/to/xxx.pcap -Y 'http.cookie' \
  -T fields -e frame.time_relative -e http.cookie -e http.request.uri 2>/dev/null

# 冰蝎 key 可能在 User-Agent 或自定义头中
tshark -r /path/to/xxx.pcap -Y 'http' \
  -T fields -e http.user_agent -e http.request.uri 2>/dev/null | grep -v "^$"
```

**场景 C：哥斯拉加密分析**

哥斯拉将加密后的 payload 作为请求体发送：
```
POST /manager
[body]: pass=base64(AES(key, payload))&keyboard=...
```
密钥从响应中获取或硬编码在客户端：
```bash
# 提取哥斯拉第一次请求/响应中的密钥
tshark -r /path/to/xxx.pcap -Y 'http' \
  -T fields -e frame.time_relative \
  -e http.request.uri \
  -e http.request.uri \
  -e http.file_data 2>/dev/null | head -20
```

---

### Step 4 — 解密 webshell 加密通信

> ⚠️ **核心功能**：在完成 Step 3.5 的代码逻辑分析后，使用提取的密钥/算法解密后续所有加密请求和响应。

#### 4.1 Python 解密脚本框架

```python
#!/usr/bin/env python3
"""
webshell 加密通信解密工具
支持：AES/DES/Base64/XOR 解密
"""
import base64
import json
import sys
import re
from urllib.parse import unquote

try:
    from Crypto.Cipher import AES, DES
except ImportError:
    print("[ERROR] 请安装 pycryptodome: pip install pycryptodome")
    sys.exit(1)


# ─── 配置区（根据 Step 3.5 分析结果填写）──────────────────────────
CONFIG = {
    # 加密类型: aes / des / xor / base64 / hex
    "encrypt_type": "aes",

    # AES 密钥（冰蝎3.x / 哥斯拉）
    "aes_key": b"0123456789abcdef",       # 128-bit (16字节) 或 256-bit (32字节)

    # AES 模式
    "aes_mode": "AES.MODE_CBC",            # CBC / ECB / CTR

    # IV（初始化向量，CBC 模式需要）
    "aes_iv": b"initializedvect",          # 16字节

    # XOR 密钥（单字节或多字节）
    "xor_key": 0xFF,

    # 冰蝎额外处理：Request-Time 头作为 HMAC 密钥
    "bx_rehashed": False,
}
# ────────────────────────────────────────────────────────────────


def decode_aes(encrypted_data: bytes, key: bytes, iv: bytes = None, mode_str: str = "CBC") -> bytes:
    """AES 解密"""
    mode = getattr(AES, f"MODE_{mode_str}", AES.MODE_CBC)
    if mode == AES.MODE_CBC and iv:
        cipher = AES.new(key, mode, iv)
    elif mode == AES.MODE_ECB:
        cipher = AES.new(key, mode)
    else:
        cipher = AES.new(key, mode, iv or b'\x00' * 16)

    decrypted = cipher.decrypt(encrypted_data)
    # 去除 PKCS7/PKCS5 填充
    pad_len = decrypted[-1]
    if 1 <= pad_len <= 16:
        decrypted = decrypted[:-pad_len]
    return decrypted


def decode_base64(data: bytes) -> bytes:
    """Base64 解码"""
    return base64.b64decode(data)


def decode_hex(data: bytes) -> bytes:
    """Hex 解码"""
    return bytes.fromhex(data.decode('utf-8', errors='ignore'))


def decode_xor(data: bytes, key) -> bytes:
    """XOR 解密（支持单字节或多字节密钥）"""
    if isinstance(key, int):
        return bytes(b ^ key for b in data)
    else:
        key_bytes = key if isinstance(key, bytes) else key.encode()
        return bytes(data[i] ^ key_bytes[i % len(key_bytes)] for i in range(len(data)))


def decode_payload(raw_data: bytes, config: dict) -> str:
    """
    统一解密入口
    raw_data: 解包后的原始密文字节
    返回: 解密后的明文（尝试 UTF-8 / GBK 编码）
    """
    et = config.get("encrypt_type", "base64").lower()

    try:
        if et == "aes":
            dec = decode_aes(raw_data, config["aes_key"],
                             config.get("aes_iv"), config.get("aes_mode", "CBC"))
        elif et == "xor":
            dec = decode_xor(raw_data, config.get("xor_key"))
        elif et == "hex":
            dec = decode_hex(raw_data)
        elif et == "base64":
            dec = decode_base64(raw_data)
        else:
            dec = raw_data

        # 尝试多种编码
        for enc in ['utf-8', 'gbk', 'latin-1']:
            try:
                return dec.decode(enc).strip()
            except UnicodeDecodeError:
                continue
        return dec.hex()

    except Exception as e:
        return f"[DECODE_ERROR: {e}] {raw_data[:100].hex()}"


def decrypt_pcap_http(pcap_path: str, config: dict, is_request: bool = True,
                      uri_filter: str = None):
    """
    解密 pcap 中指定 HTTP 请求或响应的加密 body
    is_request=True 解密请求体，False 解密响应体
    uri_filter: 仅处理匹配此 URI 的请求
    """
    import subprocess

    filter_expr = 'http.request.method==POST' if is_request else 'http.response'
    if uri_filter:
        filter_expr += f' and http.request.uri contains "{uri_filter}"'

    cmd = [
        'tshark', '-r', pcap_path,
        '-Y', filter_expr,
        '-T', 'fields',
        '-e', 'frame.time_relative',
        '-e', 'http.request.uri' if is_request else 'http.response.code',
        '-e', 'http.file_data',
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)

    decrypted_traffic = []
    for line in result.stdout.strip().split('\n'):
        if not line.strip():
            continue
        parts = line.split('\t')
        if len(parts) < 3:
            continue
        timestamp, uri_or_code, b64_data = parts[0], parts[1], parts[2]

        if uri_filter and uri_filter not in uri_or_code:
            continue

        try:
            raw_enc = base64.b64decode(b64_data)
            plaintext = decode_payload(raw_enc, config)
            decrypted_traffic.append({
                'time': timestamp,
                'uri': uri_or_code,
                'raw_hex': raw_enc.hex()[:200],
                'decrypted': plaintext,
            })
        except Exception as e:
            decrypted_traffic.append({
                'time': timestamp,
                'uri': uri_or_code,
                'error': str(e),
            })

    return decrypted_traffic


# ─── 使用示例 ────────────────────────────────────────────────────
if __name__ == '__main__':
    import os

    PCAP = "/path/to/analysis.pcap"

    # 配置 1：冰蝎 3.x AES 解密
    # 从 Step 3.5 分析得到的 key 和 iv 填入
    CONFIG_BX = {
        "encrypt_type": "aes",
        "aes_key": b"asdf1234567890ab",    # ← 从流量或 webshell 代码分析得出
        "aes_iv": b"initializedvect",       # ← 同上
        "aes_mode": "CBC",
    }

    print("=== 冰蝎 AES 解密 ===")
    results = decrypt_pcap_http(PCAP, CONFIG_BX, is_request=True, uri_filter="encrypt")
    for r in results:
        print(f"[{r['time']}] URI={r['uri']}")
        print(f"  → {r['decrypted'][:300]}")
        print()
```

#### 4.2 解密执行流程

```bash
# Step 1: 从 pcap 提取并确认密钥（参考 Step 3.5）
# 检查冰蝎 Cookie / 哥斯拉响应中的密钥
tshark -r /path/to/xxx.pcap -Y 'http.cookie' \
  -T fields -e frame.time_relative -e http.cookie 2>/dev/null | head -5

# Step 2: 编写 decrypt_config.py（填入密钥和加密类型）
# 参考上方框架模板

# Step 3: 执行解密
python3 /tmp/decrypt_config.py

# Step 4: 将解密结果写入报告
```

#### 4.3 解密效果验证

解密后应能看到以下内容（确认解密成功）：
- **命令执行结果**：`whoami`, `ipconfig`, `ls`, `cat /etc/passwd` 等系统命令输出
- **文件列表**：目录遍历结果
- **数据库内容**：SQL 查询结果
- **C2 指令**：攻击者下发的控制指令

---

### Step 5 — 攻击链路重建

基于时间戳（T=相对时间）排序，重建攻击者的完整操作序列：

```
T=0.0   TCP 握手建立连接
T=X     正常浏览探测（GET /admin/ 等）
T=Y     漏洞利用（POST /upload 接口）
T=Z     上传成功确认（GET /webshell.jsp）
T=W     第一次加密通信（冰蝎 key 交换）
T=V     命令执行（POST /encrypt.do [加密 body]）
T=U     解密后看到攻击者执行的 whoami 命令
T=S     数据外传（Base64 编码的 /etc/shadow）
```

**关键判断**：
- 上传请求返回 `2000`（非标准 HTTP 码）= 后门通信成功
- 上传后服务器主动发向攻击源 IP 的流量 = 可能是后门回连
- `Content-Length: 0` 但持续 TCP 通信 = 可能的隐蔽通道
- **加密会话中突然出现解密后的系统命令** = 确认已被控制

---

### Step 6 — 生成安全事件报告

按以下结构输出报告（增强版）：

```
# 安全事件分析报告

## 一、事件概述（1-2段结论性描述）
## 二、网络环境画像（IP/端口/服务/协议）
## 三、攻击行为时间线（含加密通信时间点）

## 四、攻击技术详细分析（逐个 Payload 分析）

### 4.1 [攻击名称]
**利用路径**：
**请求特征**：
```
[HTTP 请求摘要]
```
**Payload**：
```
[恶意内容]
```
**攻击解读**：[1-2句话说明攻击者做了什么]

### 4.2 [Webshell 加密通信分析]  ← 新增
**加密类型**：冰蝎 3.x AES-128-CBC / 哥斯拉 / 蚁剑
**密钥来源**：[从 Cookie/请求头/代码中提取的方式]
**密钥/IV**：[密钥值]
**解密后的命令**：[解密后实际执行的系统命令]
**攻击者意图**：[基于解密内容判断]

## 五、攻击者画像（含工具链）
## 六、漏洞利用链（含加密协议）
## 七、漏洞定级与影响
## 八、IOC 指标（含加密协议特征）
## 九、安全处置建议（立即/短期/长期）
## 十、附录（含解密脚本配置）
```

**重要发现写入文件**：
- 报告路径：`/path/to/security_report_xxx.md`
- 解密后通信记录单独保存：`/path/to/decrypted_communication.txt`
- IOC 单独整理，便于 SIEM 导入

---

## 常见攻击模式速查

| 攻击类型 | 关键特征 | 检测命令 |
|---------|---------|---------|
| **Webshell 上传** | multipart 上传 `.php/.jsp/.sh`，filename 与 Content-Type 不符 | `grep -E "filename=.*\.(php\|jsp\|sh\|asp)"` |
| **命令注入** | URI/参数中含 `;`、`$()`、反引号、管道符 | `grep -E "(\$\(\|;\|\\|\|`)"}` |
| **SQL 注入** | URI 中含 `'`, `OR 1=1`, `UNION SELECT` | `grep -E "(UNION\|SELECT\|OR 1=1)"` |
| **SSRF** | 请求内网 IP（如 192.168.x.x、10.x.x.x）或云元数据地址 | `grep -E "(169\.254\|10\.\|192\.168)"` |
| **Base64 远控** | Base64 串解码后为 `os.system`、`subprocess` 等 | `tshark` 提取后 base64 解码验证 |
| **心跳后门** | 固定间隔的小数据包，Content-Length 固定 | `tshark -q -z 'io,stat,0.5'` |
| **DNS 隧道** | 大量异常长度 DNS 查询，TXT 记录类型 | `tshark -Y "dns" -T fields -e dns.qry.name` |
| **冰蝎 webshell** | Cookie 携带 ISESSION，POST /encrypt.do，AES 加密 body | `tshark -Y 'http.cookie' -T fields` |
| **哥斯拉** | 分块 POST，响应含 `3c25` 前缀，AES+Base64 | `tshark -Y 'http.response' -T fields -e http.file_data` |
| **蚁剑** | 参数含 Hex/Base64 混淆，User-Agent 混淆 | 提取参数值并逐一解码 |
| **内存马** | 无文件落地，ClassLoader 动态加载，Filter 注册 | 连续类加载请求，URL 路由异常 |

---

## 解密能力速查表

| 场景 | 分析方法 | 解密方法 |
|------|---------|---------|
| 冰蝎 3.x | 从 Cookie ISESSION 中提取密钥 | AES-128/256-CBC 解密请求 body |
| 哥斯拉 | 从 webshell 代码提取 key 和 mode | AES + Base64 解密 |
| 蚁剑 | 观察参数名和加密模式 | Rot13 / Base64 / Hex 解密 |
|weevely3 | User-Agent 含类型信息 | Base64 + XOR(密钥流) 解密 |
| 内存马 | 从请求特征（无文件）判断类型 | 分析 Java ClassLoader 流量并解码 byte[] |

---

## 分析报告模板

详见：`references/report_template.md`

直接读取该文件可获得完整的报告 Markdown 模板，复制后填入分析结果即可。

---

## 工具检查清单

```bash
# 确认必需工具可用
which tshark tcpdump base64 xxd python3
# 如缺失，使用 qclaw-env skill 安装：
# tshark: brew install wireshark（macOS）或 apt install tshark（Linux）
# tcpdump: 系统自带

# Python 加解密库
pip install pycryptodome  # AES/DES/3DES 解密
pip install requests      # 辅助分析
```

## 输出规范

1. **每个分析步骤均输出具体数值**（IP、包数量、字节数、时间戳）
2. **关键 Payload 原文引用**，注明 Base64/编码来源
3. **判断必须有依据**，不确定时标注"推测需进一步验证"
4. **报告必须包含处置建议**，分立即/短期/长期三档
5. **加密通信解密后，必须包含解密后的实际命令/内容**
