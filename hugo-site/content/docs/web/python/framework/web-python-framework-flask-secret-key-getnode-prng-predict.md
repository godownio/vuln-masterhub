---
id: web-python-framework-flask-secret-key-getnode-prng-predict
title: Flask SECRET_KEY 可预测：uuid.getnode()（MAC）作为 random.seed 播种，读网卡地址后离线复算并伪造会话
type: scenario
domain: web
path: web/python/framework
technique: flask-secret-key-getnode-prng-prediction
tags:
- flask
- python
- session
- secret-key
- prng
- mt19937
- mac-address
- file-read
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-12'
updated: '2026-12-13'
verification:
  verified_by: V1100
  verified_at: '2026-12-13T01:30:08+08:00'
  notes: 已对照原文PRNG节与6-8号图核对，uuid.getnode即MAC 02:42:ac:02:3c:1d转种子0x0242ac023c1d、Python2复算random.random()*233得221.444801301并重签session一致
url: /docs/web/python/framework/web-python-framework-flask-secret-key-getnode-prng-predict/
draft: false
kb_aliases:
- Flask 密钥可预测
- uuid.getnode 播种
- random.seed MAC 地址
- Flask session 伪造密钥计算
- MAC 地址预测 SECRET_KEY
---

## 一句话结论

当 Flask 应用用 `random.seed(uuid.getnode()); SECRET_KEY = str(random.random()*233)` 之类的“伪随机”方式生成签名密钥时，`uuid.getnode()` 通常就是网卡 MAC 地址；攻击者通过任意文件读取/SSRF 读到 `/sys/class/net/<iface>/address` 后，在相同版本的 Python 里用该 MAC 作为种子复算 `random.random()*233`，即可得到 `SECRET_KEY`，再用它签发 `admin=True` 等会话 cookie 完成身份伪造。

## 原理

- **uuid.getnode() 的来源**：Python 的 `uuid.getnode()` 返回 48 位硬件地址，优先取网卡 MAC（如 `02:42:ac:02:3c:1d`）；取值不是秘密，容器/云主机上也常通过 `/sys/class/net/eth0/address` 以明文暴露。
- **弱种子 PRNG**：`random` 是 MT19937 伪随机数生成器，`seed` 相同则序列完全确定。用 MAC 当种子后，`random.random()` 的第一次输出就能被离线复现，`str(random.random()*233)` 的字符串即 SECRET_KEY。
- **客户端会话**：Flask 默认使用客户端签名 cookie 保存 session（itsdangerous 签名，base64 明文可读）。拿到 SECRET_KEY 就能任意构造/篡改 session 内容（如 `username=admin`、`admin=True`），签名校验通过。
- **版本差异**：不同 Python 版本的 `random.seed(int)` 播种算法可能不同（原文目标为 Python 2，需用同版本复算）；用错版本会得到不同的 `random.random()`。
- **前提是能读到 MAC**：常见入口是文件读取/SSRF 读 `/sys/class/net/eth0/address`；若容器 MAC 与宿主或虚拟网卡取值不同，需确认应用所在网络命名空间的网卡地址。
- **边界**：`uuid.getnode()` 在取不到 MAC 时会退化为带多播位的随机 48 位数，此时不可预测；MAC 也可能因容器重建而变化，需在目标实例存活期间利用。

## 触发条件

- Flask 的 `SECRET_KEY` 由可复现的 PRNG 输出生成，种子来自 `uuid.getnode()`（MAC）、时间等可获取/可枚举的值；
- 攻击者能通过文件读取、SSRF、源码泄露等途径获得种子（MAC 地址）；
- 攻击者能用与目标相同版本的 Python 复算随机序列；
- 应用信任客户端 session 中的权限字段（或存在可自签的 JWT/其他凭据）。

## 利用步骤

1. 通过文件读取或 SSRF 读取网卡地址：`/sys/class/net/eth0/address`，得到形如 `02:42:ac:02:3c:1d` 的 MAC。
2. 将 MAC 转为整数种子（`0x0242ac023c1d`），在目标同版本 Python 中执行 `random.seed(seed); print(str(random.random()*233))`，得到 SECRET_KEY（示例值仅演示形式）。
3. 用 flask-unsign/flask_session_manager 等工具以该密钥解出会话 cookie，确认字段结构。
4. 用同一密钥重新签发会话，把权限字段改为 `admin=True`/目标用户名，携带该 cookie 访问受限页面或读取 flag。

## PoC

```python
# 1) 种子来自 SSRF/文件读取得到的 MAC
import random
seed = 0x0242ac023c1d          # 02:42:ac:02:3c:1d
random.seed(seed)
print(str(random.random() * 233))   # 目标 SECRET_KEY
```

```bash
# 2) 用得到的 key 解码/重签 Flask 会话
python flask_session_manager.py decode -c '<session_cookie>' -s '<predicted_key>'
python flask_session_manager.py encode -s '<predicted_key>' \
  -t "{'username': b'fuck', 'admin': True}"
```

复算需使用与目标一致的 Python 版本（原文为 Python 2）；示例种子/密钥为演示值。PoC 未在本机执行。

## 变体与关联

- **其他弱种子**：`random.seed(time.time())`、`random.seed(os.getpid())` 等同样可枚举/获取；见 [[crypto-prng-python-random-ms-time-seed-token-prediction]] 类 PRNG 预测思路。
- **密钥获取替代路径**：弱口令爆破（[[web-python-framework-flask-session-weak-secret-bruteforce-forge-enum]]）、进程内存/`/proc/self/mem` 扫描（[[web-python-framework-flask-proc-self-mem-secret-key-scan]]）、源码/配置文件硬编码；本卡区别是“算法可复现 + 种子可获取”。
- **绕过文件读取过滤**：`urllib.urlopen` 等 API 在过滤 `^file` 时会漏掉“裸路径”（直接传 `/sys/class/net/eth0/address` 即以本地文件打开），可作为读取 MAC 的入口。
- **边界**：`uuid.getnode()` 的随机回退值与 MAC 重绑定会让复算失败，需先确认种子来源。

## 检测与防御

- **密钥生成**：使用 `secrets.token_bytes()`/`os.urandom()` 生成 SECRET_KEY，不依赖 MAC、时间、PID 等可预测值；密钥通过环境变量/密钥管理服务注入。
- **会话模型**：服务端会话或至少不要把权限字段只放在客户端可签名的 cookie 中；敏感操作二次鉴权。
- **监控**：对来自同一密钥的大量不同 session 签名、异常权限字段（admin=True）告警；排查容器内网卡地址读取行为。
