---
id: ctf-forensics-shadowsocks-pcap-known-password-encryptor-decrypt
title: Shadowsocks 流量解密：按 8388 默认端口识别 Shadowsocks，导出 TCP 流加密 Data，用已知密码与加密方式调源码 encrypt.py 的 Encryptor.decrypt 还原明文
type: scenario
domain: ctf
path: ctf/forensics
technique: shadowsocks-pcap-known-password-encryptor-decrypt
tags:
- ctf
- forensics
- pcap
- traffic-decryption
- shadowsocks
- aes-cfb
- encryptor
- network-forensics
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1512
  verified_at: '2026-12-22T07:08:57+08:00'
  notes: 已对照原文核对：8388 端口识别 Shadowsocks、导出返回包 Data、在 encrypt.py 中用 Encryptor('123456', 'aes-256-cfb').decrypt(data) 解密还原明文（Location 给出源码路径与目标地址）与原文一致；原文未给版本、无 CVE；11 张外链图未本地化，卡片不依赖图内独有细节，未复跑。
url: /docs/ctf/forensics/ctf-forensics-shadowsocks-pcap-known-password-encryptor-decrypt/
draft: false
kb_aliases:
- Shadowsocks 流量解密
- ss 流量解密
- 8388 端口 Shadowsocks
- encrypt.py Encryptor decrypt
- aes-256-cfb 流量还原
- 代理流量取证解密
---

## 一句话结论

pcap 里只有一条 TCP 流、不认识协议时先看目标端口：8388 是 Shadowsocks 默认端口，说明这是 Shadowsocks 加密流量；已知密码（题干“神秘代码”）且加密方式为默认 `aes-256-cfb` 时，在 Wireshark 里找到返回包并导出其中的 `Data`（TCP 载荷密文）为二进制文件，下载 Shadowsocks 源码，把 `Encryptor('<密码>', 'aes-256-cfb').decrypt(data)` 加到 `encrypt.py` 的 `__main__` 里运行，即可解出明文。

## 原理

- **端口识别**：Shadowsocks 服务端默认监听 8388（TCP/UDP）；抓到未知协议流量时查目标端口即可判断，8388 对应 Shadowsocks。
- **Shadowsocks 加密流格式**：经典 Shadowsocks 在每条 TCP 连接开始时先发送随机 IV，随后数据用 `密码 + 加密方式` 派生密钥做流加密（AES-CFB 等）；密文在 pcap 里表现为连续的随机字节，Wireshark 不能直接识别协议，常显示为 `Data` 载荷。
- **为什么可以直接复用 encrypt.py**：Shadowsocks Python 实现的 `encrypt.py` 里 `Encryptor(password, method)` 封装了加解密（`decrypt(data)` 接收“IV + 密文”形态的数据并还原明文）；不需要自己重写加密流程，从 Wireshark 导出这段密文后调用同一份源码的解密方法即可。
- **分片/大数据注意点**：Shadowsocks 数据流在传输数据很大时会对数据包/流分片，直接抓下来的包不一定能按一段完整密文直接解；出题时作者把目标地址和源码文件名放进 302 跳转，使单条返回流就带够信息，避免样本过大。实际分析中若流量被分片，需要先按 TCP 流重组/拼接完整密文再解。
- **利用/扩展**：解密后按明文内容继续取证（例中明文 `Location` 头给出源码包路径与目标地址，随后下载源码审计）。原文也指出实战中可对密码、加密方式进行爆破（口令简单/枚举方法）。
- **边界**：需要知道密码与加密方式（或可爆破）；需要完整的 IV+密文流；AEAD 类 Shadowsocks 或带混淆插件的流量不能直接套用经典 `encrypt.py` 解密。

## 触发条件

- 抓到了 Shadowsocks 客户端与服务器的通信 pcap（或已知端口 8388 的 TCP 流）；
- 已知该 Shadowsocks 的密码与加密方式（题干给出/泄露/可爆破；原文默认 `aes-256-cfb`）；
- 能从 pcap 中导出完整的加密载荷（IV + 密文；大数据时需处理分片/流重组）；
- 有 Shadowsocks 源码的 `encrypt.py`（Python 版）或等价解密实现。

## 利用步骤

1. 用 Wireshark 打开 pcap；协议列显示 `TCP`/`Data` 时看目标端口，8388 → Shadowsocks 默认端口。
2. 在返回包中找到 `Data` 字段（TCP 载荷），右键→导出分组字节流（选 `Data`/raw）保存为 `data.bin`。
3. 下载 Shadowsocks 源码，找到 `encrypt.py`。
4. 在 `encrypt.py` 的 `if __name__ == '__main__':` 下加入：读取 `data.bin`、`Encryptor('<密码>', 'aes-256-cfb')`、`print(e.decrypt(data))`，用对应 Python 2 环境运行。
5. 读取输出明文（原文中解开后得到 302 `Location` 头里的源码包路径与目标地址，再下载源码审计）。
6. 若密码未知，先做密码/加密方式字典爆破再重复第 4 步。

## PoC

原文解密代码（追加到 `encrypt.py` 的 `__main__` 下，`./data.bin` 为从 pcap 导出的密文，`123456` 为题干给出的“神秘代码”，`aes-256-cfb` 为默认加密方式）：

```python
if __name__ == '__main__':
    with open('./data.bin', 'rb') as f:
        data = f.read()
    e = Encryptor('123456', 'aes-256-cfb')
    print(e.decrypt(data))
```

Wireshark 侧要点：定位返回包的 `Data` 字段并导出为原始字节（不是 ASCII/十六进制文本）。

## 变体与关联

- 变体（口令/算法未知）：对密码、加密方式（如 `aes-256-cfb`、`aes-128-cfb`、`rc4-md5` 等）做爆破，原文称实战中存在这种可能。
- 变体（大流量分片）：Shadowsocks 在大数据量时会分割数据流，需先按 TCP 流重组拼接密文；出题时可用 302 跳转把要传的路径/地址放进单个小响应里。
- 变体（AEAD/插件）：Shadowsocks AEAD（AES-GCM、ChaCha20-Poly1305）或 obfs 插件需要对应实现，不能直接用经典 `encrypt.py`。
- 关联：其他协议流量解密思路见 [[ctf-forensics-tls-keylog-pcap-decrypt]]（TLS 密钥日志解密）、[[ctf-forensics-custom-protocol-aes-gcm-pcap-binary-key]]（自定义协议 AES-GCM 解密）；Shadowsocks 协议本身的已知明文伪造见 [[crypto-aes-cfb-known-plaintext-ciphertext-forgery-shadowsocks-redirect]]（对 ss-server 的密文延展攻击，与本卡“已知密码解密抓包”方向不同）。

## 检测与防御

- **取证侧**：先看端口/熵值识别代理流量；保留完整 pcap 与原始密码、加密方式，按 TCP 流重组后解密；对解密失败先确认 IV+密文是否完整、加密方式是否猜对。
- **对抗/防护侧**：Shadowsocks 服务端改默认端口、使用 AEAD 加密与混淆插件提高识别与解密门槛；保护服务器配置与密码（pcap+密码即可还原明文）；代理流量与异常长连接可被 NDR/流量分析识别。
- **检测信号**：到非标准/默认代理端口的长时间高熵 TCP 连接、固定服务器 IP 多客户端连接、密文无明文协议特征；排查内部主机使用 Shadowsocks 代理。
