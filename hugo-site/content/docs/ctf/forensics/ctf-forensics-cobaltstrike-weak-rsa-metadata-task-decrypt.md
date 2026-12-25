---
id: ctf-forensics-cobaltstrike-weak-rsa-metadata-task-decrypt
title: Cobalt Strike 流量解密（无 beacon_keys）：弱 RSA 公钥分解私钥，解 Cookie 元数据与任务
type: scenario
domain: ctf
path: ctf/forensics
technique: cs-weak-rsa-metadata-task-decrypt
tags:
- ctf
- forensics
- traffic-analysis
- cobalt-strike
- rsa
- aes
- hmac
- weak-key
- c2
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1076
  verified_at: '2026-12-11T23:06:25+08:00'
  notes: 已对照原文全文与18张图片核对；checksum8判未魔改、1768.py提取publickey十六进制、RsaCtfTool由弱公钥分解私钥、Beacon_metadata_RSA_Decrypt得AES和HMAC key（图06）、CS_Task_AES_Decrypt按counter解密任务回显（图08-11）均与截图一致；dedup_review核对成立：既有beacon_keys卡走私钥文件路径、本卡为无beacon_keys时弱公钥分解取私钥，前置与工具链不同，另有内存取key卡并列；原文未标注CS版本，未填affected_versions
url: /docs/ctf/forensics/ctf-forensics-cobaltstrike-weak-rsa-metadata-task-decrypt/
draft: false
kb_aliases:
- CS 流量解密
- Cobalt Strike 弱公钥
- RsaCtfTool 分解 beacon 公钥
- Beacon_metadata_RSA_Decrypt
- CS_Task_AES_Decrypt
- 无 beacon_keys 解 CS
- 1768.py 取公钥
---

## 一句话结论

当捕获了 Cobalt Strike 的 stager 与心跳流量但拿不到 TeamServer 的 `.cobaltstrike.beacon_keys` 时，若 Beacon 配置里泄露的 RSA 公钥足够弱（可分解），可先用 `1768.py` 提取公钥，用 RsaCtfTool 分解出私钥，再用私钥解首个心跳 Cookie 中的元数据得到 AES/HMAC key，最终解密全部任务与回显，无需接触服务端。

## 原理

- **CS 加密模型**：Beacon 首次心跳把上线元数据（主机名、用户名、进程、x64 标志等）用 TeamServer 的 RSA 公钥按 PKCS#1 v1.5 加密，Base64 后放在 Cookie 或请求体。元数据里含 16 字节随机 raw key；TeamServer 用私钥解出 raw key 后派生会话密钥（SHA-256 前 16 字节作 AES key、后 16 字节作 HMAC key），后续任务与回传均用 AES 加密并带 HMAC。
- **常规取证路径被封死**：正常拿私钥要么读 TeamServer 的 `beacon_keys` 文件，要么从内存中提取会话 key。题目/环境不提供这两条路时，剩余入口是 Beacon 配置中的 RSA 公钥。
- **为什么公钥可解**：CS 的 stager/Beacon 载荷内保存 XOR 混淆的配置块，`1768.py` 可从中取出 publickey（DER 十六进制）。若密钥对生成不当（模数偏短、素数接近、小因子、多密钥共模等），仅凭公钥即可分解出私钥；RsaCtfTool 内置费马分解、小 q、共模、Boneh-Durfee 等攻击，可直接由公钥输出私钥。本题公钥仅 1024 位且存在可分解弱点，分解成功。
- **识别未魔改流量**：stager 路径 4 字符的 checksum8 对 256 取余为 92（32 位后门）或 93（64 位后门），可先确认是默认 CS 流量，再导出 `application/octet-stream` 载荷做 1768.py 解析。
- **解密任务**：把抓到的任务/回传密文（抓包中常以十六进制展示）转 Base64 喂给 AES 解密脚本，配合解出的 AES/HMAC key，即可得到任务类型、返回长度与命令输出明文。

## 触发条件

- 已有包含 CS stager 下载与 Beacon 心跳/任务的 HTTP 流量（pcap），且能导出 Beacon 载荷样本。
- 无法获得 `.cobaltstrike.beacon_keys` 或内存会话 key。
- Beacon 配置中的 RSA 公钥存在可分解弱点（短模数/弱素数/共享因子等），RsaCtfTool 能分解。
- 流量未被 Malleable profile 改造到无法解析的程度（checksum8 与 1768.py 仍可定位载荷）。

## 利用步骤

1. 用 checksum8 规则确认流量未魔改（92/93），在 Wireshark「文件 → 导出对象 → HTTP」中导出大小为 200~300KB 的 `application/octet-stream` 载荷（stager 下载的 Beacon）。
2. `python 1768.py <载荷>` 解析 Beacon 配置，取 `publickey` 字段的十六进制 DER；hex→base64 后加 `-----BEGIN PUBLIC KEY-----` 头尾得到 PEM 公钥。
3. `python RsaCtfTool.py --publickey key.pub --private` 分解得到私钥。
4. 从流量中取首个心跳 Cookie 的 Base64 元数据，用私钥解密（如 `Beacon_metadata_RSA_Decrypt.py`），得到元数据与 AES key、HMAC key。
5. 从后续请求中取任务/回传密文（十六进制转 Base64），用 AES/HMAC key 解密（如 `CS_Task_AES_Decrypt.py`），按 counter 逐条还原命令与回显。
6. 汇总任务输出中的文件列表、路径、账号等，寻找下一层载荷（如回传的大文件）。

## PoC

```bash
# 1) 从 Beacon 样本提取公钥（1768.py 输出中的 publickey hex）
python 1768.py mB9u.vir

# 2) hex → base64 → PEM 后，由公钥分解私钥
python RsaCtfTool.py --publickey key.pub --private

# 3) 用私钥解首个心跳 Cookie 元数据，得到 AES/HMAC key
python Beacon_metadata_RSA_Decrypt.py

# 4) 用 AES/HMAC key 解任务密文（抓包十六进制先转 Base64）
python CS_Task_AES_Decrypt.py
```

具体脚本参数按所选解密项目（如 CS_Decrypt 系列）的输入格式填写；私钥解密也可用 `openssl pkeyutl -decrypt -inkey key.pem -pkeyopt rsa_padding_mode:pkcs1` 验证。

## 变体与关联

- 有 `beacon_keys` 时直接解元数据得 raw key，走标准解密链，参见 `defense-forensics-cobaltstrike-beacon-keys-metadata-rawkey-traffic-decrypt`。
- 只能拿到进程内存时，可从 Beacon 进程内存中提取会话 key/HMAC key，参见 `defense-forensics-cobaltstrike-memory-beacon-session-key-collision`。
- 仅需识别流量与提取配置（不解密）时，用 checksum8/JA3 与 1768.py，参见 `defense-detection-cobaltstrike-checksum8-ja3-beacon-config-extract`。
- 与一般弱 RSA 密钥分析同源：小模数、费马接近素数、共享因子等攻击同样适用于其他 C2 的静态公钥。

## 检测与防御

- 红队/防守启示：Beacon 使用可分解的 RSA 公钥等于把会话交给任何抓到流量的人；生成/替换 beacon_keys 时应使用足够长的模数并避免弱素数，定期轮换。
- 取证侧：对捕获的 CS 流量先尝试 beacon_keys 与内存 key，再检查公钥是否有可分解弱点；弱公钥场景下可完整还原 C2 任务，是事件定损的高价值证据。
- 检测侧：checksum8 与 JA3 只能说明“疑似 CS”，解密任务内容与流量时间线结合才能定性；注意 Malleable profile 会改变路径与头部特征。
