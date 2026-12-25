---
id: defense-forensics-rsa-block-file-encryption-embedded-private-key-offline-decrypt
title: RSA 分块文件加密的离线解密：私钥从样本资源/伴生图片恢复，OAEP/PKCS1v15 回退逐块还原
type: scenario
domain: defense
path: defense/forensics
technique: rsa-per-block-file-decrypt-private-key-recovery
tags:
- forensics
- ransomware
- rsa
- file-recovery
- malware-analysis
- private-key
- block-cipher-mode
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1018
  verified_at: '2026-12-10T01:25:30+08:00'
  notes: 已对照原文 Q47/Q48 核对：RSA 直接按模长分块加密 test.love、私钥藏于同目录/伴生图片、解密脚本先 OAEP(MGF1-SHA1) 失败回退 PKCS1v15、拼接后 50 4B 头为 pptx，均与原文脚本与结论一致；原文未展示私钥从图片提取的具体步骤（Q47 图为外链），卡片以通用资源/图片提取步骤表述并标 medium。与 lockyou（RSA 解 AES key）、qiyuesuo 硬编码密钥、pyinstaller-ransomware-embedded-rsa-aes-ecb 等 RSA+AES 混合卡为不同方案（RSA 直接分块），非同链。未执行解密脚本。
url: /docs/defense/forensics/defense-forensics-rsa-block-file-encryption-embedded-private-key-offline-decrypt/
draft: false
kb_aliases:
- RSA 分块加密解密
- 勒索样本私钥泄露
- test.love 解密
- 逐块 RSA 解密
- OAEP PKCS1v15 回退
---

## 一句话结论

样本用 RSA 公钥对文件按模长分块直接加密（每块 `key_size/8` 字节）时，只要私钥 PEM 能从样本资源或伴生图片中恢复，就可以对每个密文块用私钥逐一解密——先试 OAEP(MGF1-SHA1)，失败回退 PKCS#1 v1.5——再把明文块拼接，按文件头（`50 4B` → zip/pptx）识别并还原原始文档。

## 原理

- **RSA 不是块密码**：RSA 单次只能加密不超过模长的数据。样本采用"按模长分块、逐块公钥加密"的朴素方案时，密文长度是模长的整数倍，块与块之间无链接模式。
- **解密可逐块独立进行**：持有私钥时每块解密互不依赖，填充模式未知就先尝试 OAEP 再回退 PKCS1v15；哪块解密抛异常说明填充猜测错误，换另一种填充即可。拼接后得到完整明文。
- **为什么私钥会泄露**：本题私钥 PEM 被藏在样本同目录/资源中的图片里（可从 PE 资源段提取 PNG 后进一步定位）。一旦私钥随样本一起被取证获得，RSA 直接加密的文件即可离线恢复，无需爆破。
- **文件类型识别**：解密结果以 `50 4B 03 04` 开头说明是 zip 容器（docx/xlsx/pptx 都是 zip），按扩展名或内部 `[Content_Types].xml` 确认具体类型后用 Office 打开。

## 触发条件

- 取得加密文件与对应 RSA 私钥（样本内嵌/伴生图片/内存镜像中恢复）。
- 确认样本使用 RSA 直接分块加密（密文长度为模长整数倍、块间无 IV/链接）。
- 知道或能推出块大小（私钥 key_size/8）与填充方式（常见 OAEP-SHA1 或 PKCS1v15）。

## 利用步骤

1. 逆向样本确认加密算法与公钥，判断是 RSA 直接分块还是 RSA+AES 混合；直接分块时记录模长 n 与 padding。
2. 从样本资源（Resource Hacker 提取 PNG/图标）、伴生文件或内存镜像中恢复 PEM 私钥，`serialization.load_pem_private_key` 加载。
3. 按 `key_size/8` 切分密文，逐块 `private_key.decrypt`：先 OAEP(MGF1-SHA1)，抛异常则回退 PKCS1v15；记录每块结果。
4. 拼接所有明文块，写出二进制；按 magic 判断真实文件类型（504b → docx/xlsx/pptx，%PDF 等），必要时改扩展名。
5. 用 Office/解压工具打开验证内容完整性；若某块解密异常，检查是否混合了 AES 封装或存在尾部非整块数据。

## PoC

```python
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding

key = serialization.load_pem_private_key(open("key.pem", "rb").read(), password=None)
bs = key.key_size // 8
ct = open("test.love", "rb").read()
out = []
for i in range(0, len(ct), bs):
    block = ct[i:i+bs]
    try:
        pt = key.decrypt(block, padding.OAEP(mgf=padding.MGF1(hashes.SHA1()),
                                            algorithm=hashes.SHA1(), label=None))
    except Exception:
        pt = key.decrypt(block, padding.PKCS1v15())
    out.append(pt)
data = b"".join(out)
open("recovered.bin", "wb").write(data)   # 50 4B 开头 → zip/pptx，改扩展名打开
```

## 变体与关联

- RSA+AES 混合方案：RSA 只封装随机 AES 口令，文件用 AES-CFB/CBC 加密，解密需先解出口令再解文件（见库内中文勒索软件与 BianLian 相关卡）。
- 私钥可能藏在 PE 资源图片、同目录图片隐写、内存字符串或配置文件里，取证时应同时检索这几类位置。
- 若只有公钥，则退化为分解 N 或利用实现缺陷（共模、小 e、共享素数等），属于 RSA 攻击卡范畴。

## 检测与防御

- 加密软件不应在客户端保存私钥；正确方案是混合加密（RSA 封装一次性 AES 密钥）且私钥由服务端/HSM 保管。
- 取证时优先从样本资源段、伴生图片、内存镜像中寻找 PEM/ASN.1 结构（`-----BEGIN RSA PRIVATE KEY-----`、`30 82` 开头 DER）。
- 企业侧对勒索样本做密钥泄露排查：一旦发现内置私钥，可批量恢复被加密文档，降低损失。
