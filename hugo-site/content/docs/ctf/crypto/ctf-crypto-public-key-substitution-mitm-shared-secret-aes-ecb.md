---
id: ctf-crypto-public-key-substitution-mitm-shared-secret-aes-ecb
title: ECDH 公钥替换中间人：向 Bob 谎称自己的公钥是 Alice 的，用己方私钥 + Bob 公钥算出共享密钥解密 AES-ECB 密文
type: scenario
domain: ctf
path: ctf/crypto
technique: ecdh-public-key-substitution-mitm-aes-ecb-decrypt
tags:
- ctf
- crypto
- ecdh
- mitm
- public-key-substitution
- aes-ecb
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1459
  verified_at: '2026-12-21T06:36:50+08:00'
  notes: 已对照原文与图37-43核对：Bob/Alice 交互菜单、./get_ecc_key 生成密钥对、把己方公钥作为 Alice 公钥提交给 Bob、用己方私钥+Bob 公钥得共享密钥并以 AES-ECB 解密 均与原文一致；原文 key/密文已替换为占位符、未含原值；卡内无比赛名/题名/flag/赛事域名；domain=ctf 与 path 首段一致。dedup 最近邻（协议公钥替换/中继等）为不同链。
url: /docs/ctf/crypto/ctf-crypto-public-key-substitution-mitm-shared-secret-aes-ecb/
draft: false
kb_aliases:
- ECDH 中间人攻击
- 公钥替换 MITM
- ECDH MITM AES ECB
- secp128r1 ECDH 中间人
- 冒充 Alice 公钥
---

## 一句话结论

双方用 ECDH（原文为 secp128r1）协商共享密钥、再用 AES-ECB 加密消息时，中间人可以自己生成一对 ECC 密钥，向 Bob 谎称“Alice 的公钥”就是自己的公钥：Bob 用（中间人公钥 × Bob 私钥）算出共享密钥加密消息，中间人用（自己私钥 × Bob 公钥）算出的是同一个共享密钥，直接解密即可——无需攻破 ECC 或 AES。

## 原理

- ECDH 的对称性保证 `priv_A * pub_B == priv_B * pub_A == 共享点`，但它本身不认证对端公钥。若协议允许一方“告诉对方第三方的公钥”（原文服务的菜单：ask me about my public key / ask me about Bob's public key / tell me Bob's public key 等），就存在公钥替换型中间人。
- 原文流程：用库（easy-ecc，secp128r1、AES、ECB 为原文 about 给出的提示）生成本方密钥对 p_pub/p_priv → 向 Bob 要 b_pub → 把 p_pub 当作“Alice 的公钥”提交给 Bob → 用 p_priv 与 b_pub 计算共享密钥（16 字节，如 `841747f8…`）→ 让 Bob 把 flag 发给 Alice → 向 Alice 索取密文 → 用共享密钥 AES-ECB 解密。
- AES 用 ECB 模式（`AES.new(key, AES.MODE_ECB, ...)`，IV 参数无意义），密文长度 32 字节（两段）。
- 边界：若协议对协商公钥做认证（签名/证书/指纹），或使用认证式密钥交换（如 Noise/STS），公钥替换会失败。

## 触发条件

- 协议允许客户端代填/替换对端的 ECDH 公钥，且未验证公钥归属。
- 会话密钥由 ECDH 共享秘密直接导出（本例为 16 字节），对称加密为 AES-ECB。

## 利用步骤

1. 用 ECC 库生成本方密钥对，记下 pub/priv。
2. 向 Bob 询问 Bob 的公钥。
3. 向 Bob 提交“Alice 的公钥” = 己方公钥。
4. 用己方 priv + Bob pub 计算 shared secret。
5. 让 Bob 发送 flag 给 Alice；再向 Alice 询问收到的密文。
6. 以 shared secret 为 AES-ECB 密钥解密密文得明文。

## PoC

原文解密脚本（key/密文为占位）：

```python
from Crypto.Cipher import AES
from binascii import b2a_hex, a2b_hex

class AESCrypto():
    def __init__(self,key):
        self.key = key
        self.mode = AES.MODE_ECB
    def decrypt(self,text):
        cryptor = AES.new(self.key, self.mode, b'0000000000000000')
        plain_text  = cryptor.decrypt(a2b_hex(text))
        return plain_text

if __name__ == '__main__':
    p_secret = '<与 Bob 协商出的 16 字节共享密钥 hex>'
    print("key:       ", p_secret)
    pc = AESCrypto(a2b_hex(p_secret))
    e = '<Alice 给出的密文 hex>'
    d = pc.decrypt(e)
    print("ciphertext:", e)
    print("decrypt:   ", d)
```

（原文用 `./get_ecc_key` 生成本方公私钥、用 `tell me Alice's public key` 提交己方公钥、用 `ask for flag` 取得密文后执行该脚本。）

## 变体与关联

- 其它协议级 MITM：[[crypto-protocol-relay-nonce-hash-key]]。
- 相关 ECC 题：[[ctf-crypto-ecdh-echnp-multi-lowbit-lattice-flatter]]。
- 变体：对未经认证的 DH（有限域）同样适用；若协议只接受十六进制压缩公钥（02/03 前缀），按同格式提交。

## 检测与防御

- 协商公钥需带身份认证（签名/证书/预共享指纹）；不要让一方代填第三方公钥。
- 用 AEAD（GCM）并绑定双方身份到密钥导出，防止密钥替换与降级。
