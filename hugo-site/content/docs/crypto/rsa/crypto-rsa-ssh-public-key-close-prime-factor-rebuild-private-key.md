---
id: crypto-rsa-ssh-public-key-close-prime-factor-rebuild-private-key
title: 泄露的 SSH RSA 公钥重建私钥：OpenSSH 公钥转 PEM 取出 n，近邻素数分解后 RSA.construct 导出 id_rsa 直接登录
type: scenario
domain: crypto
path: crypto/rsa
technique: ssh-public-key-close-prime-factor-rebuild-private-key
tags:
- rsa
- ssh
- key-recovery
- factorization
- yafu
- fermat
- close-prime
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1132
  verified_at: '2026-12-13T08:11:38+08:00'
  notes: 已对照原文与图18-23核对；本地验证文中n=p*q且p-q=940、n为617位十进制；修正算法名字段重复表述；未连接目标
url: /docs/crypto/rsa/crypto-rsa-ssh-public-key-close-prime-factor-rebuild-private-key/
draft: false
kb_aliases:
- SSH 公钥转私钥
- known_hosts 公钥分解
- yafu 分解 RSA 公钥
- RSA.construct 生成 id_rsa
- ssh-keygen -e -m PKCS8
- 公钥登录密钥恢复
---

## 一句话结论

从泄露材料里拿到一段 OpenSSH RSA 公钥（`ssh-rsa AAAAB3NzaC1yc2E...` 或与 known_hosts 行相似的 base64 块）时，公钥里就含有完整的指数 e 与模数 n；若 n 的两个素因子相距很近（接近平方数），用 yafu/费马分解可在很短时间内分出 p、q，算出 `d = e^(-1) mod φ(n)` 后用 `RSA.construct((n, e, d))` 导出 PEM 私钥，即可 `ssh -i id_rsa <用户>@<目标>` 直接登录。

## 原理

- **OpenSSH 公钥的结构**：`AAAAB3NzaC1yc2E` 是 "ssh-rsa" 按 SSH wire format（4 字节长度前缀 + 字符串）编码后的 base64 开头；完整 blob 解码后依次是算法名 "ssh-rsa"、公钥指数 e、模数 n。known_hosts 行则是 `<hostname> ssh-rsa <base64>`，同样携带 n 与 e。
- **公钥泄露为何能变私钥**：公钥设计上就是公开的，安全依赖 n 难以分解；一旦生成密钥时取的两个素数 p、q 相距很近，n 就接近完全平方数，费马分解 `n = a² - b² = (a-b)(a+b)` 只需很少次迭代即可得到 p、q，从而绕过"分解大整数"的难度假设。
- **为什么近邻素数秒破**：费马分解从 `a = ceil(sqrt(n))` 起步，迭代次数约 `(p+q)/2 - sqrt(n)` 量级；p 与 q 差值极小时（原文两者仅差千以内，而 n 是 600+ 位十进制），几乎立即命中。yafu 会自动选择费马等算法完成分解。
- **重建私钥的数学**：φ(n) = (p-1)(q-1)，`d = e^(-1) mod φ(n)`；RSA 私钥签名只需 (n, d)，`Crypto.PublicKey.RSA.construct((n, e, d))` 能据此导出标准 PEM，服务器验证签名只认公钥，因此重建的私钥与原始私钥等价。
- **前置泄露链**：原文的入口是 `robots.txt` 给出隐写载体文件名与用户名，wbStego4（无加密）从中提取出一段含 SSH 公钥的数据；公钥、用户名（登录账户）与可达端口齐备后即可登录。
- **边界**：仅当 n 可分解（p、q 接近、过小或存在共享素数等弱参数）时成立；正常生成的 2048/4096 位随机素数密钥无法用此方法恢复。公钥本身不包含账户名与主机，需另行获得。

## 触发条件

- 取得目标账户对应的 OpenSSH RSA 公钥（泄露文件、隐写载体、公开仓库、known_hosts 等）。
- 公钥模数 n 的素因子存在可利用弱点（原文为 p、q 极接近，费马分解可秒破）。
- 知道可登录的用户名与 ssh 端口（原文用户名来自 robots.txt）。
- 服务器 sshd 允许该公钥认证（账户已授权该公钥）。

## 利用步骤

1. 识别公钥：数据中出现 `AAAAB3NzaC1yc2E` 前缀的 base64 块，或形如 `<host> ssh-rsa AAAA...` 的行；把 base64 部分整理为单行 `ssh-rsa <base64>` 存成 `pub.key`。
2. 转换为 PEM 并解析：
   ```bash
   ssh-keygen -f pub.key -e -m PKCS8 > public.key.pem
   ```
3. 用 Python 读出 e 与 n：
   ```python
   from Crypto.PublicKey import RSA
   key = RSA.import_key(open('public.key.pem').read())
   print(key.e, key.n)
   ```
4. 分解 n：把 n 交给 yafu（`yafu "factor(<n>)"`），近邻素数会被费马类算法快速分出 p、q；也可自行实现费马分解。
5. 计算私钥指数并导出 PEM：
   ```python
   e, n = 65537, N
   phi = (p - 1) * (q - 1)
   d = pow(e, -1, phi)
   key = RSA.construct((n, e, d))
   open('id_rsa', 'wb').write(key.export_key('PEM'))
   ```
6. `chmod 600 id_rsa`，用 `ssh -i id_rsa <用户>@<目标> -p <端口>` 登录，读取 flag/验证身份。

## PoC

```bash
# 1) 提取公钥并转 PEM
ssh-keygen -f base64.pub.key -e -m PKCS8 > public.key.pem
```

```python
from Crypto.PublicKey import RSA
key = RSA.import_key(open('public.key.pem').read())
e, n = key.e, key.n
print(f'e: {e}'); print(f'n: {n}')

# 2) yafu 分解 n（近邻素数很快分出 p、q），得到 p、q 后：
phi = (p - 1) * (q - 1)
d = pow(e, -1, phi)
priv = RSA.construct((n, e, d))
open('id_rsa', 'wb').write(priv.export_key('PEM'))
```

```bash
chmod 600 id_rsa
ssh -i id_rsa <user>@<host> -p <port>
```

## 变体与关联

- 纯分解算法细节：费马平方差/next_prime 近邻素数见 [[crypto-rsa-fermat-close-prime-factorization]]；相邻素数模数与连分数等变体见 [[crypto-rsa-next-prime-square-moduli-continued-fraction]]。
- 其他 RSA 私钥恢复路径：dp 泄露、d 低位泄露、ed-1 分解等见 crypto/rsa 目录（如 [[crypto-rsa-dp-leak-enumerate-k-factorization]]、[[ctf-crypto-rsa-ed-minus-one-bitlength-k-prevprime]]）。
- SSH 密钥滥用与横向：密钥历史与批量传播见 [[pentest-lateral-movement-ssh-key-history-autospread-cron]]。
- 变体：公钥可来自 known_hosts、authorized_keys、GitHub 公钥、备份/隐写载体；若 n 正常，则需转向服务器侧其他弱点，分解路线不成立。

## 检测与防御

- 防御：使用 `ssh-keygen`/OpenSSL 默认随机素数生成密钥（2048 位以上），不要手工构造或使用接近的素数；发现公钥泄露且怀疑弱参数时立即轮换密钥。
- 检测：私钥文件出现与她人公钥 n 相同的签名会话无法从流量直接区分，但可在主机侧比对私钥公钥指纹；对弱 n（接近平方）可批量扫描公钥库。
- 加固：sshd 限制来源地址与用户、禁用不必要的公钥登录、启用证书/硬件密钥，并对密钥登录做审计与告警。
