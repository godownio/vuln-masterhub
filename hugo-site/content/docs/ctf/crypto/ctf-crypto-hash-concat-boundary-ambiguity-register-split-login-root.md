---
id: ctf-crypto-hash-concat-boundary-ambiguity-register-split-login-root
title: CTF 认证题哈希拼接边界歧义：SHA-512 直接拼接 name||password 无分隔符，注册 ro/ot1 后以 root/1 登录因摘要相同通过认证
type: scenario
domain: ctf
path: ctf/crypto
technique: hash-concat-boundary-ambiguity-register-split-login-root
tags:
- ctf
- crypto
- hash
- sha512
- authentication-bypass
- concatenation
- boundary-ambiguity
- openssl-evp
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1402
  verified_at: '2026-12-20T02:42:37+08:00'
  notes: 已对照原文源码与终端截图核对：sha512sum 两次 DigestUpdate 直接拼接、unordered_set 摘要集合查找、注册 ro/ot1 后 root/1 登录成功均与原文一致；卡片不含赛事名/题名/flag 内容。
url: /docs/ctf/crypto/ctf-crypto-hash-concat-boundary-ambiguity-register-split-login-root/
draft: false
kb_aliases:
- 哈希拼接歧义
- H(name||password) 无分隔符
- 摘要拼接碰撞
- 用户名密码拼接摘要绕过
- ro ot1 与 root 1 摘要相同
- SHA512 拼接认证绕过
- 拼接边界歧义 认证
---

## 一句话结论

某 CTF 认证服务把 `SHA512(name || password)` 当凭据摘要存进 `unordered_set`，拼接时不加分隔符也不加长度前缀，且登录只检查「`name||password` 的摘要是否在集合里」而不把摘要绑定到用户名；于是注册一个非特权账号 `ro`/`ot1`（拼接结果 `root1` 与 `root`/`1` 完全相同）后，直接以 `root`/`1` 登录即可通过摘要比对，以 root 身份拿到 flag（root 的密码在启动时被设为 flag 本身）。

## 原理

- **服务逻辑**：程序启动时把 `("root", flag)` 插入哈希表；菜单 1 注册（禁止 `name == "root"`，另有 `MAX_SIZE = 15000` 上限）把 `sha512sum(name, password)` 摘要加入 `std::unordered_set<std::string> values`；菜单 2 登录调 `lookup_keyvalue(name, password)` 计算摘要并看是否在集合中；登录成功且 `name == "root"` 时打印 flag。
- **摘要计算**：`sha512sum(name, password)` 用 OpenSSL EVP（`EVP_DigestInit_ex`，随后两次 `EVP_DigestUpdate`——先 `name` 后 `password`，长度用 `std::string::size()` 不含 NUL；`EVP_CREATE_FN()` 为 `EVP_MD_CTX_create`、销毁为 `EVP_MD_CTX_cleanup`）对 `name||password` 字节串做 SHA-512，返回 64 字节 `std::string` 摘要。
- **根因：拼接无边界标记**：`H(name || password)` 中 name 与 password 直接连接，没有分隔符/长度前缀，不同的 (name, password) 切分可产生完全相同的字节串——`"ro" + "ot1" == "root" + "1" == "root1"`，两组凭据得到同一 digest，落进同一桶。
- **第二重缺陷：摘要未与用户名绑定**：`lookup_keyvalue(name, password)` 只重算 `H(name||password)` 并检查该摘要是否存在于全局集合（`size_t bucket = values.bucket(digest)`，遍历桶比较 `*it++ == digest`，`MAX_ITERATIONS = 1000` 仅防超时），不验证「这个摘要当初是用哪个 name 注册的」。所以只要集合中存在等于 `H("root"||X)` 的摘要，用 `root`/`X` 登录就成功。
- **利用链**：root 的密码是未知的 flag，算不出 `H("root"||flag)`；但攻击者可自由选 `X` 并把它“寄存”进集合：注册 `name="ro"`、`password="ot1"`（`ro` 不是 `root`，允许注册）→ 插入 `H("root1")`；随后用 `name="root"`、`password="1"` 登录 → `H("root1")` 在集合中 → `AUTH_SUCCESS` → `name == "root"` → 打印 flag。原文实测终端：注册 `ro`/`ot1` 后以 `root`/`1` 登录输出 `Success! Logged in as root` 并给出 flag。
- **同源变体**：给定目标用户名 U 与自选后缀 S，只需找一个可注册的 (a, b) 使 `a+b == U+S`（把 U 若干字符挪进密码，如注册 `admi`/`n1` 后以 `admin`/`1` 登录；注意本题 `std::cin >> password` 读不到空串，b 需非空）。

## 触发条件

- 认证服务用 `H(name||password)`（或任意「多个可控字段无分隔直接拼接后哈希」）计算凭据摘要；
- 攻击者能注册任意非保留用户名（或能以其他方式向被校验的摘要集合插入一条自选摘要）；
- 登录校验只查「摘要是否在集合中」，摘要未与注册用户名绑定（或注册时用户名可变、校验时按当前输入重算）；
- 注册系统禁止的用户名（如 `root`）在拼接上与某个合法注册名存在等价切分。

## 利用步骤

1. 读源码：确认 `sha512sum` 为先 `DigestUpdate(name)` 后 `DigestUpdate(password)` 的 SHA-512；确认注册只禁 `name == "root"`；确认登录成功且 `name == "root"` 才给 flag；确认 `lookup_keyvalue` 只做 digest 集合成员判断。
2. 选取拆分：目标登录凭据 `root` / `1`，取合法注册名 `ro`（≠ root）与密码 `ot1`，满足 `"ro"+"ot1" == "root"+"1"`。
3. 菜单选 1 注册：`Name: ro`，`Password: ot1` → `values.insert(SHA512("root1"))`。
4. 菜单选 2 登录：`Name: root`，`Password: 1` → `lookup_keyvalue` 计算 `SHA512("root1")` 命中 → `AUTH_SUCCESS`，`name == "root"` → 打印 flag。
5. 原文实测：注册后登录输出 `Success! Logged in as root` 与 flag。

## PoC

关键源码（原文）：

```cpp
std::string sha512sum(const std::string& name, const std::string& password) {
    EVP_MD_CTX *mdctx;
    const EVP_MD *md;
    unsigned char md_value[EVP_MAX_MD_SIZE];
    unsigned int md_len;
    mdctx = EVP_CREATE_FN();
    md = EVP_get_digestbyname("sha512");
    EVP_MD_CTX_init(mdctx);
    EVP_DigestInit_ex(mdctx, md, NULL);
    EVP_DigestUpdate(mdctx, name.c_str(), name.size());
    EVP_DigestUpdate(mdctx, password.c_str(), password.size());   // 直接续接，无分隔符
    EVP_DigestFinal_ex(mdctx, md_value, &md_len);
    EVP_DESTROY_FN(mdctx);
    return std::string(reinterpret_cast<char*>(md_value), md_len);
}
// insert_keyvalue(): values.insert(digest);
// lookup_keyvalue(): bucket = values.bucket(digest); 遍历桶比较 *it++ == digest（MAX_ITERATIONS=1000）
// main(): choice==1 时 if (name == "root") 拒绝；启动时 insert_keyvalue("root", flag)；
//         choice==2 登录成功且 name == "root" 则打印 flag
```

交互 PoC（原文实测输入）：

```text
Main menu: 1 - Register new user / 2 - Login
1
Name: ro
Password: ot1
Main menu: ...
2
Name: root
Password: 1
Success! Logged in as root
```

（原理：SHA512("ro"+"ot1") == SHA512("root"+"1") == SHA512("root1")；root 的密码是 flag，无需知道。）

## 变体与关联

- **变体**：把目标用户名任意字符挪进密码（如注册 `admi`/`n1` 再以 `admin`/`1` 登录）；若注册有字符限制，按拼接等价类挑选拆分。
- **同源模式（拼接边界歧义）**：`hash(a||b||c)`、`HMAC(key, a||b)` 无长度前缀、签名消息拼接边界移动等都属于「边界歧义」类；正确做法是对各字段加长度前缀或分隔符（如 `H(len(a) || a || b)`、`H(LP(a)||LP(b))`）。
- **关联**：哈希长度扩展攻击（`H(secret||msg)` 的 Merkle–Damgård 续写）是另一类「secret 前缀拼接」缺陷，见 [[ctf-crypto-aes-cbc-padding-oracle-hash-length-extension-cookie-admin]]；本卡是「两个可控字段直接拼接」的边界歧义，不涉及长度扩展计算。
- **边界**：需要能向被校验的摘要集合写入一条自己挑选摘要的条目（本题就是注册）；若登录时把 digest 与注册用户名绑定存储（`stored[name] == H(name||pw)`），该手法失效。

## 检测与防御

- **防御**：对多字段哈希使用唯一编码（长度前缀 `H(len(name)||name||password)`，或字段间加不可出现于输入的分隔符/规范序列化）；登录必须把摘要绑定到已注册用户名（保存 `name → digest` 或 `H(name||salt||password)`，校验 `stored[name] == compute(name, pw)`）；角色/特权字段由服务端记录，不得凭输入的用户名推断。
- **检测/审计特征**：代码中 `DigestUpdate(name)` 后紧接 `DigestUpdate(password)` 且无分隔；集合/字典成员查找式认证（`values.find(digest)`）；登录后以输入 `name == "root"` 判特权。
- **CTF 解题识别**：给源码的“哈希表认证”题，先看摘要函数的输入拼接顺序与有无分隔/长度前缀，再找能否用合法注册名+密码拼出目标用户的 `name||password`。
