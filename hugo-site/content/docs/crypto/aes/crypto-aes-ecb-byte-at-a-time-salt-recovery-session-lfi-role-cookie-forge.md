---
id: crypto-aes-ecb-byte-at-a-time-salt-recovery-session-lfi-role-cookie-forge
title: AES-128-ECB 选择明文逐字节恢复 salt：LFI 读 PHP Session 文件把 encryptData(用户名+salt) 的十六进制密文当 oracle，改用户名比对首块密文猜出 16 字节 salt，再伪造 sha256(admin+salt) 的 _role Cookie 提权
type: scenario
domain: crypto
path: crypto/aes
technique: aes-ecb-byte-at-a-time-salt-recovery-session-file-lfi-role-cookie-forge
tags:
- crypto
- aes
- ecb
- chosen-plaintext
- oracle
- byte-at-a-time
- salt-recovery
- lfi
- php-session
- cookie-forgery
- privilege-escalation
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1450
  verified_at: '2026-12-21T02:47:00+08:00'
  notes: 已对照原文与图片核对：encryptData=hex(AES-128-ECB(name+salt)) 写入 $_SESSION['character_name']，LFI 读 sess_ 文件当密文 oracle；用户名 15/16 字节时密文 64/96 hex 推断 salt 16 字节；逐字节恢复循环（i=15..0，i=0 用 junk 第二块）与原文脚本一致；_role=sha256('admin'.$salt) 伪造 Cookie 提权一致；图 03/04 权限提升一致；PoC 已用 http://target/ 与占位符脱敏，未含原题地址/邮箱/flag；未复跑。
url: /docs/crypto/aes/crypto-aes-ecb-byte-at-a-time-salt-recovery-session-lfi-role-cookie-forge/
draft: false
kb_aliases:
- AES-ECB 选择明文攻击 salt
- ECB salt 逐字节恢复
- session 文件密文 oracle
- encryptData 用户名 salt ECB
- sha256(admin+salt) 角色 Cookie 伪造
- ECB CPA 猜 salt
- LFI 读 sess_ 拿密文
- ECB oracle via session file
- 改用户名 比对密文块
---

## 一句话结论

PHP 应用用 `encryptData($name, $salt, $key)` 把「用户名 + salt」做 AES-128-ECB 加密后以十六进制写进 `$_SESSION['character_name']`，同时以 `sha256('admin'.$salt)` 作为 `_role` 身份 Cookie；攻击者用 LFI 读 `/var/lib/php/sessions/sess_<PHPSESSID>` 就能反复看到改用户名后的密文——等于拿到一个「可控前缀 + 固定 16 字节 salt 后缀」的 ECB 加密 oracle。用 `x` 填充把用户名构造成 `padding + 已恢复 salt 前缀 + 候选字符`，与目标块密文比对，逐字节恢复整串 salt，再算 `sha256('admin'.$salt)` 伪造 `_role` Cookie 成为 admin。

## 原理

- **ECB 分块独立且确定**：明文按 16 字节分块、同 key 独立加密，相同明文块 → 相同密文块，块边界可见。`encryptData($data,$salt,$key)` = `hex(AES-128-ECB($data . $salt, $key))`：`openssl_encrypt` 默认 base64 输出 → `base64_decode` 回原始字节 → `unpack("H*")` 拼成十六进制字符串（一个分组 = 32 个 hex 字符）。
- **oracle 的取得（LFI 读 session 文件）**：
  - `setting.php` 允许登录用户改用户名：`if(strlen($_POST['name'])<=22){ $name=mysqli_real_escape_string(...); UPDATE users SET userName='$name' ...; $_SESSION['character_name']=encryptData($name,$salt,$key); ... }`，每次改名都把新的 `hex(ECB(name+salt))` 写进 session。
  - `index.php` 有 `include($_GET['page'])` 的 LFI（仅对 `$_GET`/`$_POST` 做黑名单，`/var/lib/php/sessions/sess_<PHPSESSID>` 这个路径不在黑名单内），直接读自己会话文件即得 `character_name|s:N:"<hex>";...`。
  - 即：输入（用户名）→ 加密 → 可读输出，且明文 = 输入 + 固定 salt 后缀（`$salt`、`$key` 来自数据库 config 表，登录时读出）。
- **salt 长度**：用户名 15 字节时 `character_name` 是 64 个 hex（32 字节 = 2 块：15+16=31，PKCS#7 补到 32）；用户名 16 字节时是 96 个 hex（48 字节 = 3 块：16 字节用户名 1 块 + salt 16 字节 1 块 + 补一整块 padding）→ salt = 16 字节。
- **逐字节恢复**：令 `junk = 'x'*16`。
  - 对 i = 15, 14, …, 1：先取 `cmp = 密文(名字=junk[:i])[:32]`，此时第 1 块明文 = `junk[:i] + salt[0 : 16-i]`；再枚举字符 j，比对 `密文(名字 = junk[:i] + 已恢复salt + j)[:32]`，相等时该块明文 = `junk[:i] + salt[0 : 16-i-1] + j`，于是 j 就是 salt 的下一位。
  - i = 0 时无法给空名字：用 `密文(名字=junk)[32:64]`（第 2 块，就是 salt 整块的密文）与 `密文(名字 = 已恢复的 15 字节 salt + j)[:32]` 比较，命中得到最后一位。
  - 每一步 2 个请求（POST 改名 + GET 读 sess 文件），字符集用可打印字符即可，共 16×|charset| 次上下。
- **凭此提权**：登录成功时后台写 `_role = sha256('admin'.$salt)`（管理员）或 `sha256('user'.$salt)`（普通用户）。拿到 salt 后离线算 `sha256('admin'.$salt)`，带上 `PHPSESSID + _role` 重放请求即被当作 admin。
- **为什么成立**：ECB 不隐藏块边界；攻击者能把可控前缀（用户名）设成任意长度并读到密文；salt 固定拼在末尾且每次加密一样 —— 正是 ECB chosen-plaintext byte-at-a-time 的前提。`mysqli_real_escape_string` 只影响 SQL/DB 里的名字，猜解用的都是字母数字，加密用的 `$name` 与之等同。

## 触发条件

- 应用用 AES-ECB 加密「用户可控明文 + 固定 salt」，并把密文暴露给同一用户（本例写进 `$_SESSION`，再由 LFI 读 `sess_<PHPSESSID>`）。
- 可控明文长度可调（本例用户名 ≤22 字节，够做 16 字节对齐）且可反复设置。
- 能读到加密结果（LFI 读 session 文件 / 接口回显 / 日志）。
- salt 长度能由密文长度跳变推断，字符集可枚举。
- salt 还被用于可离线验证/直接使用的派生值（如 `sha256(role . salt)` 身份 Cookie），恢复后能换成权限。

## 利用步骤

1. 登录普通账号，确认 LFI：`?page=/var/lib/php/sessions/sess_<PHPSESSID>` 能读到 `character_name|s:N:"<hex>"; user|s:...; action|s:...;`。
2. 读 `setting.php` 与加密函数，确认 `character_name = hex(AES-128-ECB(name + salt, key))`、用户名 ≤22；读 login 逻辑确认 `_role = sha256(<role> . salt)`。
3. 测 salt 长度：把用户名分别改成 15 和 16 个字符，看 `character_name` 的 hex 长度从 64 → 96，得 salt = 16 字节。
4. 逐字节猜 salt（i 从 15 到 1 比第 1 块；i=0 用 `junk` 的第 2 块与候选第 1 块比）。
5. 算 `_role = sha256('admin' + salt)`，替换 Cookie 里的 `_role`，访问 admin 页确认提权。

## PoC

```python
import requests, string, hashlib

BASE = "http://target/"
s = requests.Session()
cookie = {"PHPSESSID": "<session-id>"}          # 登录后自己的会话 id

def read_sess():
    # LFI 读 PHP session 文件
    r = s.get(BASE + "?page=/var/lib/php/sessions/sess_" + cookie["PHPSESSID"], cookies=cookie)
    return r.content

def get_char_name():
    # character_name|s:64:"<hex>";
    return read_sess().split(b";")[0].split(b":")[-1][1:-1].decode()

def change_name(name):
    s.post(BASE + "?page=setting.php", cookies=cookie, data={"name": name, "submit": "Edit"})

def change_and_check(name):
    change_name(name)
    return get_char_name()

junk = "x" * 16
salt = ""
for i in range(15, 0, -1):
    cmp_ = change_and_check(junk[:i])[:32]          # 第 1 块密文
    for j in string.printable:
        if cmp_ == change_and_check(junk[:i] + salt + j)[:32]:
            salt += j
            print(salt)
            break
# i = 0：16 个 x 的第 2 块密文 == salt 整块；与候选的第 1 块比较
cmp_ = change_and_check(junk)[32:64]
for j in string.printable:
    if cmp_ == change_and_check(salt + j)[:32]:
        salt += j
        break
print("salt =", salt)

role = hashlib.sha256(("admin" + salt).encode()).hexdigest()
print("_role =", role)   # 替换 Cookie 里的 _role 后即可访问 admin 页
```

## 变体与关联

- 关联：[[crypto-aes-ecb-byte-at-a-time-hidden-suffix-oracle]] —— 同一 ECB 逐字节 oracle 原理（可控前缀 + 固定隐藏后缀，比对目标块密文）；那张卡是接口直接返回密文，本卡把密文 oracle 换成「写进 session + LFI 读 sess 文件」，恢复目标从水印/密码换成 salt，并落到 `sha256(role+salt)` 角色 Cookie 伪造。
- 关联：[[crypto-aes-ecb-block-splice-admin-cookie-forgery]] —— 另一类 ECB 误用（密文块裁剪拼接伪造 admin Cookie），与逐字节恢复并列。
- 关联：[[web-generic-auth-php-session-file-read-hijack-admin]] —— 同为 LFI/枚举读 PHP session 文件，但那是劫持会话，本卡只把会话文件当密文 oracle。
- 关联：[[web-php-file-inclusion-session-file-cookie-jump-phpfilter-base64-decode]]、[[web-php-file-inclusion-session-variable-concat-username-append-php-tag]] —— 同一 PHP 站点的后续利用（拿到 admin/salt 后，用 session 文件包含打 RCE）。
- 变体：没有 LFI 时，只要加密结果回显在页面/接口/日志，同样能做该 oracle；salt 有已知前缀时可缩小字符集；用户名限长更短时换别的可控字段。
- 边界：AES-CBC/CTR/GCM、随机 IV 或每次随机前缀 → 不成立；用户名上限不足 16 字节且无处对齐 → 换字段；密文读不到 → 不成立。

## 检测与防御

- 检测：同一账号短时间内大量 `setting.php` 改名请求（用户名呈 `xxx…` 递增模式）并紧跟 `?page=/var/lib/php/sessions/sess_*` 读文件；改名前缀全是重复填充字符（`xxxxxxxx…`）；`character_name` 长度在 64/96 hex 间来回跳。
- 防御：不要用 AES-ECB；改用 AES-GCM（或 CBC + 随机 IV + HMAC）；不要把「用户可控明文 + 秘密」拼接后加密；`_role` 不能只用 `sha256(role . salt)` 这种可离线验证/可复制的值，应由服务端会话或不可伪造签名决定。
- 修复 LFI：`page` 参数用白名单映射，禁止任意路径/伪协议，`/var/lib/php/sessions/` 不可达。
- 加固：salt/key 定期轮换（泄露后立即作废）；对改名和读文件接口限速并告警。
