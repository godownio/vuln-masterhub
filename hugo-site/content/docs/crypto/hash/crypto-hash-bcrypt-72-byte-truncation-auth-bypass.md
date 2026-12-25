---
id: crypto-hash-bcrypt-72-byte-truncation-auth-bypass
title: BCrypt 72 字节截断认证绕过（CVE-2025-22228）：Spring Security 未校验密码长度，前 72 字节相同的任意长密码都能通过 matches
type: scenario
domain: crypto
path: crypto/hash
technique: bcrypt-72-byte-key-schedule-truncation
tags:
- java
- spring-security
- bcrypt
- password-hash
- truncation
- authentication-bypass
- cve-2025-22228
- crypto
cve:
- CVE-2025-22228
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
affected_versions: <6.4.4
verification:
  verified_by: verifier-V1019
  verified_at: '2026-12-10T02:39:20+08:00'
  notes: 已对照原文与全部9张图核对：复现结果 matches=true、checkpw→hashpwforcheck→crypt_raw→ekskey 调用链、streamtowords 的 off=(off+1)%data.length、动态调试 plen=18/koffp=68（原文正文“plen为16”疑为笔误，卡片按调试截图描述）、官方修复 passwordb.length>72 抛 IllegalArgumentException 均一致；affected_versions 按原文影响版本 <6.4.4 已 set-versions；无 sources/URL 残留。修正点：原 PoC 中手写 samePrefix 字符串实际与前 72 字节不一致（会返回 false），已改为 rawPassword.substring(0,72)+"111111" 并在 knowledge 与 staging 同步。未验证点：CVE 官方通告实际影响区间可能包含更多分支，卡片按原文记录 <6.4.4；5.8.0 复现来自原文。
url: /docs/crypto/hash/crypto-hash-bcrypt-72-byte-truncation-auth-bypass/
draft: false
kb_aliases:
- CVE-2025-22228
- BCryptPasswordEncoder 截断
- BCrypt 超长密码
- 72 字节密码截断
- Spring Security 认证绕过
- ekskey 密钥调度截断
---

## 一句话结论

Spring Security 的 `BCryptPasswordEncoder.matches()` 在 <6.4.4 未限制口令长度，而 BCrypt 的密钥调度最多只消费口令的前 72 字节（18 个 P-array word × 每 word 4 字节）：因此当用户口令超过 72 字节时，任意「前 72 字节相同、后缀不同」的口令都能通过校验——攻击者只需知道目标口令的前 72 字节即可登录（CVE-2025-22228）。

## 原理

- **BCrypt 结构**：哈希串形如 `$2a$10$<22 字符 salt><31 字符 hash>`，salt 内嵌于哈希串，故相同口令不同次加密结果不同；口令参与 Blowfish 派生。
- **调用链**：`matches()` → `BCrypt.checkpw(rawPassword.toString(), encodedPassword)` → `hashpwforcheck` → `hashpw(passwordb, salt)` → `crypt_raw` → `ekskey(salt, password, ...)`。
- **截断发生在密钥调度**：`ekskey` 遍历 18 个 P-array word，每轮调用 `streamtowords(key, koffp, signp)` 从 key 顺序取 4 字节（`off = (off+1) % data.length`，不足 72 字节时循环取模复用），18×4=72 字节后不再读取口令。动态调试可见长口令时 `plen = 18`（`i` 走到 17 即最后一轮）、`koffp` 偏移 68——第 72 字节之后的内容完全不参与计算，`matches()` 对超过 72 字节的输入也不做长度拒绝，结果是静默截断。
- **为什么能绕过**：`equalsNoEarlyReturn(hashed, hashpwforcheck(passwordb, hashed))` 用截断后的 key 重算并比较；同一 salt 下，只要前 72 字节相同，重算结果与存储哈希一致，`matches` 返回 true。
- **边界**：对 minor ≥ 'a' 的版本（2a/2b），`hashpw` 会先给口令追加一个 0 字节再计算，因此实际比较按「前 72 字节」截断；这是 BCrypt 的算法属性，漏洞在于编码器没有在上层强制最大长度（官方修复即是在 `hashpw` 开头 `passwordb.length > 72` 抛 `IllegalArgumentException`）。

## 触发条件

- 应用使用 `org.springframework.security:spring-security-crypto` 的 `BCryptPasswordEncoder`（版本 <6.4.4），且登录/注册链路允许或已存在 >72 字节的口令（未做最长长度校验）。
- 攻击者已知目标账户口令的前 72 字节（例如同一长口令在其他站点泄露、或口令由可预测的长前缀构成）。
- 数据库中的哈希从未用修复版本重新 encode（修复后的 encode 会拒绝长口令，但旧哈希仍按旧语义比较）。

## 利用步骤

1. 确认目标使用 Spring Security BCrypt（登录响应/依赖指纹/错误信息），并试探是否接受超长口令（注册或改密接口传 >72 字节）。
2. 构造口令：以已知的 72 字节前缀开头，后缀任意（如 `已知前缀 + "111111"`）。
3. 向登录接口提交该口令；`matches()` 用前 72 字节重算并比较，返回 true，认证通过。
4. 若目标允许自助注册，可用超长口令注册后验证「同 72 字节前缀、不同后缀」的两个口令均能登录，确认截断。

## PoC

```java
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

class PasswordUtils {
    private static final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();
    public static String encode(String raw) { return encoder.encode(raw); }
    public static boolean matches(String raw, String encoded) { return encoder.matches(raw, encoded); }
}

// 演示：长口令 encode；另一条「前 72 字节相同 + 不同后缀」的口令 matches 返回 true
String rawPassword = "aabaab" + "a".repeat(60) + "b" + "a".repeat(23);   // >72 字节
String encodedPassword = PasswordUtils.encode(rawPassword);
String samePrefix = rawPassword.substring(0, 72) + "111111";            // 前 72 字节一致、后缀不同
System.out.println(PasswordUtils.matches(samePrefix, encodedPassword));  // true
```

```java
// 官方修复（spring-security-crypto >= 6.4.4，BCrypt.hashpw 开头）
if (passwordb.length > 72) {
    throw new IllegalArgumentException("password cannot be more than 72 bytes");
}
```

## 变体与关联

- **同源截断类**：[[crypto-hash-md5-digest-strcmp-nullbyte-truncation]]（二进制摘要 strcmp 遇空字节截断）——都是「比较只覆盖前缀」的语义差。
- **BCrypt 长度限制是算法属性**：即使修复版也只是改为显式拒绝 >72 字节；用 BCrypt 存口令的系统应主动限制口令最长 72 字节，或采用 Argon2/PBKDF2/scrypt，或先 SHA-256 预哈希再 BCrypt（注意预哈希需处理空字节与编码细节）。
- **版本线索**：spring-security-crypto 5.8.0 可复现；官方通告修复于 6.4.4（文章标记影响版本 <6.4.4）。

## 检测与防御

- **修复**：升级 spring-security-crypto 至 6.4.4+（超长直接抛异常）；或业务层在注册/登录入口限制口令长度 ≤72 字节（UTF-8 编码后字节数）。
- **存量处理**：登录时若发现用户口令 >72 字节，强制改密/重置。
- **检测信号**：登录/改密请求体出现 >72 字节口令；审计中检索 `BCryptPasswordEncoder` 且无长度校验的认证链路；对「同前缀不同后缀连续登录成功」的异常行为告警。
- **设计建议**：口令哈希选型时明确算法输入长度上限，避免静默截断型语义。
