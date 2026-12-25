---
id: web-java-framework-shiro-721-appended-block-oracle
title: Shiro rememberMe 错误统一返回 deleteMe 使 721 oracle 失效时：合法 cookie 后追加 IV+测试块，借反序列化忽略尾随数据重建填充预言
type: scenario
domain: web
path: web/java/framework/shiro
technique: shiro-721-appended-block-padding-oracle
tags:
- java
- shiro
- padding-oracle
- aes-cbc
- rememberme
- deserialization
- rce
cve:
- CVE-2019-12422
severity: critical
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1230
  verified_at: '2026-12-14T07:42:08+08:00'
  notes: 已对照原文全文与图01核对；deleteMe统一响应下追加IV测试块重建oracle的构造与原文一致；RuoYi 1.4.1仅为实战环境非受影响版本；未本地复现
url: /docs/web/java/framework/shiro/web-java-framework-shiro-721-appended-block-oracle/
draft: false
kb_aliases:
- Shiro-721 追加块 oracle
- rememberMe 尾随块填充预言
- deleteMe 统一错误下的 padding oracle
- SHIRO-721 appended block oracle
---

## 一句话结论

当 Shiro 对 rememberMe 解密/反序列化异常统一走 removeFrom（一律回 `rememberMe=deleteMe`），使 SHIRO-721 填充预言失去可直接区分的布尔信号时，可在抓到的合法 rememberMe 之后追加"受控假 IV + 测试块"，利用 Java 反序列化只消费第一个对象、忽略尾随字节的特性——末块填充正确则 doFinal 成功且前段合法对象反序列化成功（正常响应），填充错误则统一 deleteMe——以此重建 oracle，进而恢复任意密文块的中间状态并伪造恶意 rememberMe 触发反序列化 RCE。

## 原理

- Shiro rememberMe 格式为 `base64(IV + C)`：服务端取前 16 字节作 IV，其余作 AES-CBC 密文解密，`doFinal` 校验 PKCS#7 填充后再反序列化。
- 异常路径：填充错误抛 CryptoException，填充正确但明文非合法序列化数据抛 SerializationException。二者异常类型不同，但 Shiro 对 rememberMe 处理中的错误统一 `onRememberedPrincipalFailure → removeFrom`，响应一律带 `rememberMe=deleteMe`，因此"填充对/错 → 响应不同"的常规 oracle 不成立。
- 关键特性：`ObjectInputStream` 是流式读取，`readObject()` 只按格式消费第一个对象所需的字节，之后追加的无关字节不会被校验（Shiro 只调用一次 readObject），不影响反序列化结果。
- 构造：`cookie = base64(IV_valid + C_valid + IV_test + C_test)`。前段是任意一个能正常解密且反序列化成功的合法 rememberMe（登录勾选 rememberMe 获得）；后段 16 字节 IV_test 为受控"假 IV"，C_test 为 16 字节测试密文。CBC 下最后一块明文 `P_test = D(C_test) XOR IV_test`，PKCS#7 只在 doFinal 时对末块校验。
- 判别：爆破 IV_test 末字节——末块填充合法时 doFinal 成功，整体明文（合法对象 + 尾随垃圾）反序列化成功、尾随数据被忽略 → 正常响应；填充非法 → CryptoException → deleteMe。两种响应可区分，oracle 恢复。
- 该 oracle 等价于任意密文块的中间状态恢复器：对自选块 C 发送 `[X][C]`（X 为受控前块），爆破 X 使 C 的末块填充合法，即得 `D(C)`。恢复任意块 `D(C)` 后可按 CBC 倒序链接构造任意明文的密文：`C_{k-1} = D(C_k) XOR P_k`、`IV_new = D(C_1) XOR P_1`，即获得完整加密能力，可伪造解密为恶意序列化 payload 的 rememberMe。
- 权限约束：Shiro 过滤器链中 `authc`（本会话已认证）与 `user`（已认证或已记住）语义不同；rememberMe 身份属于 remembered，只能通过 `user` 规则、不能通过 `authc`。因此文章将"存在配置为 user 权限的接口"列为利用前提。

## 触发条件

- Shiro 使用随机/未知 AES 密钥（文章称 1.2.5 起改为随机密钥，引出 SHIRO-721；原文未给出修复版本）。
- 攻击者能登录并取得一个合法 rememberMe cookie（登录时勾选 rememberMe）。
- 目标存在配置为 `user` 权限（而非仅 `authc`）的接口，rememberMe 身份才能作为登录态通过。
- 解密与反序列化异常响应被统一处理（一律 deleteMe）、直接 oracle 不可用——本卡手法即针对该环境。
- classpath 存在可用 gadget（URLDNS 可用于验证打通）。

## 利用步骤

1. 登录并勾选 rememberMe，取得合法 `rememberMe` cookie；base64 解码确认结构（前 16 字节 IV，其余密文）。
2. 构造测试 cookie：`base64(IV_valid + C_valid + IV_test + C_test)`，IV_test 为待爆破的 16 字节假 IV，C_test 为固定 16 字节测试块。
3. 以"正常响应 vs deleteMe"为布尔信号逐字节爆破 IV_test（先解出末字节使填充为 0x01，再依次固定 `P[k]=0x02..` 解出前面字节），恢复 `D(C_test)`。
4. 对需要构造的每个密文块 C 重复步骤 2-3（把 C 作为追加的测试块、受控前块作为假 IV），恢复 `D(C)`。
5. 生成恶意序列化 payload（ysoserial：URLDNS 验证 / CommonsBeanutils1 执行命令），按 CBC 倒序链接：`C_{k-1} = D(C_k) XOR P_k`、`IV_new = D(C_1) XOR P_1`，且末块明文需满足合法 PKCS#7 填充。
6. 发送 `Cookie: rememberMe=base64(IV_new + C_1...C_m)` 触发反序列化；无回显时用 URLDNS/DNS 外带验证。

## PoC

原文未给出完整脚本（引用外部 padding oracle 脚本）。最小结构示意：

```text
合法 cookie:  base64( IV_valid | C_valid )
测试 cookie:  base64( IV_valid | C_valid | IV_test(16B, 受控) | C_test(16B) )
oracle:       末块填充合法 -> 正常响应（无 deleteMe）
              末块填充非法 -> CryptoException -> Set-Cookie: rememberMe=deleteMe
恢复:         I = D(C_test)，按 PKCS#7 逐字节爆破 IV_test
伪造:         IV_new = I XOR P_malicious（每个重建块同理，倒序链接）
```

实战案例（原文）：若依（RuoYi）CMS 使用 Shiro 1.4.1，`filterChainDefinitionMap.put("/**", "user,kickout,onlineSession,syncOnlineSession")` 使全站为 `user` 权限，登录拿到合法 cookie 后以 URLDNS 验证打通。

## 变体与关联

- 关联：[[web-java-framework-shiro-721-padding-oracle]] 描述直接以响应差异（deleteMe/状态码/长度）为 oracle 的标准路径；本卡针对错误响应被统一为 deleteMe、直接 oracle 失效的环境，触发条件与 oracle 构造不同。
- 关联：[[web-java-framework-shiro-550-hardcoded-key-deserialization]]（密钥硬编码时可跳过 oracle 直接加密）；[[web-java-framework-shiro-rememberme-pcap-memshell-dns-exfil]]（拿到密钥后的内存马/外带）。
- 变体：若响应差异体现在状态码/耗时而非 deleteMe，可直接用该差异作信号；追加块手法仍可叠加用于确认填充正确性。凡是"解密成功且反序列化成功才返回正常响应"的框架，都可借合法对象前缀 + 尾随测试块构造同类 oracle。

## 检测与防御

- 检测：短时间大量 rememberMe 请求，cookie 长度异常（在合法长度上追加 32 字节并反复变化）；响应在正常与 `deleteMe` 间交替；同一来源登录后立即出现大量携带 rememberMe 的匿名请求。
- 防御：升级到修复 SHIRO-721 的 Shiro 版本（1.4.2 起）；为 rememberMe 配置独立强随机密钥并定期轮换；非必要关闭 rememberMe；错误响应统一只能提高成本、不能替代修复；启用反序列化类白名单、移除危险 gadget；对 rememberMe cookie 做长度与频次限制。
