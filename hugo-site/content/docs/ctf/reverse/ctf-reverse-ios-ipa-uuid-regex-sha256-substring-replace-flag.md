---
id: ctf-reverse-ios-ipa-uuid-regex-sha256-substring-replace-flag
title: iOS IPA 逆向：UUID 正则格式校验 + SHA256(格式串字段错位) 的十六进制子串与 replace 链还原各段 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: ios-ipa-uuid-regex-sha256-substring-replace-flag-recovery
tags:
- ios
- reverse
- ipa
- objective-c
- sha256
- regex
- uuid
- flag-recovery
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1155
  verified_at: '2026-12-13T12:43:39+08:00'
  notes: 已对照原文与图56-61核对：UUID 正则、stringWithFormat 实际参数顺序为 f5/f2/f3/f4/f5（first 未参与）、SHA256 后 substringWithRange 加替换链还原各段，均与反编译截图一致；已修正 PoC 末尾验证表述；未复测。
url: /docs/ctf/reverse/ctf-reverse-ios-ipa-uuid-regex-sha256-substring-replace-flag/
draft: false
kb_aliases:
- iOS IPA 逆向
- Objective-C 校验函数
- UUID 正则格式
- SHA256 分段替换
- stringWithFormat 参数错位
---

## 一句话结论

iOS IPA 的 Objective-C 校验函数先用正则 `^PREFIX\{([0-9a-z]{8})-([0-9a-z]{4})-([0-9a-z]{4})-([0-9a-z]{4})-([0-9a-z]{12})\}$` 之类限定 flag 为 UUID 格式，再把若干固定字符串按 `stringWithFormat` 拼成 `{...}` 串做 SHA256，随后从十六进制摘要中按各段长度取子串并做 `a→b、b→c、…` 的字符替换得到每段期望值；逆向时按实际参数顺序复现 SHA256 输入，再照抄子串区间与替换链即可还原 flag。

## 原理

- **符号与入口**：IPA 内的主二进制保留 Objective-C 方法名（如 `-[ViewController first]`、`second`、`firstButtonClicked:`、`secondButtonClicked:`），IDA 打开即可按方法名定位校验逻辑；`firstButtonClicked` 中的 `arc4random_uniform` 等仅用于解锁输入框，不是 flag 校验的关键。
- **格式约束**：`secondButtonClicked` 用 `NSRegularExpression` 匹配 `PREFIX{8-4-4-4-12}`（小写字母与数字）形式的 UUID，说明 flag 是五段、共 32 个十六进制字符加分隔符。
- **SHA256 输入构造的坑**：`stringWithFormat:CFSTR("{%@-%@-%@-%@-%@}")` 的实际实参顺序可能与变量名直觉不同——原文中第一个 `%@` 用的是 `fifth` 的返回值，`first` 的返回值根本没参与；若按方法名想当然拼接会得到错误摘要。必须以反编译中的实参寄存器/变量顺序为准。
- **期望值来源**：把 SHA256 的 64 位十六进制字符串按各段长度取 `substringWithRange`，再链式 `stringByReplacingOccurrencesOfString`（如 `a→b`、`b→c`、`c→d`、`d→e`、`e→f`）得到每段的期望字符串，与用户输入的各段比较。替换与取子串都是确定性的，因此只要复现摘要即可直接算出期望各段。
- **为什么能还原**：flag 的各段不是哈希原像，而是“摘要的子串做字符替换”的结果；摘要又只依赖程序中若干固定方法返回的常量串。把常量串收集齐、按真实参数顺序拼接并哈希，再照抄子串/替换逻辑，flag 就唯一确定。

## 触发条件

- 拿到可分析的 iOS 应用（IPA/越狱设备 dump 的 Mach-O），主二进制未完全剥离 Objective-C 符号或可通过字符串/交叉引用恢复。
- 校验逻辑在客户端完成，flag 各段由本地常量的哈希派生，而非服务端比对。
- 输入格式的正则/长度校验可从反编译中读出。

## 利用步骤

1. 解包 IPA，把主 Mach-O 拖入 IDA，利用 `-[ViewController ...]` 等方法名与字符串（如 “flag格式为”）定位校验入口。
2. 从 `NSRegularExpression` 的模式确认 flag 结构（UUID 五段、各段长度、字符集）。
3. 反编译 `stringWithFormat` 调用，逐实参确认参与拼接的固定返回值及其顺序（注意第一个占位符可能用 `fifth` 而非 `first`），记录 `{}`、`-` 等字面量。
4. 在二进制中读取 `first/second/third/fourth/fifth` 等方法返回的常量串，按真实顺序拼串并做 SHA256，得到十六进制摘要。
5. 反编译后续 `substringWithRange` 与 `stringByReplacingOccurrencesOfString` 链，记录每段的起始索引、长度与替换对；对摘要执行同样的取子串+替换，得到五段期望值。
6. 按 UUID 格式拼接 `Prefix{seg1-seg2-seg3-seg4-seg5}`，在应用/模拟器中验证通过。

## PoC

```python
import hashlib

# 从二进制读出的五个固定返回串，按 stringWithFormat 的实际实参顺序拼装
f1, f2, f3, f4, f5 = "<first>", "<second>", "<third>", "<fourth>", "<fifth>"
s = "{%s-%s-%s-%s-%s}" % (f5, f2, f3, f4, f5)   # 注意第一个占位符用的是 fifth
h = hashlib.sha256(s.encode()).hexdigest()

# 按反编译中的 substringWithRange 与 replace 链还原各段
p1 = h[1:9].replace("a", "b")
p2 = h[9:13].replace("b", "c")
p3 = h[5:9].replace("c", "d")
p4 = h[5:9].replace("d", "e")
p5 = h[5:17].replace("e", "f")

flag = "PREFIX{" + "-".join([p1, p2, p3, p4, p5]) + "}"
print(flag)
```

（索引、替换对与固定串为结构示意，需按目标二进制实际反编译结果填写；原文用该脚本按上述参数顺序复现出 flag，未展示应用内验证截图。）

## 变体与关联

- 变体：摘要算法可换成 MD5/SHA1；子串+替换可能改成大小写变换、ROT、逐字符加减或字节重排，思路同为“复现确定性变换”。
- 变体：若校验用 `CCCrypt`/Keychain，参考 [[ctf-reverse-ios-cccrypt-aes-xor-masked-key-iv]]；若常量串在 Swift 层经过 UTF-8 重编码混淆，参考 [[ctf-reverse-ios-swift-utf8-reencode-obfuscation-chain]]。
- 变体：`stringWithFormat` 参数错位、变量未使用（first 未参与而 fifth 用了两次）是快速排除错误拼接路线的关键信号，遇到摘要对不上先核对实参顺序。
- 边界：若 flag 由服务端校验或哈希带随机盐，本地复现不足以还原。

## 检测与防御

- 客户端校验只是提高逆向成本，不能作为安全边界；关键凭据/flag 的最终判定应在服务端完成。
- 避免把可逆的确定性变换（子串+替换）直接暴露为校验值；如需客户端校验，使用带密钥的 HMAC 且密钥不落客户端。
- 检测：IPA 中出现 UUID 正则与 SHA256 调用、固定常量串拼接、`substringWithRange`+`stringByReplacingOccurrencesOfString` 组合，可作为客户端校验被还原的特征。
