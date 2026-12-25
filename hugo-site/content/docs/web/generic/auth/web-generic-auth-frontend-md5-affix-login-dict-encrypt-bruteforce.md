---
id: web-generic-auth-frontend-md5-affix-login-dict-encrypt-bruteforce
title: 登录口令前端 MD5 加固定前后缀：断点跟栈逆出常量，Python 批量加密字典后 Intruder 爆破
type: scenario
domain: web
path: web/generic/auth
technique: frontend-md5-prefix-suffix-login-encrypt-dict-bruteforce
tags:
- web
- auth
- login
- bruteforce
- javascript
- reverse
- md5
- devtools
- burp
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1122
  verified_at: '2026-12-13T05:36:46+08:00'
  notes: 已对照原文全文及11张图片核对；公式 C=MD5(2+M+12345678)+123456782 经 hashlib 复算与图10密文逐条一致，ps/pid/calg 常量与 ee() 分支、断点跟栈定位 a41.js 均与原文一致，无目标IP账号与比赛名
url: /docs/web/generic/auth/web-generic-auth-frontend-md5-affix-login-dict-encrypt-bruteforce/
draft: false
kb_aliases:
- 前端密码加密爆破
- MD5 固定加盐登录逆向
- 断点调用栈定位加密函数
- 加密字典批量生成
- 登录框 JS 逆向复算
---

## 一句话结论

登录请求中的口令字段形如「32 位 hex + 固定尾巴」且 MD5 反查网站查不到时，多半是"明文加固定前后缀再 MD5、最后拼接常量"的前端加密：在 DevTools 里对候选函数下断点、借调用栈/发起者（Initiator）找到真正的加密 JS，读出硬编码常量与拼接顺序（本例 `C = MD5("2"+M+"12345678") + "12345678" + "2"`），用 Python 的 hashlib 复刻并批量加密口令字典，再交给 Burp Intruder 提交密文即可完成登录口令爆破，按响应长度/内容差异筛出成功口令。

## 原理

- **前端加密不增加口令熵**：算法与常量必然随 JS 下发给浏览器，服务端要能验证就必须拿到同样的算法；因此任何能读到 JS 的人都能离线生成合法密文。它只能挡住"直接改包提交明文"的低成本尝试，挡不住复刻加密后的字典爆破。
- **"加盐 MD5"不是新算法**：本例加密函数为 `tmpchar = pid + upass + calg; upass = calcMD5(tmpchar) + calg + pid`，其中 `pid="2"`、`calg="12345678"` 硬编码在 JS 顶部，所以密文 = `MD5("2"+明文+"12345678")` 的 32 位 hex 再拼 `"12345678"+"2"`（即请求里看到的固定尾巴 `123456782`）。MD5 反查查不到，是因为明文被加了固定前后缀，而不是哈希本身被加强。
- **分支常量决定静态唯一解**：`ps=1` 是常量，`if(ps==0){...}` 分支永不执行，只读 JS 就能确定只有 else 分支，无需动态覆盖。
- **定位加密函数的难点**：全局搜索 `password` 首先命中的可能是 DOM 取值辅助函数（如 `password: R('password')`），并非加密点；正确做法是在候选函数下断点后继续执行，观察 Call Stack 新增的帧/Network 面板的 Initiator，真正的加密往往在另一个（可能按需加载的）JS 文件里。进入加密函数后再下断点，趁函数执行完、局部变量销毁前读出 `tmpchar`、`pid`、`calg` 等中间量。

## 触发条件

- 登录接口的口令字段不是明文，形如 32/40 位 hex 后跟固定字符串，或整体长度与 MD5/SHA1 输出高度接近；到 MD5 反查站查不到。
- 页面加载多个 JS，或加密逻辑位于登录按钮事件处理链上的另一个脚本文件中。
- 无验证码、或有验证码/风控但可绕过；服务端未对账号做严格锁定（本例直接字典爆破成功）。

## 利用步骤

1. Burp 抓登录请求，记录口令字段结构（hex 长度、固定前后缀），先尝试 MD5 反查；失败则转 JS 逆向。
2. DevTools 打开 Sources，全局搜索 `password`/`upass`/`md5` 等关键字，找到候选函数并下断点；点击登录复现提交。
3. 断点命中后看 Call Stack 与 Network Initiator：逐步继续执行，注意新出现的 JS 文件帧，定位真正执行加密的函数（如登录处理函数 `ee()`）。
4. 在加密函数内下断点再次提交，查看 Scope/Local 与 Watch，读出硬编码常量（`pid`、`calg`、分支常量 `ps`）及字符串拼接顺序——这些变量在函数结束后即丢失，必须当场记录。
5. 下载对应 JS 静态核对：确认哈希实现是否标准 MD5（有的页面自带 `coreMD5/safe_add` 实现，输出仍等于标准 MD5），确认分支唯一性。
6. 按公式在 Python 中复刻加密（或用 PyExecJS/jsEncrypter 直接调原 JS），读取明文字典批量生成密文字典。
7. Burp Intruder 选中登录请求，口令字段设为 payload 载入密文字典，控制线程与延迟；按响应长度、状态码、返回文案差异筛选成功口令。

## PoC

```python
import hashlib

PID = "2"           # 从 JS 常量读出
CALG = "12345678"   # 从 JS 常量读出

def encrypt(pwd: str) -> str:
    return hashlib.md5((PID + pwd + CALG).encode()).hexdigest() + CALG + PID

# 批量把明文口令字典转成密文字典，供 Burp Intruder 使用
with open("dic.txt", encoding="utf-8") as f, open("encrypted.txt", "w", encoding="utf-8") as out:
    for line in f:
        p = line.strip()
        if p:
            out.write(encrypt(p) + "\n")

print(encrypt("admin"))  # 32 位 hex + 12345678 + 2
```

随后在 Intruder 的 payload 列表选择 `encrypted.txt`；若页面用自定义 JS 哈希实现，先对比一组 `encrypt("admin")` 与浏览器 `calcMD5("2admin12345678")` 的输出是否一致，一致即说明是标准 MD5。

## 变体与关联

- **哈希实现变形**：页面自带 `coreMD5`、`safe_add`、`rol` 等实现通常是标准 MD5 的 JS 版，可用 hashlib 复算；若输出对不上，先检查大小写、是否额外拼接、是否再做一次 Base64。
- **动态挑战盐**：口令哈希里混入服务端按会话下发的验证码（如 `hex_md5(captcha + hex_md5(password))`）时无法离线复算，需要 jsRPC/Sekiro 调页面函数逐条取密文，见 [[web-generic-auth-captcha-double-md5-jsrpc-yakit-login-bruteforce]]。
- **不想读算法时**：用 pyppeteer 驱动真实浏览器逐条提交、mitmproxy 截获密文，生成密文字典，见 [[web-generic-auth-frontend-js-encrypt-dict-collector-bruteforce]]。
- **更强的前端加密**：RSA/3DES/AES 登录加密的复刻分别见 [[code-analysis-reverse-obfuscation-rsa-login-password-encrypt-reproduce]] 与 [[web-generic-auth-bastion-frontend-3des-login-forgery]]。
- **边界**：存在验证码、账号锁定或 WAF 频控时，需先解决验证码/控制速率；前端加密与 TLS 无关，抓包仍可看到密文与固定盐结构，这也是定位算法的重要线索。

## 检测与防御

- **检测**：登录接口收到结构固定（如 32 位 hex + 固定后缀）的密文字段并高频重复提交；同一或大量不同账号连续认证失败；单一 IP/设备指纹对登录接口的请求速率异常。
- **防御**：前端加密不能替代 TLS 与服务端防护；必须实施服务端限速、账号锁定、验证码与风控；不要使用"固定盐 MD5"这类可离线批量预计算的方案，口令存储用慢哈希，传输用标准协议；对登录接口做统一的行为审计与告警。
