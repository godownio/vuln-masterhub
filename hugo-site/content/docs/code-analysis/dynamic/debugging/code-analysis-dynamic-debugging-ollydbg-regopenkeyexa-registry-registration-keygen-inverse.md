---
id: code-analysis-dynamic-debugging-ollydbg-regopenkeyexa-registry-registration-keygen-inverse
title: OllyDbg 逆转注册表型注册验证：RegOpenKeyExA 断点定位注册表键，找出 f1(申请号)=f2(注册码) 两条加密对比函数并用逆函数写注册机
type: scenario
domain: code-analysis
path: code-analysis/dynamic/debugging
technique: ollydbg-regopenkeyexa-registry-key-registration-keygen-inverse
tags:
- reverse
- ollydbg
- keygen
- registry
- registration
- windows
- dynamic-analysis
- crackme
- regopenkeyexa
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1474
  verified_at: '2026-12-21T15:11:27+08:00'
  notes: 已对照原文与图19-24核对：PEiD 显示无壳 VC++6.0；OllyDbg 下 bp RegOpenKeyExA 第6次断下定位注册表键（卡内以 Software/<vendor>/<app> 匿名占位），图22 显示 user=24578843（申请号）、password=123456789（测试注册码）；f1(申请号)=BqwITTcm8kG5lcEk、f2(123456789)=l6345q789，逐字节比较后置成功标志，爆破点 MOV DL,1 与原文一致；逆函数（字符映射、加减偏移、末尾追加 6666）与工具输出 8gvETBcm8k8NBOqO6666（图24）一致；图19 软件名已匿名化为某字典生成器。原文未给版本，affected_versions 未设；dedup 仅自匹配，相关 OllyDbg 注册机卡入口与机制不同。未验证点：未复现注册机。
url: /docs/code-analysis/dynamic/debugging/code-analysis-dynamic-debugging-ollydbg-regopenkeyexa-registry-registration-keygen-inverse/
draft: false
kb_aliases:
- OllyDbg 注册表验证 注册机
- RegOpenKeyExA 断点 定位注册表
- 申请号 注册码 加密对比
- 逆函数 写注册机
- 注册表 Software 键 注册信息
- 注册验证 爆破 MOV DL,1
---

## 一句话结论

对一个"申请号 + 注册码"型授权的 VC++ 程序：PEiD 确认无壳后，在 OllyDbg 对 `RegOpenKeyExA` 下断，从第 6 次断下的堆栈 `lpSubKey` 找到程序保存注册信息的注册表键（regedit 可见 `user=申请号`、`password=注册码`）；继续跟踪定位到两段固定加密变换 `f1(申请号)` 与 `f2(注册码)` 做字符串相等比较，因为 `f2` 可逆，直接写它的逆函数把 `f1(申请号)` 的密文反推成注册码即可写出注册机（更省事的是把比较后置成功标志的 `MOV DL,1` 改掉爆破）。

## 原理

- **外壳/语言判定**：PEiD 显示 `.text`、连接器 `Microsoft Visual C++ 6.0`、Win32 GUI、无壳 → 可动态调试、定位函数。
- **定位注册逻辑**：程序把"用户名/注册码"写到 `HKEY_CURRENT_USER\Software\<vendor>\<app>`。OllyDbg 里 `bp RegOpenKeyExA` 后 F9 运行，在第 6 次断在 `advapi32.RegOpenKeyExA` 时看右侧堆栈的 `lpSubKey`（原文即定位到该软件自己的键），regedit 确认键下存在 `user=24578843`（申请号）、`password=123456789`（原文测试用的注册码）。
- **找到两条加密函数**（原文地址与结果）：
  - 程序读取硬盘卷信息（`GetVolumeInformationA("c:\\")` 等）经 `sprintf("%x")` 生成"申请号"（原文 24578843）；
  - `f1(申请号)` → 密文 `BqwITTcm8kG5lcEk`；
  - `f2(注册码)` → 密文：输入 `123456789` 变成 `l6345q789`；
  - 随后逐字节 `CMP DL,CL` 比较两密文，相等则把 `DWORD PTR DS:[EBX+90]` 置 1（成功标志）。
- **为什么能写注册机**：校验不是单向哈希/签名，而是"两边各做一次固定变换再比字符串"。所以从申请号算 `f1` 密文，再求 `f2` 的逆函数作用于该密文即得注册码。原文写了逆函数（字符映射 + 加减偏移 + 末尾追加 `6666`，为半成品）并把 `f1(24578843)=BqwITTcm8kG5lcEk` 代入"解密"得到注册码（原文工具输出 `8gvETBcm8k8NBOqO6666`）。
- **爆破替代**：把比较后置成功标志的指令改为 `MOV DL,1`（无条件成功），省去写逆函数。

## 触发条件

- Windows 原生 exe，注册校验走注册表存储（`RegOpenKeyExA`/`RegQueryValueExA` 读写），未加壳、无强反调试。
- 注册校验是"可逆变换后相等比较"，而不是不可逆哈希或 RSA 签名。
- 可用 OllyDbg/WinDbg 加载或附加目标。

## 利用步骤

1. PEiD 查壳/编译器；无壳则 OllyDbg 加载。
2. 命令行 `bp RegOpenKeyExA`；F9 多次运行直到断在 `advapi32` 的导出里，看堆栈 `lpSubKey` 得到注册表键路径；regedit 查看键值（user 申请号 / password 注册码）。
3. 取消 API 断点（Alt+F9 回应用领空）继续单步，定位"生成申请号 / 读取申请号"的调用及两处加密调用：一处吃申请号输出密文 A，一处吃注册码输出密文 B。
4. 在比较点确认逻辑 `f1(申请号) == f2(注册码)`（逐字节比较）。
5. 逆向 `f2` 写逆函数（或"解密"工具）：输入 `f1(申请号)` 的密文 → 输出注册码；回程序验证注册成功。
6. 或直接改比较结果（`MOV DL,1`）爆破跳过校验。

## PoC

```text
PEiD: .text / Microsoft Visual C++ 6.0 / Win32 GUI / 无壳
OllyDbg: bp RegOpenKeyExA → 第 6 次断下，堆栈 lpSubKey = Software\<vendor>\<app>
regedit: HKCU\Software\<vendor>\<app> → user=24578843  password=123456789(测试)
申请号 24578843 → f1 → BqwITTcm8kG5lcEk
注册码 123456789 → f2 → l6345q789
比较：CMP DL,CL 逐字节；相等 → MOV DWORD PTR DS:[EBX+90],EDX(成功)
写逆函数 f2^-1：f2^-1(BqwITTcm8kG5lcEk) → 8gvETBcm8k8NBOqO6666（原文工具输出，注册码）
爆破：把比较后的 MOV DL,1 / 等价置位指令打补丁
```

（原文的逆函数为半成品，仅给出字符映射与常数偏移、末尾追加 `6666` 等思路，未贴出可直接运行的完整 keygen。）

## 变体与关联

- 同类 OllyDbg 注册机定位手法：[[code-analysis-dynamic-debugging-ollydbg-memory-breakpoint-registration-keygen]]（内存断点 + GetDlgItemTextA）、[[code-analysis-dynamic-debugging-messagebreakpoint-code-section-memorybreakpoint-keygen]]（消息断点 + 代码段内存访问断点）。
- 变体：仅改注册表值（若只校验键存在）；爆破成功标志；逆函数自动求解。
- 边界：`f2` 不可逆（哈希/签名）时"密文反推注册码"不成立；有壳、反调试、网络验证或机器码绑定服务端时需另作处理。

## 检测与防御

- 开发：注册校验用非对称签名（私钥签发、公钥验证）或服务端验证，避免"可逆变换 + 明文比较"。
- 加固：加壳/反调试/完整性校验；注册表写入加校验。
- 取证：调试器附加痕迹、对 `Software\<vendor>\<app>` 的异常写入。
