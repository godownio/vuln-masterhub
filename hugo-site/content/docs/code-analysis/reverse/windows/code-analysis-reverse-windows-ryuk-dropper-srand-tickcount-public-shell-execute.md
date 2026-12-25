---
id: code-analysis-reverse-windows-ryuk-dropper-srand-tickcount-public-shell-execute
title: Ryuk Dropper：srand(GetTickCount) 生成 5 字母随机文件名，按系统版本落地 \Documents and Settings\Default User\ 或 \Users\Public\（失败回退自身目录+大写 V），Wow64 判定释放 32/64 位载荷后 ShellExecuteW 启动
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: ryuk-dropper-srand-tickcount-random-name-public-drop-wow64-shell-execute
tags:
- windows
- ransomware
- malware-analysis
- reverse-engineering
- dropper
- srand
- gettickcount
- wow64
- shellexecute
- ryuk
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1441
  verified_at: '2026-12-20T21:44:21+08:00'
  notes: 已对照原文全文核对（原文对 Dropper 为文字描述、无对应反编译截图）：内含 32/64 位模块、srand+GetTickCount 生成 5 字母随机文件名、Windows XP/2000 写 \Documents and Settings\Default User\ 其余写 \Users\Public\、写失败回退自身目录且文件名为原文件名+大写 V、Wow64 判定写 32/64 位载荷、ShellExecuteW 启动后中止、带参数启动时把参数当路径 DeleteFileW 删除，均与原文一致；PoC 为按文字整理的逻辑伪码（原文无 PoC）。匿名化：原文作者/机构名、勒索信真实邮箱与钱包地址均未入卡。未验证点：未取样本动态运行，'pe 资源/附加数据' 载荷携带形式为推断表述。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-ryuk-dropper-srand-tickcount-public-shell-execute/
draft: false
kb_aliases:
- Ryuk Dropper
- 5 字母随机文件名
- srand GetTickCount 文件名
- Users\Public 落地
- Default User 目录投放
- Wow64 释放 32/64 位载荷
- ShellExecuteW 启动载荷
---

## 一句话结论

Ryuk 的 Dropper 内含 32 位与 64 位两份勒索模块：运行时用 `srand` + `GetTickCount` 做种子生成一个 5 个字母的随机文件名，在 Windows XP/2000 上写入 `\Documents and Settings\Default User\`，其余系统写入 `\Users\Public\`；若写入失败则回退到自身目录、文件名为"原文件名 + 大写 V"；随后检测自身是否运行在 Wow64 下（选定 32/64 位载荷），最后 `ShellExecuteW` 执行写出的勒索 payload 并中止自身。

## 原理

- **载荷携带**：Dropper 体内同时含 32 位与 64 位勒索模块（pe 资源/附加数据等），按目标系统选择写出哪一份。
- **随机文件名**：`srand(GetTickCount())` 播种后生成 5 个字母的随机名——避免固定文件名被杀软/规则命中，同时避免与已有文件冲突。
- **落地目录选择**：
  - Windows XP / 2000：`\Documents and Settings\Default User\`；
  - 其他 Windows 版本：`\Users\Public\`（公共目录，普通用户可写）。
- **失败回退**：目标目录写入失败时，Dropper 尝试写到自己所在目录，文件名取"原文件名 + 大写字母 V"。
- **位数选择**：文件写好后检查进程是否运行在 Wow64 下（32 位进程跑在 64 位系统上的兼容层），据此写出对应位数的 payload（32 位或 64 位）。
- **启动**：`ShellExecuteW` 打开刚写出的 payload 后 Dropper 自身退出（后续载荷还会处理"参数即路径"的自删除逻辑——载荷启动后若带参数会把该参数当路径 `DeleteFileW` 删除）。
- **分析意义**：随机文件名 + Public 目录 + ShellExecuteW 组合是典型的"投递器"模式；在 `\Users\Public\` 出现 5 字母随机名可执行文件、进程链 dropper→Public\<random>.exe 是明确检测点。

## 触发条件

- 运行环境为 Windows（XP/2000 或更高版本）；写入 `\Users\Public\` 无需管理员，但后续勒索核心写 Windows 目录需要管理员。
- 分析前提：拿到 Dropper 样本，IDA 中查看 srand/GetTickCount、GetModuleFileNameW（或类似）、IsWow64Process、ShellExecuteW 调用。

## 利用步骤

1. 反编译 Dropper，查看开头 `srand(GetTickCount())` 与基于 rand 的 5 字母文件名生成循环（检查字母表与长度 5）。
2. 定位写文件 API（CreateFileW/WriteFile 或类似）：确认目录分支——判断系统版本（`GetVersionEx`/`RtlGetVersion` 或 `\Documents and Settings\Default User\` 是否存在）来选 `Default User` 或 `Public`。
3. 确认失败回退分支：取自身路径（GetModuleFileNameW），拼"原文件名 + `V`"写到自身目录。
4. 定位 `IsWow64Process` 调用，确认其后两分支分别释放 32/64 位 payload。
5. 定位 `ShellExecuteW`（或 CreateProcess）调用并确认执行刚释放的文件后退出。
6. 动态验证（隔离环境）：运行后观察 `\Users\Public\` 新生 5 字母可执行文件与进程链。

## PoC

原文对本 Dropper 的描述要点（无可执行 PoC，以下为逻辑伪码）：

```c
srand(GetTickCount());
char name[6];
for (i = 0; i < 5; i++) name[i] = 'a' + rand() % 26;   // 5 个字母随机名
name[5] = 0;

// 目录：XP/2000 -> "\Documents and Settings\Default User\"，其他 -> "\Users\Public\"
// 失败 -> 写自身目录，文件名为 原文件名 + 'V'

BOOL isWow64 = FALSE;
IsWow64Process(GetCurrentProcess(), &isWow64);
// 依据 isWow64 / 系统位数 选择写出并执行 32 位或 64 位勒索模块

ShellExecuteW(NULL, L"open", dropped_path, NULL, NULL, SW_SHOWNORMAL);
// 退出自身；后续载荷启动时若带参数则 DeleteFileW(参数)
```

## 变体与关联

- 同文其他场景：[[code-analysis-reverse-windows-ryuk-three-tier-embedded-victim-rsa-key-aes]]、[[code-analysis-reverse-windows-ryuk-taskkill-vssadmin-batch-hkcu-run-svchos]]、[[code-analysis-reverse-windows-ryuk-self-image-remote-thread-injection-fixed-base]]。
- 相关卡：[[code-analysis-reverse-windows-dropper-self-append-trailer-length-selfcopy-system]]（自追加式 dropper，同为投递器）、[[code-analysis-reverse-windows-native-resource-xor-dotnet-ransomware-loader]]。
- 边界：原文未给出样本哈希与 Dropper 的完整反编译；本文依据原文文字描述。

## 检测与防御

- **检测**：监控 `\Users\Public\` 与 `\Documents and Settings\Default User\` 下新出现的随机名可执行文件；进程链中 dropper 立即退出并由 Public 目录新进程接管（`ShellExecuteW`/`CreateProcess` 父子关系）；`srand(GetTickCount)` 在样本中的静态特征可做 YARA。
- **防御**：对 `\Users\Public\` 的执行做受控文件夹/应用白名单限制；限制普通用户在该目录运行程序的权限；EDR 对随机名落地 + 启动的行为打分。
