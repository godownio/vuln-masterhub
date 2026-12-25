---
id: code-analysis-reverse-windows-bettercallsaul-ransomware-aes-rsa-filename-registry-config
title: better_call_saul 勒索加密方案：时间/线程ID/clock 种子生成 AES-256 密钥、RSA 封装、AES 加密文件名 + 配置标识、注册表存公钥与 ID、csrss.exe 启动项持久化
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: bettercallsaul-ransomware-aes-rsa-filename-registry-config
tags:
- windows
- ransomware
- aes
- rsa
- file-encryption
- filename-encryption
- registry
- persistence
- malware-analysis
- upx
cve: []
severity: critical
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1534
  verified_at: '2026-12-22T14:33:56+08:00'
  notes: 已对照原文全文与截图核对：srand 种子、Initial_aes 256、文件名三段式、前 0x180 RSA 封装、注册表 Configuration 各值、csrss.exe 持久化与 README1-8 勒索信均一致；联系邮箱已匿名化，家族名保留；dedup 排除自身后无 duplicate。未复现样本。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-bettercallsaul-ransomware-aes-rsa-filename-registry-config/
draft: false
kb_aliases:
- better_call_saul
- .better_call_saul 勒索
- bettercallsaul ransomware
- AES-256 文件名加密勒索
- HKLM\SOFTWARE\System32\Configuration
- FAB037B7F0B595FFE1AF
- README1.txt-README8.txt 勒索信
- csrss.exe 启动项持久化
---

## 一句话结论

better_call_saul 勒索主体（UPX 脱壳后）用 `_time64`/`GetCurrentThreadId`/`clock` 三者之和作 `srand` 种子生成随机 AES-256 密钥，用该密钥同时加密文件内容与文件名：加密后文件名 = base64(AES-256(原文件名)) + `.` + 注册表配置标识（如 `FAB037B7F0B595FFE1AF`）+ `.better_call_saul`；加密后文件结构 = RSA 公钥加密的 AES 密钥（前 0x180 字节）+ AES 加密内容 + 原文件前 0x180 字节 + 文件时间信息；配置（RSA 公钥 PEM、配置标识、mode/state/Version）存放在注册表 `HKLM\SOFTWARE\System32\Configuration`；样本自拷贝到 `All Users\Application Data\Windows\csrss.exe` 并加入启动项，跳过 `desktop.ini|boot.ini|BOOT.INI`，在桌面释放 README1–8.txt 勒索信并显示红色警告文本。

## 原理

- **密钥生成**：`cur_time = _time64(0); thread_id = GetCurrentThreadId(); clock_time = clock(); srand(cur_time + thread_id + clock_time);`，之后用 rand 生成随机 AES 密钥，`Initial_aes(v178, 256, &v74)` 初始化为 AES-256；此密钥用于加密文件内容与文件名。
- **加密后文件名（三部分）**：① 以生成的随机时间作为初始化 key，用 AES-256 加密原文件名后 base64 编码；② 从配置（注册表）读取的标识，如 `FAB037B7F0B595FFE1AF`；③ 固定字符串 `.better_call_saul`。原文示例：`EAVncBsfZQ3MAGdWjbVe-R23ErWNDAn4Zodxpvwyd0o=.FAB037B7F0B595FFE1AF.better_call_saul`。
- **加密后文件内容布局**：前 0x180 字节为用 RSA 公钥加密后的 AES 密钥（`RSA_Aes_key` 调用）；随后是 AES 加密过的文件内容；再后面是原文件的前 0x180 字节；最后是文件时间信息。写入顺序：先读原文件前 0x180 字节 → 写入加密后的 AES 密钥 → 定位文件尾写入原文件前 0x180 字节（保存原始头部）→ 循环读取原文件内容、等待加密线程完成后写回 → `MoveFileW` 重命名为加密文件名。
- **注册表配置**：`HKLM\SOFTWARE\System32\Configuration` 下：`1` = `FAB037B7F0B595FFE1AF`（文件名第二部分的配置标识）、`pk` = `-----BEGIN PUBLIC KEY-----...`（RSA 公钥 PEM）、`mode` = 415、`state` = 4、`Version` = 7.2.0.3。加密文件名的配置标识与 RSA 封装 AES 密钥都依赖该配置（原文未说明配置是样本首次运行写入还是预置）。
- **持久化**：将自身拷贝到 `C:\Documents and Settings\All Users\Application Data\Windows\csrss.exe`（即 %application data% 目录下 csrss.exe），`SetFileAttributesW` 设为 NORMAL，并调用 `add_autorun_reg` 加入启动项（原文未给出具体注册表键名）。
- **加密范围与排除**：遍历大量指定扩展名（原文截图列出数百个：文档、压缩包、图片、数据库、开发/设计文件等）；为避免感染后系统无法重启，不加密 `desktop.ini|boot.ini|BOOT.INI` 等文件。
- **勒索信与桌面**：桌面生成 README1.txt–README8.txt；README6.txt 含受害者代码（示例 `12405746E96D3B3BF3DD|4313|10`）与联系邮箱（原文示例为公共邮箱）；桌面显示红色俄/英双语「所有重要文件已被加密，详情见 README.txt」警告文本。
- **多线程**：`WaitForSingleObject`/`SetEvent` 与 `WriteEncryptContent`/`MyReadFile` 构成循环，分块加密文件内容。
- **家族指纹**：样本内嵌一段针对某杀毒厂商分析人员的英文恐吓文本（威胁公开其「非法入侵服务器」的信息）。

## 触发条件

- Windows 主机，样本以当前用户/管理员权限运行，可读写磁盘文件与注册表。
- 注册表 `HKLM\SOFTWARE\System32\Configuration` 中存在 `pk`（RSA 公钥 PEM）与 `1`（配置标识）等配置（原文未说明写入时机）。
- 文件扩展名命中加密列表且不在排除列表（desktop.ini / boot.ini 等）。
- 分析侧：取得 UPX 脱壳后的勒索主体样本。

## 利用步骤

1. UPX 脱壳：对内存 dump 的 PE 执行 `upx -d`（1901536 → 843744），得到勒索主体。
2. 定位密钥生成：`_time64` / `GetCurrentThreadId` / `clock` → `srand` → `Initial_aes(..., 256, ...)`。
3. 定位文件名生成：读取注册表配置（`1`、`pk`）→ AES 加密文件名 → base64 → 拼接配置标识与 `.better_call_saul`；`MoveFileW` 重命名。
4. 定位文件加密：读前 0x180 字节 → RSA 封装 AES 密钥写入头部 → 写回密文 → 原头部写尾 → 文件时间；分块循环（`WaitForSingleObject`/`SetEvent` + `WriteEncryptContent`/`MyReadFile`）。
5. 定位持久化与勒索信：%application data% 下 csrss.exe + 启动项；README1–8.txt；桌面红字。
6. 评估解密：AES 密钥被样本内嵌 RSA 公钥（注册表 `pk`）加密，无私钥无法还原（需向攻击者索取或由执法获取私钥）。

## PoC

无 PoC（样本分析类）。最小化结构示意：

```text
srand(_time64(0) + GetCurrentThreadId() + clock());
aes_key = rand-derived 32 bytes; Initial_aes(ctx, 256, ...)

新文件名 = base64(AES256_enc(aes_key, 原文件名)) + "." + 配置标识 + ".better_call_saul"
  例: EAVncBsfZQ3MAGdWjbVe-R23ErWNDAn4Zodxpvwyd0o=.FAB037B7F0B595FFE1AF.better_call_saul

新文件内容 = RSA_enc(pk, aes_key)          # 前 0x180 字节
           + AES256_enc(aes_key, 原文件内容)
           + 原文件前 0x180 字节
           + 文件时间信息

注册表 HKLM\SOFTWARE\System32\Configuration:
  1       = FAB037B7F0B595FFE1AF
  pk      = -----BEGIN PUBLIC KEY----- MIIBojAN... (RSA 公钥 PEM)
  mode    = 415
  state   = 4
  Version = 7.2.0.3
持久化: All Users\Application Data\Windows\csrss.exe + 启动项 (add_autorun_reg)
排除: desktop.ini | boot.ini | BOOT.INI
```

说明：原文未给出样本哈希，以上为按原文文字与截图还原的要素，未在本机复现。

## 变体与关联

- 前置：投递链 [[code-analysis-reverse-windows-cve-2015-1641-doc-phishing-ole-activex-shellcode-drop-loader]]；加载器 [[code-analysis-reverse-windows-vmsk-loader-rolling-xor-inmemory-pe-thread-entry]]。
- 同类勒索加密方案对照：[[code-analysis-reverse-windows-globeimposter3-guid-aes-victim-rsa-keypair-attacker-key-wrap]]、[[code-analysis-reverse-windows-cryptnet-hybrid-encryption-rsa-wrapped-aes-key-iv]]、[[code-analysis-reverse-windows-ryuk-three-tier-embedded-victim-rsa-key-aes]]、[[code-analysis-reverse-windows-lockyou-c2-rsa-key-aes-iv-prefix-decrypt]]。
- 家族指纹/应急：[[defense-incident-response-ransomware-family-fingerprint-triage]]。
- 变体：扩展名列表、勒索信文件名（README+数字）与联系邮箱可变；配置标识随配置变化；排除列表可变。

## 检测与防御

- 注册表：`HKLM\SOFTWARE\System32\Configuration` 出现 `pk`（PEM 公钥）、`1`（16 位十六进制标识）、`mode`/`state`/`Version`。
- 文件：`.better_call_saul` 后缀文件（文件名为 base64 串 + `.` + 16 位十六进制 + 后缀）；桌面 README1.txt–README8.txt；`All Users\Application Data\Windows\csrss.exe`。
- 行为：`SetFileAttributesW` 对 csrss.exe 设置属性；启动项新增；大量文件被改写为高熵内容；桌面显示红色警告文本。
- 防御：离线/不可变备份；限制普通用户对 All Users Application Data 目录的写权限；EDR 监控注册表启动项与伪装 csrss.exe 路径；保留勒索信与加密文件供取证；无私钥无法解密（内嵌 RSA 公钥对应的私钥只在攻击者侧）。
