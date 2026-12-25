---
id: code-analysis-reverse-windows-ransomware-wnetopenenum-share-encrypt-drivetype-loop
title: 勒索样本加密范围扩展到网络共享：GetDriveTypeW 返回 2/3/4 的盘符（含 DRIVE_REMOTE 网络盘）递归加密 + WNetOpenEnumW/WNetEnumResourceW 枚举已连接共享（类型 3）并对 lpRemoteName 调用 _CryptFile 加密共享内文件
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: ransomware-wnetenum-share-encrypt-drivetype-loop
tags:
- ransomware
- windows
- reverse
- wnet
- smb-share
- file-encryption
- drivetype
- cryptomix
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1468
  verified_at: '2026-12-21T10:28:38+08:00'
  notes: 已对照原文与全部图片核对：A–Z 盘符 GetDriveTypeW 返回 2/3/4 才调用 _CryptFile(...,1) 与 Sleep 常量（img13）、WNetOpenEnumW(2,...)/WNetEnumResourceW/cCount=1000/BufferSize=32000/GlobalAlloc(0x7D00) 及 *(v7-3)==3 对 lpRemoteName 调 _CryptFile(...,0)（img12）均一致；原文明确该变种不横向攻击其他设备，仅加密已连接共享资源，卡内说明准确。dedup 复核 top related 为同一样本加密方案卡（0.9061）与 CryptNet（0.8959），非同链重复。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-ransomware-wnetopenenum-share-encrypt-drivetype-loop/
draft: false
kb_aliases:
- WNetOpenEnumW 枚举共享 加密
- WNetEnumResourceW 勒索 加密共享
- 勒索软件 加密共享目录
- GetDriveTypeW 2 3 4 盘符遍历
- DRIVE_REMOTE 加密
---

## 一句话结论

`.MOLE66` 变种不只加密本地盘：先按 A–Z 盘符用 `GetDriveTypeW` 筛出 2/3/4（可移动、固定、远程网络盘）后调用 `_CryptFile(L"*.*", "<盘>:\", ..., 1)` 递归加密；再用 `WNetOpenEnumW(2=RESOURCE_CONNECTED, ...)` + `WNetEnumResourceW` 枚举已连接的网络资源，对类型字段为 3 的条目把 `lpRemoteName`（`\\host\share`）拼进缓冲并执行 `_CryptFile(L"*.*", <共享路径>, ..., 0)`——已映射或已连接的共享目录里的文件也会被加密。

## 原理

- **盘符循环**：`for (v9 = 0; v9 < 26; ++v9)` 用 `wsprintfW(&RootPathName, L"%c:", v9 + 65)` 生成 `A:`..`Z:`，`GetDriveTypeW` 返回 `2`（DRIVE_REMOVABLE）、`3`（DRIVE_FIXED）、`4`（DRIVE_REMOTE）才调用 `_CryptFile(L"*.*", &RootPathName, v8, 1)`，每个盘后 `Sleep(0x3E8)`、每次循环 `Sleep(0x64)`。第 4 个参数 `1` 表示递归，且递归时用 `wsprintfW(L"\\\\?\\%s", ...)` 拼 `\\?\` 长路径前缀绕过 MAX_PATH。
- **网络共享枚举**：`WNetOpenEnumW(2u /*RESOURCE_CONNECTED*/, 0 /*RESOURCETYPE_ANY*/, 0, a1, &hEnum)` 打开“已连接网络资源”枚举 → `cCount = 1000`、`BufferSize = 32000`、`GlobalAlloc(0x40, 0x7D00)` → `WNetEnumResourceW(hEnum, &cCount, v9, &BufferSize)` → `WNetCloseEnum(hEnum)`。
- **共享条目筛选与加密**：遍历返回的 NETRESOURCE 数组，`v7 = (LPCWSTR *)((char *)v9 + 20)` 指向 `lpRemoteName` 一侧，`if (*(v7 - 3) == (LPCWSTR)3)`（条目类型字段，对应共享/磁盘类资源）才处理：`lstrcatW(v6, *v7)` 拼出共享路径（如 `\\host\share`）→ `OutputDebugStringW(v6)` → `_CryptFile(L"*.*", v6, (const CHAR *)a3, 0)`（第 4 参 0，不递归/不加长路径前缀）→ `lstrcpyW(v6, &word_409300)` 重置缓冲。
- **为什么能加密共享**：这不是横向传播——原文明确该变种“不具备横向感染能力，不会向局域网的其他设备发起攻击”，只是把**当前主机已连接/已映射**的网络资源（`RESOURCE_CONNECTED` 枚举范围）当作加密目标；共享服务器上攻击者账号有写权限的文件因此被波及。这也解释了文章反复强调的“最新变种会加密用户电脑共享目录文件夹下的文件”。
- **与本地盘的差异**：本地盘走递归参数 1 + `\\?\` 长路径；共享走参数 0；`a4 == 1` 分支才拼 `\\?\` 前缀（原文 `_CryptFile` 内 `if (a4 == 1) wsprintfW(...L"\\\\?\\%s"...) else wsprintfW(...L"%s"...)`）。

## 触发条件

- 样本在 Windows 主机上运行；当前用户对目标共享/映射盘有写权限。
- 主机存在已连接的网络资源（`WNetOpenEnumW(RESOURCE_CONNECTED)` 能枚举到）或映射的 `DRIVE_REMOTE` 盘。
- 共享可访问（SMB 会话/缓存凭据可用）。
- 分析侧：在 `WNetOpenEnumW`/`WNetEnumResourceW` 与 `_CryptFile` 下断，观察共享路径与参数差异。

## 利用步骤

1. 在 `GetDriveTypeW` 返回值比较 2/3/4 处下断，记录 A–Z 盘符循环与 Sleep(0x3E8)/Sleep(0x64)。
2. 在 `WNetOpenEnumW`（参数 2, 0, 0）与 `WNetEnumResourceW`（cCount=1000、BufferSize=32000、缓冲 0x7D00）下断，dump 返回的 NETRESOURCE 数组。
3. 在 `*(v7-3)==3` 判断与 `_CryptFile(L"*.*", v6, ..., 0)` 调用处确认共享路径与参数。
4. 对比本地盘（参数 1，`\\?\` 长路径）与共享（参数 0）分支。
5. 验证共享内文件被改名为 `<32位hex>.MOLE66` 并在该目录生成 `_HELP_INSTRUCTIONS_.TXT`。

## PoC

无 PoC（样本分析类，不提供可执行载荷）。原文反编译片段（最小整理）：

```c
// 1) 盘符遍历：只处理 GetDriveTypeW 返回 2/3/4 的盘
for (v9 = 0; v9 < 26; ++v9) {
    wsprintfW(&RootPathName, L"%c:", (unsigned __int16)(char)(v9 + 65));
    v10 = GetDriveTypeW(&RootPathName);
    if (v10 == 3 || v10 == 2 || v10 == 4) {
        _CryptFile(L"*.*", &RootPathName, v8, 1);
        Sleep(0x3E8u);
    }
    Sleep(0x64u);
}

// 2) 已连接网络资源共享枚举并加密
hEnum = 0;
if (!WNetOpenEnumW(2u, 0, 0, a1, &hEnum)) {
    cCount = 1000; BufferSize = 32000;
    v9 = GlobalAlloc(0x40u, 0x7D00u);
    if (!WNetEnumResourceW(hEnum, &cCount, v9, &BufferSize)) {
        WNetCloseEnum(hEnum);
        v6 = GlobalAlloc(0x40u, 0x400u); v5 = 0;
        if (cCount) {
            v7 = (LPCWSTR *)((char *)v9 + 20);       // lpRemoteName 一侧
            do {
                if (*v7 && *(v7 - 3) == (LPCWSTR)3) {
                    lstrcatW(v6, *v7);               // \\host\share
                    OutputDebugStringW(v6);
                    _CryptFile(L"*.*", v6, (const CHAR *)a3, 0);
                    lstrcpyW(v6, &word_409300);
                }
                ...
            } while (...);
        }
    }
}
```

## 变体与关联

- 关联 [[code-analysis-reverse-windows-cryptomix-mole66-rsa1024-pubkeyfile-guid-rename-mmap]]：同一样本的加密方案、文件改名与跳过规则。
- 关联 [[pentest-lateral-movement-sharedll32-adminshare-ipc-worm-spread]]：同样用 `WNetOpenEnumW`/`WNetEnumResourceW` 枚举网络资源，但那是蠕虫式横向传播（预连 `\\host\IPC$`、CopyFile 投放），本卡只是对已连接共享做加密。
- 关联 [[code-analysis-reverse-windows-globeimposter3-guid-aes-victim-rsa-keypair-attacker-key-wrap]]、[[code-analysis-reverse-windows-snake4444-ransomware-string-decrypt-bat-antiforensics]]：同样按 `GetDriveTypeA/W` 只处理 3/2/4 盘符的勒索样本；本卡补充了 `WNetOpenEnumW/WNetEnumResourceW` 共享枚举加密分支。
- 变体：`WNetOpenEnumW` 第一个参数可换成 `RESOURCE_GLOBALNET` 枚举域内网络资源；也可用 `NetShareEnum`/`net use` 等替代枚举。
- 边界：无已连接共享时 `WNetOpenEnumW`/`WNetEnumResourceW` 返回错误或 cCount 为 0，共享加密不生效；对共享无写权限时 `_CryptFile` 失败。

## 检测与防御

- 检测：进程调用 `WNetOpenEnumW`/`WNetEnumResourceW`（RESOURCE_CONNECTED）后紧跟大量文件改名与 `_HELP_INSTRUCTIONS_.TXT` 写出；共享服务器侧出现突发大量 `.MOLE66` 改名与 SMB 写流量；`OutputDebugStringW` 输出共享路径。
- 防御：共享采用最小写权限/只读挂载、隔离攻击者账号对共享的写权限；SMB 访问审计与文件服务器 EDR 监控批量改名；定期离线备份；对映射网络盘限制访问。
