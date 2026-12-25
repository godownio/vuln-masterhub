---
id: code-analysis-reverse-windows-crysis-decryptfuncaddress-loadlibrarya-getprocaddress-api-name-table
title: CrySiS 变种 API 名动态解析：内存解密后的 DLL\0API\0… 串表经 LoadLibraryA + GetProcAddress 逐项填入全局函数指针表 dword_4186B8
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: crysis-decryptfuncaddress-loadlibrarya-getprocaddress-api-table
tags:
- windows
- malware-analysis
- crysis
- api-resolution
- dynamic-api
- loadlibrary
- getprocaddress
- string-decryption
- obfuscation
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1471
  verified_at: '2026-12-21T13:37:09+08:00'
  notes: 已对照原文及图 35/36/37（并对照图 19）核对：DecryptFuncAddress 按 DLL 名与 API 名双重 NUL 串表遍历 LoadLibraryA 加 GetProcAddress 逐项写入 dword_4186B8、OllyDbg 调用点 kernel32.InitializeCriticalSectionAndSpinCount 与 2XU2RV.0040B00C/0040D514 注释，均与原文一致；核对时已修正原理中 API 串表来源：应为 main 用 sub_4019D0(...,1498,&unk_40E080,128) 解密后 GetFuncAddress 解析并 RepStosb 清零，而 sub_401A50 解出的是待加密文件扩展名清单（图 19），非 API 名串表；未本机复跑；frontmatter 无 sources/source_url。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-crysis-decryptfuncaddress-loadlibrarya-getprocaddress-api-name-table/
draft: false
kb_aliases:
- CrySiS API 动态解析
- DecryptFuncAddress
- DLL/API 名串表动态解析
- LoadLibraryA GetProcAddress 填函数表
- dword_4186B8 函数指针表
- 隐藏导入表 API
---

## 一句话结论

CrySiS 变种在启动早期从内存解密出按 `DLL 名\0API 名\0API 名…\0` 串联的字符串块（如 kernel32.dll 的 `InitializeCriticalSectionAndSpinCount` 等），`DecryptFuncAddress` 逐块 `LoadLibraryA` + `GetProcAddress`，把解析到的函数地址按序写入全局指针表 `dword_4186B8`；之后停服务、杀进程、删卷影、加密等敏感操作全部通过这张表间接调用，静态导入表里只露出 LoadLibraryA/GetProcAddress 等少数入口。

## 原理

- `DecryptFuncAddress(const CHAR *a1)` 伪代码（图 35）：

  ```c
  lpLibFileName = a1;
  v4 = 0;
  while (*lpLibFileName) {
      hModule = (HMODULE)LoadLibraryA(lpLibFileName);
      if (!hModule) break;
      while (*lpLibFileName) ++lpLibFileName;          // 跳过 DLL 名
      for (lpLibFileNamea = lpLibFileName + 1; ; ++lpLibFileNamea) {
          if (!*lpLibFileNamea) break;                 // 空串：本 DLL 的 API 列表结束
          *(&dword_4186B8 + v4++) = (int (*)(void))GetProcAddress(hModule, lpLibFileNamea);
          while (*lpLibFileNamea) ++lpLibFileNamea;    // 跳过 API 名
      }
      ...                                              // 跳到下一个 DLL 名
  }
  ```

  字符串布局即“一个 DLL 名后跟若干 API 名，双重 NUL 结束本组、接下一个 DLL 名”。
- API 名串表来源（图 37 main 顶部）：`sub_4019D0((const char *)&unk_40E53E, &unk_40E53E, 1498, &unk_40E080, 128);` 用 `&unk_40E080` 处的 128 字节密钥原地解密 1498 字节的串表，紧接 `GetFuncAddress(&unk_40E53E);` 解析填表（对应图 35 的 LoadLibraryA+GetProcAddress 遍历逻辑），随后 `RepStosb(&unk_40E53E, 0, 1498)` 清零。注意：同一 128 字节密钥下 `sub_401A50(&unk_414DBC, &unk_40E080, 128, 2u)`（`v8 = sub_401E80(v7)`，供 `CryptWNetResource`/`CryptDriverFiles` 使用）解出的是待加密文件扩展名清单（图 19 调试显示解出的 `.1cd;.3ds;…` 串），不是 API 名串表，勿混淆。
- 调试观察（图 36，OllyDbg 在解析循环处）：调用点被标注为 `; kernel32.InitializeCriticalSectionAndSpinCount`、`; kernel32.GetProcAddress`，随后 `call 2XU2RV.0040B00C` / `0040D514` 等表内地址——即解析后立即用于 InitializeCriticalSection/GetProcAddress 等前置操作。
- 目的：隐藏导入（静态分析看不到真实 API 依赖）、统一替换调用入口，提高逆向成本。

## 触发条件

- PE 样本的导入表仅有 LoadLibraryA/GetProcAddress/WSAStartup 等加载类 API，敏感 API 以加密字符串 + 动态解析提供。
- 解析发生在 main 早期（进入 WSAStartup、停服务/杀进程、删卷影等行为之前）。
- 分析环境能跟踪到解密函数输出或 LoadLibraryA/GetProcAddress 调用（动态调试）。

## 利用步骤

1. 静态定位：找调用 LoadLibraryA/GetProcAddress 的封装函数（本例 DecryptFuncAddress），确认其参数来自解密后的缓冲区。
2. 动态：在字符串解密函数（sub_401A50 等）返回处 dump 解密串表；或在 LoadLibraryA/GetProcAddress 下断，记录 (DLL, API) 对。
3. 按 `dword_4186B8 + 4*i` 下标还原指针表与各调用点对应关系（OllyDbg 会对解析出的指针显示符号注释）。
4. 继续跟进后续行为（停服务、杀进程、vssadmin 删卷影、网络共享/文件加密等）。

## PoC

无 PoC（样本分析）。调试要点：

```text
下断点：LoadLibraryA / GetProcAddress（或字符串解密函数返回处）
记录：每次 GetProcAddress(hModule, lpProcName)，按 dword_4186B8 + 4*i 建 索引→API 映射
```

## 变体与关联

- 同一样本其他环节：持久化 [[code-analysis-reverse-windows-crysis-mutex-selfcopy-run-startup-info-hta-mshta-rundll32-persistence]]；对抗清理 [[code-analysis-reverse-windows-crysis-killservices-enumprocess-terminate-vssadmin-cmd-pipe-shadow-delete]]；加密方案 [[code-analysis-reverse-windows-crysis-184-byte-key-block-2xu2rv-trailer-id-java-file-encryption]]。
- 库内同类：Amadey API 哈希加载器 [[code-analysis-reverse-windows-amadey-api-hash-loader-c2-config]]；CData 驱动 XOR API 解析 [[code-analysis-reverse-windows-driver-cdata-xor-api-resolution]]；Ryuk XOR API 字符串数组（IDA 脚本还原）[[code-analysis-reverse-obfuscation-ryuk-xor-api-string-array-length-table-idapython]]。
- 变体：LoadLibraryA 换 GetModuleHandle/LdrLoadDll；GetProcAddress 换哈希/序号查表；字符串换逐字符 XOR/RC4 解密。

## 检测与防御

- 检测：样本导入表仅见 LoadLibraryA/GetProcAddress 且程序启动时大量解析敏感 API；运行期对 ntdll/kernel32 等模块的异常 GetProcAddress 序列。
- 防御：EDR 结合 API 调用栈与内存扫描；静态+动态结合还原解析表后再做行为判定；对带 ~128 字节密钥的字符串解密函数（sub_401A50）重点关注。
