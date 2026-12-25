---
id: code-analysis-reverse-windows-trickbot-rsa-resource-dll-shellcode-main-loader
title: Trickbot 变种资源 RSA 解密加载：FindResourceA(0x65,"HHHHJKGHGTRRWSA") 取密文，CryptoAPI PROV_RSA_FULL 导入内嵌 300 字节公钥 BLOB，16 字节私钥倒序拼 76 字节 key blob 再 CryptImportKey，CryptEncrypt 解出 DLL/导出 shellcode_main 并映射 0x10000000 调用
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: trickbot-rsa-resource-decrypt-dll-shellcode-main-loader
tags:
- windows
- malware
- trickbot
- loader
- resource-decryption
- rsa
- cryptoapi
- cryptimportkey
- cryptencrypt
- shellcode
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1440
  verified_at: '2026-12-20T21:02:32+08:00'
  notes: 已对照原文与图 04-05 核对：FindResourceA(0,(LPCSTR)0x65,"HHHHJKGHGTRRWSA")、16 字节私钥串倒序+补位凑 76 字节 key blob、CryptAcquireContextW(PROV_RSA_FULL 回退 8/0xF0000000)、CryptImportKey 300 字节公钥 BLOB、CryptEncrypt、shellcode_main 导出一致。dedup 仅自身命中 duplicate，related 候选均为其它样本加密/加载链，非同链。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-trickbot-rsa-resource-dll-shellcode-main-loader/
draft: false
kb_aliases:
- 资源 RSA 解密加载 DLL
- decrypt_resource_405680
- FindResourceA 0x65 HHHHJKGHGTRRWSA
- CryptImportKey 公钥 BLOB key blob
- CryptEncrypt 解密资源
- PROV_RSA_FULL 样本资源
- shellcode_main 导出函数
- 0x10000000 映射 DLL
---

## 一句话结论

样本把下一阶段 DLL 用 RSA 加密后放在自身资源里：WinMain 用 `FindResourceA(0, (LPCSTR)0x65, "HHHHJKGHGTRRWSA")` / `LoadResource` / `SizeofResource` / `LockResource` 取出密文，连同 16 字节私钥串 `"JJNKIURSWqLPuBR"` 交给 `decrypt_resource_405680`——`CryptAcquireContextW(PROV_RSA_FULL)` 建 CSP → `CryptImportKey` 导入内嵌的 300 字节公钥 BLOB → 把私钥倒序拷进缓冲并补 0/0x01 凑成 76 字节 key blob → 再 `CryptImportKey(…, public_key)` 得 output_decryption_key → `CryptEncrypt` 把资源密文解成明文 DLL（导出函数 shellcode_main）→ 映射到 0x10000000 后调用 0x10001900 的 shellcode_main。

## 原理

- **资源藏载荷**：加密的 DLL 作为资源存放，资源 ID 0x65、类型名 `HHHHJKGHGTRRWSA`；`FindResourceA` → `LoadResource` → `SizeofResource` → `LockResource` 拿到指针和大小，`malloc` 后 `memcpy` 到缓冲。
- **CryptoAPI 解密流程**（原文 7 步 + 图 05 反编译）：
  1. `decrypt_resource_405680(private_key, private_key_length, encrypted_resource, pdwDataLen)` 收到 key（private_key）和 key size（16）；长度 ≤0 或 >16 直接返回 0。
  2. `CryptAcquireContextW(&phProv, 0, 0, 1u, 0)`（1 = PROV_RSA_FULL；失败依次回退 flag 8 与 0xF0000000）取 CSP 句柄。
  3. 公钥由 key BLOB 输入，key BLOB 嵌在可执行文件里：`CryptImportKey(phProv, &public_key_blob, 300u, 0, 0, &public_key)`。
  4. 形成 key blob：把 16 字节 private_key 倒序拷进 `byte_408184`（`byte_408184[i] = *(_BYTE *)(private_key + private_key_length - 1 - i)`），`byte_408184[private_key_length] = 0`，再从 `private_key_length + 15` 到 62 填 1，凑成 76 字节的 `key_blob_408178`。
  5. `CryptImportKey(phProv, &key_blob_408178, 76u, public_key, 0, &output_decryption_key)` 以第 3 步的 public_key 导入，得 output_decryption_key。
  6. `CryptEncrypt(output_decryption_key, 0, 1, 0, encrypted_resource, pdwDataLen, *pdwDataLen)` 做资源解密。
  7. `CryptDestroyKey(output_decryption_key)`、`CryptDestroyKey(public_key)` 清密钥。
- **解密结果**：资源是一个 DLL，有一个名为 `shellcode_main` 的输出（导出）函数；样本把 DLL 映射到基址 0x10000000 的缓存，在那边继续做反分析拖延（Sleep(3) 循环）后执行 0x10001900 处的 shellcode_main。

## 触发条件

- Windows 样本自身携带 RSA 加密的资源（FindResource 可读），运行时 CryptoAPI（advapi32）可用。
- 分析者要静态脱壳/提取配置时需还原该解密流程。

## 利用步骤

1. `FindResourceA(0, (LPCSTR)0x65, "HHHHJKGHGTRRWSA")` → `LoadResource` → `SizeofResource` → `LockResource` → `memcpy` 到 malloc 的缓冲。
2. 调 `decrypt_resource_405680("JJNKIURSWqLPuBR", 16, Dst, &size)`。
3. 函数内按 7 步用 CryptoAPI 解密（PROV_RSA_FULL、CryptImportKey ×2、CryptEncrypt）。
4. 解出的 DLL 映射到 0x10000000 内存，调用其导出 shellcode_main（0x10001900）。

## PoC

原文反编译片段（图 04，WinMain 节选）：

```c
int __stdcall WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nShowCmd)
{
    ...
    Sleep(30000u);
    hResInfo = FindResourceA(0, (LPCSTR)0x65, "HHHHJKGHGTRRWSA");
    hResData = LoadResource(0, hResInfo);
    Size = SizeofResource(0, hResInfo);
    Dst = malloc(Size);
    Src = LockResource(hResData);
    memset(Dst, 0, Size);
    memcpy(Dst, Src, Size);
    decrypt_resource_405680((int)"JJNKIURSWqLPuBR", 16, (BYTE *)Dst, (DWORD *)&size);
    ...
}
```

解密函数（图 05）：

```c
char __cdecl decrypt_resource_405680(int private_key, int private_key_length, BYTE *encrypted_resource, DWORD *pdwDataLen)
{
    if ( private_key_length <= 0 || private_key_length > 16 )
        return 0;
    phProv = 0;
    if ( !CryptAcquireContextW(&phProv, 0, 0, 1u, 0)
      && !CryptAcquireContextW(&phProv, 0, 0, 1u, 8u)
      && !CryptAcquireContextW(&phProv, 0, 0, 1u, 0xF0000000) )
        return 0;
    public_key = 0;
    if ( !CryptImportKey(phProv, &public_key_blob, 300u, 0, 0, &public_key) )
        return 0;
    for ( i = 0; i < private_key_length; ++i )
        byte_408184[i] = *(_BYTE *)(private_key + private_key_length - 1 - i);
    byte_408184[private_key_length] = 0;
    for ( j = private_key_length + 15; j < 62; ++j )
        byte_408184[j] = 1;
    output_decryption_key = 0;
    dwDataLen = 76;
    if ( !CryptImportKey(phProv, &key_blob_408178, 76u, public_key, 0, &output_decryption_key) )
        return 0;
    if ( !CryptEncrypt(output_decryption_key, 0, 1, 0, encrypted_resource, pdwDataLen, *pdwDataLen) )
        return 0;
    CryptDestroyKey(output_decryption_key);
    CryptDestroyKey(public_key);
    return 1;
}
```

## 变体与关联

- 同文关联卡：[[pentest-c2-trickbot-direct-syscall-hollowing-manual-ntdll-crc32-sysenter]]（直接系统调用镂空）、[[code-analysis-reverse-anti-debug-junk-window-api-sleep-3ms-loop-sandbox-delay]]（反分析拖延）。
- 其他资源/配置解密加载：[[code-analysis-reverse-windows-loader-pre-main-stub-xor-decrypt-hash-api-rsrc]]、[[code-analysis-reverse-windows-native-resource-xor-dotnet-ransomware-loader]]、[[code-analysis-reverse-windows-danabot-module-config-decrypt-md5-subheader-key]]、[[code-analysis-reverse-windows-chainshot-flash-downloader-rsa512-aes-cbc-iv-zlib-decrypt]]。
- 变体：资源算法换成 AES/RC4/XOR；解密后可直接 LoadLibrary/反射加载，或如本例手动映射后调导出 shellcode_main。

## 检测与防御

- 检测：监控进程对自身资源的 FindResourceA/LoadResource（随机资源类型名如 HHHHJKGHGTRRWSA 可作 IOC）；CryptoAPI 非常规调用序列（CryptAcquireContextW(PROV_RSA_FULL) → CryptImportKey → CryptImportKey → CryptEncrypt 解资源）；进程内存里出现非模块映射的可执行区（0x10000000 附近）及 shellcode_main 导出。
- 防御：对资源段加密/高熵的样本做内存 dump 分析；监控映射到非模块基址的 RX 内存与从该处执行的调用。
- 边界：原文为样本行为分析，未给出离线解密脚本或正常可运行 PoC。
