---
id: code-analysis-reverse-windows-cs-dns-stager-dnsquery-soa-alpha-extract
title: Cobalt Strike DNS 分支 stager 逆向与提取：DnsQuery_A 轮询取回 SOA 记录中的 alpha 编码 stage，按 0xFF 分片拼接并用 call/pop 补 edi 后独立执行
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: cs-dns-stager-dnsquery-soa-alpha-stage-extraction
tags:
- cobalt-strike
- dns
- stager
- shellcode
- dnsquery
- alpha-encoding
- windows
- reverse
- malware-analysis
- c2
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-22'
verification:
  verified_by: verifier-V999
  verified_at: '2026-11-22T00:11:33+08:00'
  notes: 已对照原文核对：DnsQuery_A(name,0x10,0x248,0,ebx,0)、Sleep(0x13E8) 重试、aaa/baa/.../cza 轮询至 0.0.0.0、Data.SOA.pNameAdministrator 存 stage、0xFF 分片判据、alpha 编码、E8 00 00 00 00 5F 83 C7 04 补 edi 均与原文一致；原文 wType=0x10 即 TXT 类型，stage 字段沿用原文表述 Data.SOA.pNameAdministrator（union 别名），标题按原文称 SOA 记录，非引入错误；原文两张图 image\1.png/image\2.png 未被抓取器下载（img 目录为空），无法核对图中抓包细节，卡片要点均来自正文文字；无 CVE/URL；dedup 与 DNSStager、CS47 stager 卡 verdict=related，非同链；未复跑样本
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-cs-dns-stager-dnsquery-soa-alpha-extract/
draft: false
kb_aliases:
- CS DNS stager 分析
- DnsQuery_A 轮询 stage
- DNS beacon stager 提取
- alpha 编码 shellcode 提取
- pNameAdministrator stage
- call pop 补 edi
---

## 一句话结论

Cobalt Strike DNS 分支的 stage 不是一次性 HTTP 下载，而是 stager shellcode 用 `DnsQuery_A` 以固定命名规则（`aaa`、`baa`、…、`cza` 直到解析到 `0.0.0.0`）轮询 DNS 记录，把应答记录里 alpha 编码的 stage 分片逐段拼回；原文定位到数据存放在 DNS_RECORD 的 `Data.SOA.pNameAdministrator`（查询 `wType=0x10`）、以 0xFF 作为分片/结束判据，并指出拼回的 stage 依赖 `edi` 指向自身起始——在原 stage 前补一段 `call next / pop edi / add edi,4`（机器码 `E8 00 00 00 00 5F 83 C7 04`）即可脱离 stager 独立执行。

## 原理

- **为什么走 DNS**：DNS stager 用于目标只能出 DNS 的场景。stage 被编码成可打印字符（原文观察为大写字母组成的 alpha 编码 shellcode），通过 DNS 查询/应答在域名与记录数据中双向传递，天然绕过只允许 53 端口的出口策略。
- **stager 侧调用**：原文逆向出的 stager 使用 `DnsQuery_A(pszName, 0x10, 0x248, 0, &ppQueryResults, 0)`（`wType=0x10`，`Options=0x248`），失败/未取完时 `Sleep(0x13E8)` 后重试；查询名为 `aaa`、`baa`、`caa`…`aza`、`bza`、`cza` 的规则序列，直到解析到 `0.0.0.0`——此时 CS 客户端上线。
- **stage 存放与分片**：原文称应答中的 stage 数据位于 `PDNS_RECORD->Data.SOA.pNameAdministrator`；报文 data 中最后一个 0xFF 字节是压缩 stage 的一部分，代码用 `0xFF` 作为长度/结束判断（`sub edx,0FFh` 后 `StrlenA`，结果 `< 0xFF` 视为接收完毕），循环取回全部分片后 `jmp edi` 执行。
- **alpha 编码**：stage 在记录中以大写字母等可打印字符表示（alpha 编码），需按对应解码方式还原成可执行字节；原文通过抓包/单步确认了分片与解码结果。
- **edi 依赖**：提取出的 stage 假定 `edi` 指向自身起始地址（由 stager 在跳转前设置）。单独拿来执行（写加载器/调试）时 `edi` 无意义，需要在 stage 前插入 `call next; next: pop edi; add edi, 4; stage:`——`call` 把下一条指令地址压栈，`pop edi` 取得该地址，`add edi,4` 跳过这 8 字节前缀，使 `edi` 正好指向原 stage 起始。
- **EXE 形态补充**：原文顺带分析 CS 生成的 EXE 使用命名管道传输并 XOR 加密 shellcode，取回解密后 `CreateThread` 执行（该形态另有成熟卡片，属同一家族的不同载体）。

## 触发条件

- 待分析样本/流量为 Cobalt Strike 的 DNS 分支 stager（DNS beacon）；
- 能在隔离环境抓包（过滤 DNS）或动态调试 stager，观察 `DnsQuery_A` 的域名序列与返回记录；
- 记录数据需要按 alpha 编码解码，且拼接后可能需要补 `edi` 才能独立运行；
- 分析目的为提取 stage 做静态分析、检测规则或二次利用。

## 利用步骤

1. 抓包过滤 DNS，观察 stager 依次查询 `aaa`、`baa`、`caa`…`cza` 等域名，直到出现 `0.0.0.0`。
2. 在调试器里定位 `DnsQuery_A(pszName,0x10,0x248,0,&ppQueryResults,0)` 调用与 `Sleep(0x13E8)` 重试循环，确认 stager 逻辑。
3. 从应答的 DNS_RECORD 中取出 stage 数据（原文位置 `Data.SOA.pNameAdministrator`），按 0xFF 判据逐片收集，直到长度不足 0xFF。
4. 按 alpha 编码规则把可打印字符还原为 shellcode 字节，按序拼接。
5. 若 stage 依赖 `edi`：在起始处加 `E8 00 00 00 00 5F 83 C7 04`（call next / pop edi / add edi,4），使其可独立加载执行。
6. 将还原的 stage 交给隔离环境/仿真器分析，或对照 CS 配置与流量特征做检测规则。

## PoC

```asm
; 在提取出的 stage 前补 edi 赋值前缀（原文给出的机器码）
; E8 00 00 00 00   call next
; 5F               pop edi
; 83 C7 04         add edi, 4
; next/stage:      ; edi 现在指向原 stage 起始
```

```text
DNS 轮询序列（原文抓包观察）：aaa, baa, caa, ..., aba, bba, ..., aza, bza, cza ... 0.0.0.0
stager 调用：DnsQuery_A(name, 0x10, 0x248, 0, &ppQueryResults, 0) / Sleep(0x13E8)
stage 位置：PDNS_RECORD->Data.SOA.pNameAdministrator（原文观察）
```

说明：原文通过单步调试与抓包验证了轮询与 stage 取回流程，并说明 stage 为 alpha 编码、依赖 edi；本卡未复跑样本、未访问任何 C2。

## 变体与关联

- CS HTTP(S) stager 的 wininet API 链与 ROR13 哈希（LoadLibraryA/InternetOpenA/InternetConnectA/HttpOpenRequestA/HttpSendRequestA/VirtualAlloc/InternetReadFile）见 [[code-analysis-reverse-windows-cs47-artifact-stager-pipe-wininet-hash]]；裸 shellcode 的 ROR13 API 哈希还原见 [[code-analysis-reverse-obfuscation-shellcode-api-hash-ror13-blobrunner]]。
- DNS 隧道/分片下发的其他形态：自实现 C# DNS TXT 分片加载器见 [[pentest-c2-csharp-dns-server-txt-shellcode-loader]]；DNS 标签隧道分片见 [[pentest-c2-dns-label-tunnel-txt-a-record-chunking]]。
- 检测面：固定三字符查询序列、`0.0.0.0` 结束标记、响应 TXT/SOA 记录中的大写字母 alpha 载荷、stager 进程对 `DnsQuery_A` 的循环调用与 `Sleep(0x13E8)` 都可作为 DNS beacon 特征。

## 检测与防御

- 网络侧：监控短时间内大量形如 `[a-c][a-z]a` 的 DNS 查询、以 `0.0.0.0` 应答结束的序列、TXT/SOA 记录中的长可打印字符串与 0xFF 分片；限制/代理 DNS 出口并记录查询日志。
- 主机侧：监控进程循环调用 `DnsQuery_A` 且伴随 `Sleep` 的 stager 行为；关注 RWX 内存与 `jmp` 执行；结合 CS 特征（管道、ROR13 常量、wininet 序列）关联分析。
- 分析侧：对 DNS beacon 样本优先抓包定位轮询与记录数据，再按 alpha 解码还原 stage；补 `edi` 前缀后再做静态/沙箱分析。
