---
id: code-analysis-reverse-windows-go-tls-insecureskipverify-jnz-jz-patch
title: 无源码 Go 木马绕 HTTPS 证书校验：定位 crypto/tls verifyServerCertificate 的 InsecureSkipVerify 检查并 jnz→jz 反转
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: go-tls-insecureskipverify-branch-invert-binary-patch
tags:
- code-analysis
- reverse
- windows
- go
- golang
- binary-patch
- tls
- certificate
- malware-analysis
- c2-emulation
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1167
  verified_at: '2026-12-13T15:37:10+08:00'
  notes: 已对照原文与14张图片核对：verifyServerCertificate内cmp byte ptr [r10+0A0h],0与jnz分支、0F85改0F84等长替换、amd64/386三种字节签名与Go版本对应关系均与原文一致；Go版本属编译环境差异未填affected_versions
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-go-tls-insecureskipverify-jnz-jz-patch/
draft: false
kb_aliases:
- InsecureSkipVerify patch
- Go 木马证书校验绕过
- verifyServerCertificate 0F 85 改 0F 84
- Go TLS 自签名证书
- golang 木马流量复现
- Go 二进制特征 jnz 反转
- crypto/tls 证书校验 patch
---

## 一句话结论

分析 Go HTTPS 木马又没有源码时，想在本地用自签名证书搭 HTTPS C2 复现流量，会被 Go 默认的证书校验挡住（`x509: certificate signed by unknown authority`）。Go 的 `crypto/tls` 在 `verifyServerCertificate` 中用 `if !c.config.InsecureSkipVerify` 决定是否校验证书，编译到机器码后是 `cmp byte ptr [r10+0A0h], 0; jnz <跳过校验>`；把 `jnz`（`0F 85`）改成条件相反的 `jz`（`0F 84`）即可让默认配置（InsecureSkipVerify=false）也跳过证书校验，样本其余行为不变，从而接上自签名 HTTPS 服务器。

## 原理

- **Go 的默认证书校验**：`crypto/tls` 客户端默认校验服务器证书链与主机名；`InsecureSkipVerify` 为 false 时，握手会调用 `verifyServerCertificate`，用 `x509.VerifyOptions`（RootCAs、DNSName、Intermediates 等）校验证书链，失败则 `sendAlert(alertBadCertificate)` 并返回 `CertificateVerificationError`。使用自签名证书的本地 C2 时，客户端报 `tls: failed to verify certificate: x509: certificate signed by unknown authority`，服务端报 `tls: bad certificate`。
- **校验函数的源码形态**：`crypto/tls/handshake_client.go` 中 `verifyServerCertificate` 开头即 `if !c.config.InsecureSkipVerify { opts := x509.VerifyOptions{...}; c.verifiedChains, err = certs[0].Verify(opts); if err != nil { ... return ... } }`——一个布尔字段决定是否进入校验块。
- **编译后的二进制形态**：IDA 中可见 `mov r9, [rsp+...]; mov r10, [r9+50h]; cmp byte ptr [r10+0A0h], 0; jnz <loc>`（amd64，`InsecureSkipVerify` 是 `Conn.config` 结构内的 bool，本例偏移 0xA0）。`jnz` 意味着"标志非 0（true）就跳过校验块"；把条件反转成 `jz` 后，标志为 0（默认 false）也跳过校验块。
- **等长替换**：`0F 85`（jnz rel32）与 `0F 84`（jz rel32）都是 6 字节指令，只改第二个字节，偏移与后续布局不变，不会破坏 PE 结构；本地验证补丁后客户端能正常收到自签名服务器响应。
- **签名稳定性**：该模式由 Go 标准库编译产物决定——同一架构下与操作系统无关（linux/windows 同模式）、与编译方式无关（`go build`、`go build -ldflags '-w -s'`、`garble build -trimpath` 均同），但**随 Go 版本变化**（寄存器/结构偏移不同，如 386 存在两套签名）。可用的字节特征（原文实测）：
  - windows/linux amd64（go1.21.0–1.23.0）：`41 80 BA A0 00 00 00 00 0F 85` → 改末字节为 `0F 84`
  - windows 386（go1.21.0–1.22.6）：`0F B6 7E 50 97 84 C0 97 0F 85` → `0F 84`
  - windows 386（go1.23.0）：`0F B6 4E 50 84 C9 0F 85` → `0F 84`
  - linux 386（go1.23.0）：`0F B6 4E 50 84 C9 0F 85` → `0F 84`
- **为什么可行**：Go 样本通常无代码签名、无 PE 校验和强制校验，字节级 patch 不影响运行；且该 patch 只改变"是否校验证书"这一个分支，保留木马其余协议/加密逻辑，适合完整复现 C2 行为与检测规则。
- **修复/复核**：如果签名搜不到，多半是 Go 版本或 arch 不一致（偏移/寄存器变化），按 `go version -m` 确定版本后手工在 `verifyServerCertificate` 中定位，或维护按版本的签名表。

## 触发条件

- 目标是 Go 编译的 HTTPS 客户端（木马/工具），默认开启证书校验（`InsecureSkipVerify=false`）。
- 分析环境用自签名证书搭建 HTTPS 服务（复现 C2），需要客户端接受该证书。
- 能取得二进制并修改：可定位 `crypto/tls` 的 `verifyServerCertificate`（有符号名则直接搜；否则用字节签名），目标未对标准库做自定义改造。
- 目标架构/Go 版本有对应签名或可手工定位；具备 010 Editor/脚本等字节替换手段。

## 利用步骤

1. 确认样本为 Go 程序并取得版本/架构：`go version -m sample.exe`、查看 buildinfo/pclntab 字符串（如 `go1.21.0`）。
2. 在 IDA/Ghidra 中定位 `crypto_tls_prtr_Conn_verifyServerCertificate`：有符号时直接搜函数名；strip/garble 后标准库符号通常仍在 moduledata/pclntab 中可恢复。查找 `if (!config->InsecureSkipVerify)` 对应的 `cmp byte ptr [r10+0A0h], 0` + `jnz` 模式。
3. 按版本选择字节签名（见上表）在文件中搜索；确认命中位置处于 `verifyServerCertificate` 的校验分支。
4. 用 010 Editor 或脚本把 `0F 85` 替换为 `0F 84`（只改条件码字节）。
5. 本地运行补丁后的样本：应不再报 `x509: certificate signed by unknown authority`，能完成与自签名 HTTPS 服务器的握手并收到响应（原文用 gin 自签名服务验证成功）。
6. 批量场景：对目录内多个版本构建产物用脚本 `bytes.Replace` 批量替换并逐一验证连通性。

## PoC

```go
// 批量把 verifyServerCertificate 中 jnz 反转为 jz（按版本/架构选择签名）
package main

import (
	"bytes"
	"io/ioutil"
	"os"
	"path/filepath"
)

var sigs = [][2][]byte{
	// amd64 (go1.21.0–1.23.0, windows/linux)
	{{0x41, 0x80, 0xBA, 0xA0, 0x00, 0x00, 0x00, 0x00, 0x0F, 0x85},
	 {0x41, 0x80, 0xBA, 0xA0, 0x00, 0x00, 0x00, 0x00, 0x0F, 0x84}},
	// 386 (go1.21.0–1.22.6 windows)
	{{0x0F, 0xB6, 0x7E, 0x50, 0x97, 0x84, 0xC0, 0x97, 0x0F, 0x85},
	 {0x0F, 0xB6, 0x7E, 0x50, 0x97, 0x84, 0xC0, 0x97, 0x0F, 0x84}},
	// 386 (go1.23.0)
	{{0x0F, 0xB6, 0x4E, 0x50, 0x84, 0xC9, 0x0F, 0x85},
	 {0x0F, 0xB6, 0x4E, 0x50, 0x84, 0xC9, 0x0F, 0x84}},
}

func main() {
	filepath.Walk(os.Args[1], func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() { return nil }
		data, _ := ioutil.ReadFile(p)
		for _, s := range sigs {
			if bytes.Contains(data, s[0]) {
				out := bytes.Replace(data, s[0], s[1], -1)
				ioutil.WriteFile(p, out, 0644)
				println("patched:", p)
				return nil
			}
		}
		return nil
	})
}
```

```text
要点：只把 0F 85 改为 0F 84（jnz→jz），等长不影响布局；
补丁后运行样本 + 自签名 HTTPS 服务，确认握手成功、收到响应。
```

## 变体与关联

- 若不想改文件：可尝试在调试器中运行时改寄存器/标志位，或用 Frida hook `crypto/tls.(*Conn).verifyServerCertificate`（有符号时）直接返回 nil；patch 更适合批量与复现。
- 关联：[[pentest-c2-mtls-insecureskipverify-client-cert-mitm]]（客户端 InsecureSkipVerify 误用导致 mTLS MITM，属相反的配置风险视角）、[[pentest-c2-signed-exe-patch-target-function-auto-locate]]（签名/启发式定位目标函数做二进制 patch）、[[code-analysis-reverse-windows-dnspy-constructor-field-init-patch]]（另一类二进制 patch 手法）。
- 变体：签名按 Go 版本维护；遇到 stdlib 被改写的样本，需回到 IDA 手工定位校验分支；服务端证书可用可信 CA 签发则无需 patch。
- 边界：目标使用证书固定（自定义 VerifyPeerCertificate/证书 hash 校验）时，反转 InsecureSkipVerify 分支无效，需要继续 patch 固定逻辑。

## 检测与防御

- 分析侧：patch 只在隔离环境进行，保留原样本 hash 与 patch 记录，避免把补丁版误当作新样本；复现出的 C2 流量用于检测规则时要注明证书已替换。
- 防御侧：Go 木马连接自签名证书默认失败，若攻击者使用可信证书则仍可外联——检测应基于 JA3/JARM 指纹、C2 协议特征与进程行为（而非证书本身）；监控终端上带 Go buildinfo/pclntab 的未知二进制外联。
- 生产开发：客户端不要关闭证书校验（`InsecureSkipVerify=true` 或 patch 绕过都等于放弃 MITM 防护）；对关键客户端可做二进制完整性校验/签名。
