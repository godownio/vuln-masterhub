---
id: code-analysis-reverse-go-ldflags-build-config-extraction
title: Go 远控样本配置快取：在二进制中搜 -ldflags= 直接还原 -X 注入的 C2 地址、PSK、UA、sleep 等编译期配置
type: scenario
domain: code-analysis
path: code-analysis/reverse
technique: go-ldflags-x-build-config-extraction
tags:
- go
- reverse
- malware-analysis
- triage
- config-extraction
- ldflags
- c2
- merlin
- forensics
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1087
  verified_at: '2026-12-12T19:17:12+08:00'
  notes: 已对照原文全文与21张图核对；图12十六进制显示二进制内完整保留-ldflags整串（含-s -w与全部-X），图13/14对比go build与-X产物、图15-17 Merlin官方Makefile、图18/19脚本提取结果、图20/21 YARA规则与多版本扫描均一致；原提取脚本与样本配置字段核对无误（v2.3.1 DLL及多版本EXE 1.0.0/1.1.0/1.2.0/2.4.1出现在YARA扫描）；已修正案例验证中把YARA扫描版本区间误并到提取实测的表述，同步修正staging副本；框架使用与YARA用法skipped理由成立；无比赛名与泄漏字段
url: /docs/code-analysis/reverse/code-analysis-reverse-go-ldflags-build-config-extraction/
draft: false
kb_aliases:
- Go 样本 -ldflags 提取
- -X main.url 配置提取
- 编译选项泄露配置
- Go 恶意样本配置恢复
- Merlin Agent 配置提取
- Go C2 配置静态取证
---

## 一句话结论

用官方 Makefile 以 `go build -ldflags="-s -w -X \"main.url=...\" -X \"main.psk=...\""` 方式编译的 Go 远控样本（如 Merlin Agent），会把包含全部 `-X` 配置的整条编译命令留在二进制中；分析时不必逆向定位配置函数，直接在文件里搜索 `-ldflags="` 即可完整取出 C2 地址、协议、PSK、User-Agent、sleep、killdate 等攻击者配置。

## 原理

- **-X 的作用**：Go 链接器参数 `-X importpath.name=value` 在链接期给字符串变量赋值，是把“编译期常量配置”写进样本的标准做法；Merlin Agent 的 Makefile 把 `main.url`、`main.addr`、`main.psk`、`main.transforms`、`main.protocol`、`main.useragent`、`main.host`、`main.headers`、`main.sleep`、`main.skew`、`main.padding`、`main.killdate`、`main.maxretry`、`main.proxy`、`main.secure`、`main.parrot` 等全部通过 `-X` 传入。
- **为什么整条命令会在文件里**：构建时使用的参数（含 `-ldflags="..."` 整串，`-s -w` 与所有 `-X` 赋值）会作为构建信息/命令字符串保留在产物中。`-s`（去符号表）和 `-w`（去 DWARF）只影响调试信息，并不会清掉这段构建参数文本——所以“官方编译方式”本身就是配置泄露点。
- **与普通字符串的区别**：不用 `-X` 的普通字符串常量在 Go 二进制里是无序、分散存放的，需定位函数/结构再提取；而 `-X` 的配置值随整条 `-ldflags` 命令行连续存放，可以直接按文本边界（`-ldflags="` 到换行）整段截取。
- **提取后能做什么**：拿到 `main.url`/`main.addr` 即 C2 地址，`main.psk` + `main.transforms` 可离线解密该样本的通信（与流量取证卡互补），`main.useragent`/`main.host`/`main.headers`/`main.sleep`/`main.killdate` 可用于流量狩猎、样本同源归因与检测规则编写。
- **案例验证**：作者对 Merlin Agent v2.3.1 DLL 与从网络下载的多个 Merlin Agent 样本实测，均可用同一方法较快提取（原文另用公开 YARA 规则扫描过 1.0.0/1.1.0/1.2.0/2.4.1 等多个版本样本）；并构造对比程序确认 `go build` 与 `go build -ldflags="-X ..."` 两种产物的字符串存放差异。原文指出只要使用官方 Makefile 编译，配置就会以该形式暴露。

## 触发条件

- 样本为 Go 编译的远控/恶意程序，且构建时使用 `-ldflags` 的 `-X` 注入配置（Merlin、以及大量基于 Makefile 构建的 Go C2 家族常见）。
- 样本未被会清除构建信息的工具处理（如 garble 等强混淆；UPX 等壳需先脱壳），或清除不彻底。
- 分析者能读取样本文件（静态分析，无需运行）。

## 利用步骤

1. 获取/固证样本，计算哈希，确认是 Go 程序（存在 Go 运行时字符串、`runtime.` 符号等）。
2. 在文件中搜索 `-ldflags="` 字符串（`strings`/十六进制编辑器/脚本均可）。
3. 从该标记起截取到换行（原文脚本取标记后 0x1000 字节内的第一个 `0x0A`），去掉首尾引号并把 `\"` 还原为 `"`。
4. 按 ` -` 分割各选项，逐项读取 `-X "main.xxx=值"`：url/addr/psk/transforms/protocol/useragent/host/headers/sleep/skew/padding/killdate/maxretry/proxy/secure/parrot 等。
5. 用得到的 C2 地址与 User-Agent 做流量狩猎与基础设施关联；用 psk+transforms 解密已捕获流量（见关联卡）。
6. 若直接搜索无结果，再退回常规 Go 逆向：定位配置结构体/main 初始化，或 `go version -m` 查看构建设置（Go 1.18+ 构建信息若保留，`-ldflags` 可能出现在构建设置中）。

## PoC

```go
// 原文自动化提取脚本（输入样本路径，输出 -ldflags 配置）
package main

import (
    "bytes"
    "fmt"
    "io/ioutil"
    "os"
    "strings"
)

func main() {
    filename := os.Args[1]
    data, _ := ioutil.ReadFile(filename)
    if strings.Contains(string(data), `-ldflags="`) {
        index := strings.Index(string(data), `-ldflags="`)
        offset := bytes.Index(data[index:index+0x1000], []byte{0xA})
        configdata := strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(string(data[index:index+offset]), `-ldflags="`), `"`), `\"`, `"`)
        fmt.Println(strings.ReplaceAll(configdata, ` -`, string([]byte{0xA})+`-`))
    }
}
```

```text
# 提取结果示例（Merlin Agent 样本，节选）：
-ldflags="-s -w -X \"main.auth=opaque\" -X \"main.addr=127.0.0.1:4444\" -X \"main.transforms=jwe,gob-base\" ...
 -X \"main.protocol=h2\" -X \"main.url=https://127.0.0.1:443\" -X \"main.psk=merlin\"
 -X \"main.useragent=Mozilla/5.0 ...\" -X \"main.sleep=30s\" -X \"main.killdate=0\" ..."
```

## 变体与关联

- **标记变体**：除 `-ldflags="` 外，可搜 `-X "main.`、`go build`、`-buildid=`、`-trimpath` 等构建特征；不同 Go 版本的构建信息区块格式略有差异。
- **无构建信息时**：样本经 garble 等工具处理会丢弃/混淆构建信息，需转运行时字符串恢复与符号恢复，见 `[[code-analysis-reverse-obfuscation-garble-go-binary-symbol-static-evasion]]`、`[[code-analysis-reverse-go-binary-layout-symbol-recovery]]`。
- **关联**：`[[defense-forensics-merlin-agent-opaque-memory-secret-traffic-decrypt]]`（用 PSK/OPAQUE 与 transformers 解密 Merlin 流量，本卡是其配置来源）、`[[defense-detection-merlin-pivot-protocol-split-identify-c2]]`（基于样本/流量特征识别 Merlin）、`[[pentest-c2-merlin-agent-multi-proto-p2p-pivot-proxy-chain]]`（Merlin 运营侧能力）。
- **运营侧边界**：不要在二进制里保留明文配置；`-s -w` 不解决配置泄露，需用 garble `-literals` 等混淆或运行时下发配置。

## 检测与防御

- **检测（防守方）**：对捕获样本直接执行本提取流程，快速获得 C2 地址/UA/PSK，比完整逆向更快；结合公开 YARA 规则（如针对 Merlin Agent 的 gen_merlin_agent 规则）批量识别家族，再逐个提取配置关联基础设施。
- **防御（运营方）**：避免把 C2 地址、PSK、UA 等敏感配置通过 `-ldflags -X` 明文编译进样本；改用运行时获取/加密配置；使用 garble `-literals` 等混淆并验证 `-ldflags="` 特征已消失；定期用本方法自查发布产物。
- **监控**：终端/沙箱检出含 `-ldflags="` 与 `main.url`/`main.psk` 等特征的 Go 二进制；网络侧对提取出的 UA/C2 地址做狩猎。
