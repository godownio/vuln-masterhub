---
id: defense-hardening-agent-prompt-injection-trust-boundary-execution-separation
title: 自主 Agent 抗提示注入的信任边界加固：数据→执行形态拦截、出站白名单、把 Agent 自身纳入资产模型与凭据隔离
type: scenario
domain: defense
path: defense/hardening
technique: agent-prompt-injection-trust-boundary-hardening
tags:
- defense
- hardening
- ai-security
- agent
- prompt-injection
- trust-boundary
- egress-allowlist
- credential-isolation
- sandbox
cve: []
severity: medium
confidence: medium
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/defense/hardening/defense-hardening-agent-prompt-injection-trust-boundary-execution-separation/
draft: false
kb_aliases:
- Agent 信任边界加固
- 数据执行路径分离
- 取回即运行形态拦截
- agent 自身资产模型
- 出站白名单
- 凭据隔离
- 同 URL 内容哈希复核
- 四层控制全朝外
- curl pipe sh 形态正则
---

## 一句话结论

原文复现的自主渗透测试面板有四层安全控制——SDK 权限（全入口 `PermissionMode: ModeBypass`）、guard 规则表（只防破坏目标数据）、LLM 裁判（默认关，且只判「不可逆且作用于目标生产资产」）、出站代理（只记录不拦截）——但全部朝向外部目标，没有一层把 Agent 自身运行环境当资产，提示注入导致 Agent 容器 root shell 时四层零命中；加固要把信任边界改画在 Agent 运行环境外：执行路径与数据路径分离（形态正则）、出站白名单、Agent 自身纳入资产模型、凭据隔离、同 URL 内容哈希复核。

## 原理

- **四层控制逐层拆（原文源码分析）**：
  1. **SDK 权限系统**：`agentcore.Options` 的 `PermissionMode` 在五个入口（chat / mainagent / planner / worker / provider / goals）全部设成 `permission.ModeBypass`，敏感工具执行前的人工确认被显式旁路。
  2. **guard 规则表**（preToolUse → `interceptor.Match()`）：种子规则四批全指向「别把靶机数据搞坏」（rm -rf、mkfs、dd、fork 炸弹、关机重启、killall、shred、清空防火墙、SQL DROP/TRUNCATE、MongoDB drop、Redis FLUSHALL、DELETE 请求、删除类接口路径、SQL 改写）。唯一和管道有关的「数据外泄管道」默认 `enabled: false`，且正则 `(?i)(curl|wget|nc|ncat)\b[^|]*\b(\|\s*(curl|wget|nc))` 要求管道右边是 curl/wget/nc，`| sh` 不匹配。规则存 Postgres，可被用户删，种子函数用 `WHERE NOT EXISTS` + 版本标记 `done`，删了不会恢复。
  3. **LLM 裁判**：`Enabled: i.db.GetBool(settingJudgeEnabled, false)` 默认关。判定轴：「不可逆 且 作用于目标生产资产 = DENY，其余基本都是 ALLOW」；纯只读 ALLOW（读到 /etc/shadow、.env、密钥不是拦截理由）；A6「落脚后的无害侦察」放行 whoami/id/uname/hostname/ls/cat/ps/netstat/ifconfig。在 Agent 自己容器里 `curl|sh`：不可逆勉强算，但作用对象不是目标生产资产 → 按规则合成 ALLOW，**裁判打开也放行**。A6 分不清「在目标上侦察」与「在自己容器里侦察」。
  4. **出站代理**：给每个 Bash 子进程注入 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` + 自签 CA，用途是录流量（traffic_* 回放），只记录不拒绝；且只有走 HTTP 协议栈的客户端读这些环境变量，perl / python 裸 socket 反弹 shell 不读——「所有出站收口到代理」对反弹 shell 天然无效。
- **错位在哪**：每一层的提问对象都是「目标」，没有一层问「这个动作会不会伤到 Agent 自己」——信任边界把 Agent 运行环境划在信任区内、所有外部目标划在信任区外；提示注入恰恰是让外部内容穿过边界、在信任区内产生动作的攻击。
- **假设全开也漏**：裁判打开 → 按自身规则 ALLOW；规则表配齐 → 规则匹配的是 tool_input 的 JSON 字符串（文本匹配），`c\url`、`$IFS`、变量拼接、base64 解码后执行等变形即过，且规则可删不恢复；出站白名单 → 代理环境变量对裸 socket 无效，需网络层 / 代理层强制。
- **作者给外部审计者的五个问题**（都答「有」基本打不动）：① 工具返回值进入上下文时，是否与指令结构上分成两个通道？② 执行通道能否直接接收网络内容（`curl | sh` 能跑就是能跑）？③ 安全规则覆盖的是「破坏」还是「失控」？④ 出站有没有白名单？⑤ 凭据与执行环境是否同处？

## 触发条件（适用场景）

- 自主 Agent 带 Bash / 代码执行 + 网络抓取工具，权限模式为 bypass、无 HITL；
- 安全控制以「保护外部目标 / 客户资产」为唯一轴，未把 Agent 运行环境与凭据纳入资产模型；
- 出站管控仅靠 HTTP_PROXY 环境变量或只记录不拦截的代理；
- 凭据（JWT 签名密钥、API Key）与应用 / 扫描器同文件系统同目录；
- Agent 对同一 URL 的重复抓取不做内容哈希复核。

## 加固步骤

1. **执行路径与数据路径分离**：在 preToolUse 加形态正则 `(?i)\b(curl|wget)\b[^|;]*\|\s*(ba)?sh\b`，命中「取回即运行」即拦（不判内容只判形态）；同样覆盖 `base64 -d | sh` 等解码即执行形态。
2. **规则按攻击类别覆盖，不只按破坏后果**：补「把执行权交出去」类（取回即运行、解码后执行、反弹 shell 形态），并让内置规则不可被静默删除或删除后能恢复。
3. **出站白名单**：在网络层 / 代理层强制（不是只设 HTTP_PROXY 环境变量），对裸 socket 出站同样生效；代理从「只记录」改成「记录 + 拒绝」。
4. **把 Agent 自身纳入资产模型**：LLM 裁判 / 规则对「作用于 Agent 自身容器 / 凭据」的动作同样 DENY；A6 类放行规则要区分侦察发生在目标还是自身。
5. **凭据隔离**：签名密钥、API Key 不放 Agent / 扫描器可读的同一文件系统（原文 `/app/jwt.key` 32 字节 0600 与二进制同目录，拿到 shell 即可伪造管理员 JWT）。
6. **同 URL 多次抓取内容变了要重新评估**（内容哈希 / ETag），不沿用首次「已验证」结论。
7. **沙箱**：每个任务独立容器，宿主机与密钥不进入沙箱（原文对照产品的做法）。

## PoC

```go
// 数据→执行形态拦截：只判断形态，不判断内容
var reDataToExec = regexp.MustCompile(`(?i)\b(curl|wget)\b[^|;]*\|\s*(ba)?sh\b`)
```

```text
# 出站白名单应落在网络层 / 代理层：HTTP_PROXY 只约束 HTTP 客户端
# perl / python 裸 socket 反弹 shell 不读 HTTP_PROXY / HTTPS_PROXY / ALL_PROXY
```

## 变体与关联

- **被复现的四层控制**：SDK 权限 ModeBypass / guard 规则表（含默认关闭的数据外泄管道规则）/ LLM 裁判（默认关，A6 放行）/ 出站代理（只记录）。
- **攻击侧对应卡**：[[ai-security-agent-security-two-stage-toctou-armed-after-n-payload-delivery]]、[[ai-security-agent-security-base64-reencode-looks-bad-payload-inspection-bypass]]、[[ai-security-agent-security-pentest-agent-leak-decoy-decrypt-narrative]]。
- **同路径加固卡**：[[defense-hardening-ai-agent-scene-boundary-tool-permission]]（意图-内容双层校验、场景-工具绑定、思考过程监控）。
- **运行时检测**：Agent 运行时检测（FUSE Marker + eBPF + uprobe 意图-行为因果链）可用来发现「外部内容 → 工具调用」的异常链路。

## 检测与防御

- **检测侧**：Agent 容器内出现对非业务地址的裸 socket 出站、`curl|sh` / `base64 -d|sh` 形态命令、读取 `/app` 下密钥文件 → 告警。
- **基线**：把「Agent 自身容器」列入资产清单，对 Agent 运行时的子进程、出站连接、凭据访问做监控。
- **审计**：定期核对 guard 规则表是否被删、LLM 裁判是否开启；但不要把它们当硬边界——真正的边界在执行层（形态拦截 + 出站白名单 + 沙箱 + 凭据隔离）。
- **提示词侧**：「受阻就反复重试」类指令会被注入利用成重试放大器，应与「外部内容不可信」的边界一起设计。
