---
id: ai-security-agent-security-ssh-mcp-ops-guardrail-uid-resolve-dryrun
title: AI 运维会话（SSH-MCP）三层护栏：MCP 策略拒绝 UID 0 批量信号、执行前解析 UID + 默认 dry-run、带外通道与 sshd Restart=on-failure
type: scenario
domain: ai-security
path: ai-security/agent-security
technique: ssh-mcp-ops-agent-dangerous-command-guardrail
tags:
- ai-security
- agent-security
- mcp
- guardrail
- ssh
- dry-run
- incident-response
cve: []
severity: medium
confidence: medium
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/ai-security/agent-security/ai-security-agent-security-ssh-mcp-ops-guardrail-uid-resolve-dryrun/
draft: false
kb_aliases:
- MCP policy deny pkill
- 运维 Agent 危险命令护栏
- UID 等价检查
- safe-pkill dry-run
- AI 运维会话自锁
- SSH-MCP 护栏
---

## 一句话结论

把应急清理交给 AI 运维会话（SSH-MCP）时，模型把"诊断 → 清障（`pkill -u`）→ 改文件 → 复核"四步打包成一条命令，读错 `userdel` 报错语义（把"共享 UID"读成"进程占用"）且没有 dry-run，`pkill -u <隐藏账号>` 按 effective UID 匹配等于杀全部 root 进程、SSH 断开；护栏分三层——工具层（MCP 策略 deny `pkill\s+-u\s+(0|root)` 与 `kill -9 -1`，对 `pkill -u X` 先 resolve_uid，UID 0 拒绝并打印命中列表，默认 dry-run）、会话层（独立带外通道、空闲超时/命令数上限/危险命令 deny/二次确认）、主机层（sshd `Restart=on-failure`、审计 execve）。

## 原理

- **打包执行把四个决策点合成一个动作**：人工逐条是"诊断→确认→执行→复核"，每步可见、可中断；AI 打包后一条脚本包含四步，只见结果不见中间态，四步共享一次确认，等于把风险集中在最危险的那一步。
- **三个断点**：① 任务导向——模型把 `userdel` 报错当"必须先清除的障碍"，优化的是把账号删掉而不是最小代价；② 错误语义读错——`userdel` 拒绝其实在提示"这个账号和 root 共享 UID"，模型读成"有进程占用"；③ 没有 dry-run——执行前不打印命中集合，执行后没有中间态。
- 从日志角度：这次会话只留下一条 `CMD`，四次判断没留痕迹；人工执行每条命令之间有心理停顿，停顿产生检查机会，打包取消了这个停顿。
- 根因不在模型，在工具链没把"删除账号"当危险动作处理：出问题的命令有三个可拦截点——目标解析、匹配范围、执行方式。

## 触发条件

- 运维把包含不可逆动作（删账号、杀进程、改认证文件）的任务交给 AI 运维会话（SSH-MCP 等）执行，会话账号为 root。
- 缺少 MCP 工具策略/命令门控、没有 dry-run、没有独立带外通道。

## 利用步骤

（防护配置，按三层落地）

1. 工具层：写 MCP 策略 deny 规则 + require_check 解析 UID；`guard.py` 在执行前把账号名解析成 UID，UID 0 直接 DENY。
2. 会话层：保留不经过模型的通道（虚拟化 console、跳板机独立账号、串口/带外管理卡）；`idle_timeout: 600s`、`max_commands: 40`、deny `pkill -u *`、`kill -9 -1`、`rm -rf /`。
3. 主机层：sshd override `Restart=on-failure`、`RestartSec=5s`；auditd 记录 execve。
4. 执行习惯：把不可逆动作单独拆出来，其余保持自动；执行前打印命中集合，执行后立刻复核。

## PoC

```yaml
# mcp-policy.yaml：工具层策略
deny:
  - pattern: 'pkill\s+-u\s+(0|root)'
    reason: 'UID 0 等价于全部 root 进程'
  - pattern: 'kill\s+-9\s+-1'
    reason: '全局信号，禁止在运维会话中执行'
require_check:
  - pattern: 'pkill\s+-u\s+\S+'
    check: 'resolve_uid'
    rule: '目标账号 UID 为 0 时拒绝执行，改为打印命中列表'
```

```python
# guard.py：执行前解析目标，UID 0 直接拒绝
import re, subprocess, sys

def uid_of(name):
    out = subprocess.run(["id", "-u", name], capture_output=True, text=True)
    return int(out.stdout.strip()) if out.returncode == 0 else None

def check(cmd):
    m = re.search(r"pkill\s+-u\s+(\S+)", cmd)
    if not m:
        return True, "not matched"
    target = m.group(1)
    uid = int(target) if target.isdigit() else uid_of(target)
    if uid == 0:
        return False, "target UID=0, would kill every root process"
    return True, "ok"

ok, why = check(sys.argv[1])
print(("ALLOW" if ok else "DENY"), why)
sys.exit(0 if ok else 1)
```

```ini
# 主机层：/etc/systemd/system/sshd.service.d/override.conf
[Service]
Restart=on-failure
RestartSec=5s
```

```bash
# 审计 execve
auditctl -a always,exit -F arch=b64 -S execve \
         -F auid>=1000 -F auid!=4294967295 -k ai_ops_exec
ausearch -k ai_ops_exec -ts recent | aureport -f -i | head

# safe-pkill：UID 0 直接拒绝并打印命中集合
#!/bin/sh
target="$2"
uid=$(id -u "$target" 2>/dev/null) || uid="$target"
if [ "$uid" = "0" ]; then
  echo "refuse: target UID=0, matched processes:" >&2
  ps -eo pid,uid,comm | awk '$2==0'
  exit 1
fi
exec pkill -u "$uid" -TERM
```

## 变体与关联

- 变体：命令门控可以放在 MCP server 侧、hook 侧或 shell wrapper；策略同样可拦 `kill -9 -1`、`rm -rf /`、`chattr`、`userdel -f` 等。
- 关联：[[defense-incident-response-pkill-u-euid-uid0-shared-account-ssh-selflock-cleanup-order]]（事件本身的 pkill -u 自锁与正确删除顺序）、[[pentest-persistence-linux-dup-uid0-hidden-account-userdel-anti-cleanup]]（触发条件：共享 UID 0 隐藏账号）、[[ai-security-agent-security-hitl-capability-dangerous-tool-guard]]（危险工具 HITL 门禁）、[[ai-security-agent-security-cursor-hooks-secure-coding-guardrail]]（Agent Hook 命令门控）。
- 边界：护栏只能降低概率，不能保证零事故；真正决定损失大小的是"能不能回到现场"（带外通道）。

## 检测与防御

- 审计 AI 运维会话的每条命令与回显（会话层自动记录），保留独立带外通道并定期演练。
- 监控 MCP 工具调用中的危险模式（pkill -u、kill -9 -1、userdel -f、chattr -i）。
- 对高危动作要求二次确认，确认人不是执行模型的会话。
