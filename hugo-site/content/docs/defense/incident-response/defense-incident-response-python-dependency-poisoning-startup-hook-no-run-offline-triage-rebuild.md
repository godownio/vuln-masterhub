---
id: defense-incident-response-python-dependency-poisoning-startup-hook-no-run-offline-triage-rebuild
title: Python 依赖投毒（启动钩子）应急处置：先断网并禁跑目标环境 python/pip list/show/uninstall（二次触发），宿主机只读离线取证（.pth/sitecustomize.py/残留子进程），销毁重建而非就地降级，静态凭据轮换与 OIDC/托管身份 24h+ 云侧审计
type: scenario
domain: defense
path: defense/incident-response
technique: python-dependency-poisoning-startup-hook-no-run-offline-forensics-rebuild-credential-rotation
tags:
- defense
- incident-response
- supply-chain
- python
- pth
- startup-hook
- credential-rotation
- oidc
- ci-cd
- forensics
cve: []
severity: high
confidence: high
status: draft
affected_versions: 某 LLM 网关库 1.107.0；某 Agent 编排框架 1.26.1、1.26.2（恶意发布版本）
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/defense/incident-response/defense-incident-response-python-dependency-poisoning-startup-hook-no-run-offline-triage-rebuild/
draft: false
kb_aliases:
- Python 依赖投毒应急
- 禁止运行 python pip
- pip uninstall 二次触发
- 只读离线取证
- 销毁重建 而非就地降级
- 静态凭据轮换
- OIDC 联邦身份 云侧审计
- 启动钩子 排查
---

## 一句话结论

确认 Python 依赖被投毒（`.pth`/`sitecustomize` 启动钩子）后，第一时间断网并禁止在目标环境运行 `python`、`pip list/show/uninstall`（`pip` 也是同一解释器进程，`site` 初始化早于卸载逻辑，卸载成功也会二次触发钩子）；改用宿主机工具只读离线取证（`find`/`grep`/`sha256sum`/`ps` 或镜像只读层，查 lockfile、`.pth`、`sitecustomize.py`、PPID=1 的残留子进程）；清理缓存后从干净基础镜像**销毁重建**而非就地降级；凭据侧在干净机器轮换静态密钥与模型 API Key，并核查覆盖受影响时间窗口（必要时扩大到 24 小时以上）的 OIDC/托管身份签发与异常 IP 登录审计，必要时临时收敛联邦角色权限。

## 原理

- **为什么禁运行**：`site` 初始化发生在解释器启动阶段，早于 `-c`/脚本/`pip` 逻辑 → 任何 `python`/`pip` 进程都可能触发钩子；`-I` 不拦 venv 的 `.pth`，`-S` 才拦；`pip uninstall` 成功 ≠ 未触发（实验室：卸载后 `trigger.log` 新增 `cmd=['.../pip','uninstall','-y','demo-agent']` 记录）。
- **为什么离线取证**：钩子可 `fork()+setsid()` 脱离并写锁文件；文件被删后子进程仍存活（PPID 1）→ 取证要查残留进程；不能运行目标解释器，以免再次触发或被反取证。
- **为什么销毁重建**：投毒 wheel 可能残留在本地与私有代理缓存；就地降级（`pip install` 旧版本）本身也是 Python 进程，仍会触发钩子；应清理缓存后从干净基础镜像重建，并锁定已知安全版本与哈希。
- **为什么凭据要同步处置**：删包、轮换静态密钥不能让已签发的短期令牌失效；OIDC 身份断言能否换成访问令牌取决于云侧信任关系；访问令牌有有效期、资源权限与撤销机制；需同步核查云身份平台、云资源审计与异常来源 IP。
- **实验室驻留证据**：`fork()+setsid()` 的休眠子进程写入 `sleeper.pid`；`ps -p <pid> -o pid,ppid,command` 显示 PPID 1；删除 `.pth`/`.py` 后进程仍在，最后 `kill -TERM` 清理。
- **处置顺序**：断网禁运行 → 只读离线取证 → 静态审计（见 detection 卡）→ 销毁重建 → 凭据与联邦身份处置 → 收尾。

## 触发条件

- 确认或怀疑环境中安装/运行过被投毒依赖（`.pth` 启动钩子已落盘，或已知恶意版本被拉入）；
- 受影响环境可能是开发机、CI Runner、容器/镜像或构建机；
- 环境中存在模型 API Key、云凭据、CI 凭据或 OIDC/托管身份权限。

## 处置步骤

1. **先断网、禁运行**：隔离受影响主机、容器或 CI Runner 的出网权限；禁止直接运行目标环境的 `python`、`pip list`、`pip show`、`pip uninstall`（也不要跑 `pytest` 等任何会启动该解释器的命令）。
2. **只读离线取证**：用宿主机 `find`、`grep`、`sha256sum`、`ps` 或容器镜像只读层，检查 lockfile、`.pth`、`sitecustomize.py`、`*.dist-info/RECORD`，以及异常残留子进程（PPID 1、setsid、`/tmp` 锁文件、轮询进程）。
3. **静态审计**：对已安装 `site-packages` 与缓存中的 `.whl` 做四类检查（见 [[defense-detection-python-startup-hook-pth-sitecustomize-wheel-static-audit]]），确认影响范围。
4. **销毁重建而非就地降级**：清理本地与私有代理缓存中的异常 `.whl`；从干净基础镜像重新构建环境；锁定已知安全版本与哈希。
5. **凭据与联邦身份同步处置**：在干净机器上轮换所有暴露的静态凭据与模型 API Key；针对具备 OIDC/托管身份权限的 CI 与云主机，核查覆盖可能受影响时间窗口（必要时扩大至 24 小时以上）的云侧身份签发与异常 IP 登录审计日志，必要时临时收敛或禁用联邦角色权限。
6. **收尾**：结束残留子进程（`kill -TERM`）；记录时间线；把该 `.pth`/游离顶层 `.py` 特征加入静态扫描规则。

## PoC

```bash
# 只读找启动钩子（不启动目标解释器）
find / -path '*/site-packages/*.pth' -type f 2>/dev/null | xargs -r grep -nE '^import[[:blank:]]'
find / -path '*/site-packages/*' \( -name sitecustomize.py -o -name usercustomize.py \) -type f 2>/dev/null
# 残留子进程（PPID=1 / 已脱离会话）
ps -eo pid,ppid,pgid,sid,cmd | awk '$2==1 || $4!=$3'
# 只读哈希留证
sha256sum <pth_file> <py_file>
# 清理残留休眠子进程（实验室示例）
kill -TERM "$(cat /tmp/pth_lab/sleeper.pid)"
```

```bash
# 反例：为什么不能在受感染环境里执行这些
pip list            # 启动解释器 → 触发钩子
pip show <pkg>      # 同上
pip uninstall -y <pkg>   # 卸载成功但 site 初始化已先触发钩子（实验室 trigger.log 再次出现）
```

## 变体与关联

- [[ai-security-supply-chain-pypi-wheel-root-pth-startup-hook-zero-diff-audit-bypass]]：被处置的投毒手法
- [[defense-detection-python-startup-hook-pth-sitecustomize-wheel-static-audit]]：只读离线静态审计
- [[defense-hardening-cicd-dependency-supply-chain-lockfile-cooldown-static-gate-oidc-isolation]]：事前加固
- [[cloud-cicd-ci-oidc-id-token-federation-imds-managed-identity-theft]]：凭据侧（OIDC 断言/托管身份令牌）的风险与处置
- ai-security/supply-chain 下既有的 .pth 窃密后门事件卡（id 含产品名，不复写）：同类投毒事件（凭据窃取 + K8s 后门）

## 检测与防御

- 事前：CI/CD 加固（锁文件 + SHA-256、制品冷却期、离线静态门禁、`id-token: write` 最小化、限制 Runner 出网与元数据访问）见 hardening 卡；
- 事中：把「禁止运行目标环境 python/pip」作为第一处置原则，离线取证；
- 事后：对 `site-packages` 根目录文件做哈希基线，持续监控新增 `.pth`/`sitecustomize.py`/游离顶层 `.py`。
