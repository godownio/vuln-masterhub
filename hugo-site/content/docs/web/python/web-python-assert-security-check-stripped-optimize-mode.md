---
id: web-python-assert-security-check-stripped-optimize-mode
title: Python 用 assert 实现的安全检查在 -O/PYTHONOPTIMIZE 下被剥除：错误凭据直接通过鉴权
type: scenario
domain: web
path: web/python
technique: python-assert-stripped-optimize-mode-auth-bypass
tags:
- web
- python
- cpython
- assert
- optimize-mode
- auth-bypass
- code-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1167
  verified_at: '2026-12-13T15:31:50+08:00'
  notes: 已对照原文与图片01核对：普通模式抛AssertionError与-O下直接Welcome,123!对比一致；PYTHONOPTIMIZE等价、探测与防御描述合理
url: /docs/web/python/web-python-assert-security-check-stripped-optimize-mode/
draft: false
kb_aliases:
- python -O 绕过
- PYTHONOPTIMIZE 断言跳过
- __debug__ False
- assert 鉴权绕过
- 断言式安全检查失效
- assert 不执行
---

## 一句话结论

当 Python 应用把鉴权/权限/输入校验写成 `assert` 语句（如 `assert user == "admin" and password == "secure_password"`）时，一旦服务以优化模式运行（`python -O`、`python -OO` 或环境变量 `PYTHONOPTIMIZE=1`），CPython 在编译期就会剥除所有 `assert`，检查完全不执行——任意错误凭据都能通过并走到后续业务逻辑；演示中 `python3 demo1.py` 对错误密码抛 AssertionError，而 `python3 -O demo1.py` 直接输出 "Welcome, 123!"。

## 原理

- **assert 是编译期特性**：CPython 在优化模式（`-O`，优化级别 1）下编译字节码时，遇到 `assert` 语句直接不生成代码，同时把 `__debug__` 置为 False；`-OO` 还会额外去掉 docstring。也就是说优化模式下该语句不仅不生效，连求值都不发生。
- **优化模式常见于"性能优化"部署**：镜像/启动脚本/打包工具为了让服务"运行更快、内存更少"可能加 `-O`，或设置 `PYTHONOPTIMIZE=1`；攻击者通常不控制该开关，但一旦目标如此运行，代码里所有断言式检查全部消失。
- **为什么危险**：`assert` 语义上只用于调试断言，不适合做安全检查；一旦被用于身份验证、权限判断、长度/范围校验、文件路径校验等安全逻辑，就形成"检查依赖运行参数"的隐性开关——开关一开（优化），检查蒸发。
- **与异常处理的差别**：`if not cond: raise ...` 在任何模式下都存在；`assert` 只在 `__debug__` 为 True 时存在。演示对比：普通模式 `python3 demo1.py` 输入 123/123 → `AssertionError: Authentication failed!`；优化模式 `python3 -O demo1.py` 同样输入 → `Welcome, 123!`。
- **探测方式**：审计源码中的 `assert` 是否出现在安全关键路径（登录/注册/权限/上传/命令构造前的校验）；再看部署启动命令与 `PYTHONOPTIMIZE` 环境变量、`sys.flags.optimize` 是否非 0。

## 触发条件

- 目标应用把安全关键检查（认证、授权、输入/长度/路径校验等）实现为 `assert` 语句。
- 应用实际以优化模式运行：启动命令含 `-O`/`-OO`，或环境变量 `PYTHONOPTIMIZE` 为非 0 值（等价于优化级别）。
- 检查被剥除后，后续代码路径仍然可达（例如 assert 只做"门禁"，后面才是业务逻辑），且没有其它等价的显式检查。

## 利用步骤

1. 代码审计/黑盒探测：源码中搜索 `assert `，重点看登录、权限、参数校验等位置；黑盒时观察应用对异常输入是否返回断言错误信息（FAILED assertion 等）以确认使用 assert。
2. 判断运行模式：查看容器启动命令、systemd unit、Dockerfile、环境变量 `PYTHONOPTIMIZE`、进程参数是否带 `-O`；也可以在获取任意代码执行后用 `sys.flags.optimize` 验证。
3. 在优化模式下绕开检查：例如登录时随意填写用户名/密码，`assert user == ... and password == ...` 不执行，直接进入"已认证"分支。
4. 对输入校验类 assert，可用任意非法/超长/穿越输入穿过检查，进入后续拼接/命令/文件操作，再由下游行为决定最终危害。

## PoC

```python
# demo：
def authenticate_user(user, password):
    assert user == "admin" and password == "secure_password", "Authentication failed!"
    print(f"Welcome, {user}!")

authenticate_user(input("Enter username: "), input("Enter password: "))

# 普通模式：错误凭据 → AssertionError: Authentication failed!
#   $ python3 demo1.py  (输入 123/123) → Traceback ... AssertionError: Authentication failed!
# 优化模式：同一输入直接通过
#   $ python3 -O demo1.py  (输入 123/123) → Welcome, 123!
```

```bash
# 等价的优化开关：
python3 -O  demo1.py
python3 -OO demo1.py
PYTHONOPTIMIZE=1 python3 demo1.py
# 代码内可验证：python3 -O -c "import sys; print(sys.flags.optimize, __debug__)"  # 1 False
```

## 变体与关联

- 变体：`-OO` 同时去掉 docstring，进一步影响依赖 `__doc__` 的逻辑；`PYTHONOPTIMIZE` 可被 systemd/容器环境注入，效果同 `-O`。
- 变体：用 `assert` 做类型/长度校验（如 `assert len(data) < 0x100`），优化模式下变成无校验，可衔接栈/堆溢出或越界写入类漏洞。
- 关联：其他"检查被运行/环境开关旁路"的思路（debug 模式、UNSAFE 开关）可归入"安全控制依赖运行配置"一类；修复参照 [[web-python-framework-flask-werkzeug-debug-pin-forgery]] 中"不要把安全边界交给调试设施"的思路。
- 边界：若部署未开启优化模式（`sys.flags.optimize == 0`），assert 正常执行，该绕过不成立；但依赖"生产不会开 -O"本身就是风险。

## 检测与防御

- 代码层：安全关键检查一律用显式 `if ...: raise/return`，禁止用 `assert` 做鉴权、权限、输入与边界校验；CI 中可用 `python -O` 跑安全测试，检测断言消失导致的逻辑差异。
- 部署层：审计启动命令与 `PYTHONOPTIMIZE` 环境变量，避免在承载安全逻辑的服务上开启优化模式；同时确保断言类错误信息不在响应中暴露内部逻辑。
- 检测：监控带 `-O`/`PYTHONOPTIMIZE` 的 Python 服务进程；对"错误凭据仍返回成功"的登录行为做异常告警与基线比对。
