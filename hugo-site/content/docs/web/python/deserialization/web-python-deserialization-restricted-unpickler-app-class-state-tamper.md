---
id: web-python-deserialization-restricted-unpickler-app-class-state-tamper
title: RestrictedUnpickler 只白名单放行应用自身模块：手写 pickle 用 NEWOBJ+BUILD 的 slotstate setattr 改 `game` 类属性，覆盖 curr_ticket 绕过猜数字校验
type: scenario
domain: web
path: web/python/deserialization
technique: restricted-unpickler-app-class-state-tamper
tags:
- python
- pickle
- deserialization
- restricted-unpickler
- opcode
- build
- newobj
- setattr
- validation-bypass
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1284
  verified_at: '2026-12-15T03:53:19+08:00'
  notes: 已对照原文图 02/03 核对：RestrictedUnpickler.find_class 白名单（guess_game 模块且 name 不含双下划线）、手工 payload 字节一致、BUILD 二元组 slotstate 对类 setattr curr_ticket 的解读合理；无 sources 字段；未实机复现。
url: /docs/web/python/deserialization/web-python-deserialization-restricted-unpickler-app-class-state-tamper/
draft: false
kb_aliases:
- RestrictedUnpickler 业务类绕过
- BUILD slotstate setattr 类属性
- curr_ticket 覆盖
- pickle 手写 payload 改状态
- 白名单内的状态篡改
- guess_game pickle
---

## 一句话结论

`RestrictedUnpickler` 只在 `find_class` 里限制“能取外部模块的类”（原文：`module[0:10]=="guess_game"` 且 `name` 不含 `__` 才放行），这阻止了 `os.system` 类 gadget，却挡不住**只用被放行的业务类本身**做状态篡改：手写一条 protocol 4 pickle，先 NEWOBJ 一个 `Ticket` 并用 SETITEM+BUILD 把 `number` 设成 6，再用 `DICT` + `TUPLE2` 组成 `(None, {'curr_ticket': Ticket(6)})` 作为 BUILD 的 state——BUILD 的 slotstate 分支会对 `game` 类做 `setattr(game, 'curr_ticket', Ticket(6))`；最后再 NEWOBJ 一个 `Ticket(number=6)` 作为返回值。服务端校验时拿到的都是攻击者定的 6，10 轮全中，无需任何 `__` 属性或危险函数。

## 原理

- **find_class 白名单只限“类从哪来”**：`RestrictedUnpickler.find_class` 逻辑为 `if "guess_game" == module[0:10] and "__" not in name: return getattr(sys.modules[module], name)`，其余一律 `UnpicklingError`。它不限制 opcode 的组合，被放行业务类的实例状态照样可被 pickle 摆布。
- **NEWOBJ**（`\x81`）：弹出一个类和一个参数元组，调用 `cls.__new__(cls, *args)` 创建实例，不执行 `__init__`，便于给实例随意填 `__dict__`。
- **SETITEM + BUILD 填实例属性**：`} EMPTY_DICT` + `X 'number'` + `K 6` + `s`（SETITEM）构造 `{'number': 6}`，再 `b`（BUILD）——实例无 `__setstate__` 时 `load_build` 把 state 字典合并进 `inst.__dict__`，得到 `Ticket.number == 6`。
- **关键一步：BUILD 的二元组 state → slotstate → setattr 类属性**：`load_build` 若 state 是二元组 `(state, slotstate)`，会先解包，`state` 为空（`None`）跳过 `__dict__` 合并，然后对 `slotstate` 的每项 `setattr(inst, k, v)`。`inst` 这里是 `GLOBAL guess_game.game` 取到的**类对象**：虽然类 `__dict__` 是只读 mappingproxy（不能下标赋值），但 `setattr(cls, ...)` 是允许的，于是 `game.curr_ticket` 被设为攻击者的 `Ticket(6)`（覆盖服务端随机生成的 Ticket）。
- **最后再反序列化一次 Ticket**：流后半段 `GLOBAL Ticket` → NEWOBJ → 同样置 `number=6` → STOP，`loads()` 返回这个 `Ticket(6)` 作为本轮的猜测/输入。
- **为什么不说“绕过 find_class”**：整条链没有逃出白名单——所有 GLOBAL 都是 `guess_game.game` / `guess_game.Ticket`；被利用的是“白名单业务类 + BUILD 状态写入”这一语义，任何“只把 find_class 收紧到业务模块”的防线都会中招。
- **手工构造注意**：原文强调“读懂 pickle 源码手工构造”；`q`（BINPUT）在原文 payload 里对同一个 memo 键重复使用（`q\x00` 两次），CPython 的 `_pickle` 会覆盖 memo 键，可正常加载。

## 触发条件

- 服务端用 `RestrictedUnpickler`/`find_class` 只放行应用自己的模块（或放行某业务模块前缀），且业务模块里有可被序列化构造的类与可被校验读取的类级/实例属性。
- pickle 入口接受原始字节（不是 JSON 包装、不额外 base64 + 长度限制）。
- 业务逻辑在校验前/后依赖被篡改的类属性或实例字段（如猜数字游戏用 `game.curr_ticket` 比对）。

## 利用步骤

1. 阅读 `RestrictedUnpickler.find_class` 确认白名单：原文只允许 `guess_game` 模块且 `name` 不含 `__`。
2. 列出白名单模块里的类及其属性（`game`、`Ticket`；`Ticket` 有 `number`）。
3. 手写 payload：`GLOBAL game` → `NONE` → `MARK` → `'curr_ticket'` → `Ticket` 实例（NEWOBJ，`{'number':6}` BUILD）→ `DICT` → `TUPLE2` → `BUILD`（slotstate 给 game 类 setattr `curr_ticket`）；接 `GLOBAL Ticket` → NEWOBJ → `{'number':6}` → `BUILD` → STOP。
4. 循环 10 轮把同一 payload 发过去（每轮重置 `curr_ticket` 为 6 并返回 6），校验全中拿到 flag。

## PoC

原文手工构造的 payload（协议 4）：

```python
ticket = b"\x80\x04cguess_game\ngame\nN(S'curr_ticket'\ncguess_game.Ticket\nTicket\nq\x00)\x81q\x01}q\x02X\x06\x00\x00\x00numberq\x03K\x06sbd\x86bcguess_game.Ticket\nTicket\nq\x00)\x81q\x01}q\x02X\x06\x00\x00\x00numberq\x03K\x06sb."
```

结构解读（pickletools 视角）：

```
GLOBAL guess_game.game          # 被放行的业务类
NONE
MARK
STRING 'curr_ticket'
GLOBAL guess_game.Ticket
EMPTY_TUPLE NEWOBJ              # Ticket 实例
EMPTY_DICT 'number' 6 SETITEM BUILD   # number = 6
DICT                            # {'curr_ticket': Ticket(6)}
TUPLE2                          # (None, {'curr_ticket': Ticket(6)})
BUILD                           # slotstate -> setattr(game, 'curr_ticket', Ticket(6))
GLOBAL guess_game.Ticket
EMPTY_TUPLE NEWOBJ
EMPTY_DICT 'number' 6 SETITEM BUILD
STOP                            # 返回 Ticket(6)
```

## 变体与关联

- 白名单外逃逸类手法（getattr / numpy / reentry）见 [[web-python-deserialization-restricted-unpickler-getattr-bypass]]、[[web-python-deserialization-restricted-unpickler-numpy-loadtxt-file-read]]、[[web-python-deserialization-pickle-loads-reentry-binbytes-bypass]]。
- GLOBAL 模块 + BUILD 篡改全局变量的通用卡：[[web-python-deserialization-pickle-global-module-state-tamper-bypass]]（同为“不逃白名单、改状态”的思路，但对象是模块 `__dict__`；本卡是对**类对象**走 BUILD 二元组 slotstate 的 setattr 路径）。
- pickle opcode 原语（GLOBAL/INST/OBJ/REDUCE/SETITEM/SETATTR/STOP）见 [[web-python-deserialization-pker-opcode-primitives]]。
- BUILD 的 `__setstate__`/NEWOBJ 利用见 [[web-python-deserialization-pickle-build-setstate-newobj-instance-rce]]。

## 检测与防御

- 检测：白名单模块内出现 pickle BUILD 的二元组 state（slotstate）/字段被改写场景；反序列化后业务状态与先前不一致；payload 中 `N(` `d` `\x86` `b` 组合。
- 防御：不要只把 find_class 收紧到业务模块——白名单内业务类本身也必须是“可安全反序列化”的（避免可变类属性被校验依赖）；更稳妥是用 JSON 等数据格式、或对反序列化结果做结构化校验；关键状态不放可被 pickle 修改的类属性；必要时用 `pickle.Unpickler` 子类重写 `load_build` 拒绝类对象 slotstate。
