---
id: web-python-deserialization-pickle-descriptor-setattr-swallow-bypass
title: pickle 反序列化用描述器协议吞掉权限赋值：把类自身设为 __set__ 使实例成为描述器，业务 privileged=False 被 __set__ 调用吞掉
type: scenario
domain: web
path: web/python/deserialization
technique: pickle-descriptor-setattr-swallow-bypass
tags:
- python
- pickle
- deserialization
- descriptor
- setattr
- bypass
- opcode
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1203
  verified_at: '2026-12-14T01:41:13+08:00'
  notes: 已对照原文描述器段落与2张BH讲稿GIF核对；本地Python3.12复跑卡内payload通过：类属性__set__=类自身后实例成为描述器，业务赋值被吞（__dict__不变）、读取返回描述器真值、not判断为False；并复现dict-state BUILD对类对象抛mappingproxy TypeError，tuple-state(slotstate)路径正确；全程无危险函数调用。
url: /docs/web/python/deserialization/web-python-deserialization-pickle-descriptor-setattr-swallow-bypass/
draft: false
kb_aliases:
- pickle 描述器绕过
- __set__ 描述器提权
- privileged 赋值绕过
- 属性赋值被吞
- descriptor pickle bypass
- pickle 绕过权限属性赋值
---

## 一句话结论

当业务在 `pickle.loads` 之后用「给反序列化出的对象赋低权限值」来降权、随后按该属性判断放行（典型如 `user.privileged = False` 之后才看 `if not user.privileged` 给 flag）时，可以在 pickle 载荷里先把目标类自身赋给它的 `__set__` 属性、使该类实例成为描述器，再构造一个描述器实例挂到类的目标属性上；此后业务对实例该属性的赋值会走描述器协议调用 `__set__`（此处被构造成类构造器，恰好接收两个参数），赋值被吞掉、读取该属性得到描述器实例本身（真值），权限判断被绕过。

## 原理

- **描述器协议**：若类属性 X 的值是带 `__set__`（或 `__get__`/`__delete__`）的对象，则实例执行 `obj.X = v` 时不写 `obj.__dict__`，而是调用 `type(obj).__mro__` 中找到的 X 的 `__set__(obj, v)`；读取 `obj.X` 时若无 `__get__` 则直接返回描述器对象本身。
- **给类设置属性的 pickle 编码**：BUILD（`b`）的 state 若为二元组 `(state, slotstate)`，`state` 为 None 时走 `setattr(inst, k, v)` 的 slotstate 路径，可以对**类对象**设置属性；若 state 直接是 dict，`Class.__dict__` 是只读 mappingproxy 会抛 `TypeError: 'mappingproxy' object does not support item assignment`（已在 Python 3.12 实测）。因此载荷要用 `GLOBAL 类 → MARK → NONE → EMPTY_DICT → MARK → 键/值 → SETITEMS(u) → TUPLE(t) → BUILD(b)` 的形式。
- **两步构造**：
  1. `类.__set__ = 类自身`：类实例查找属性时会命中类属性 `__set__`，该类实例因此满足「有 `__set__`」的描述器条件；
  2. `类.目标属性 = 描述器实例`：把第一步得到的实例挂成类属性，目标属性成为数据描述器。
- **为什么赋值被吞**：业务执行 `user.目标属性 = False` 时调用 `des.__set__(user, False)`；`des.__set__` 在实例上解析为类属性（类对象本身，不是绑定方法），等价于 `类(user, False)`——恰好匹配 `__init__(self, name, group)` 的两个参数，构造成功，赋值被丢弃，实例 `__dict__` 不变。随后读取 `user.目标属性`：类属性是描述器且没有 `__get__`，返回描述器实例（真值），`if not user.目标属性` 恒为假，进入放行分支。
- **不需要危险函数**：全程只用 GLOBAL/BUILD/SETITEMS/INST/REDUCE 构造对象与属性，不调用 `os.system` 等 sink，绕过的是业务对属性赋值的信任，而非执行权限。

## 触发条件

- 存在用户可控的 `pickle.loads`/`Unpickler.load` 入口，`find_class` 放行目标类（或该类可从白名单模块取到）。
- 反序列化之后业务对对象属性赋权限值（如 `privileged=False`、`admin=False`），并仅依据该属性做后续判断。
- pickle 解析允许 BUILD/SETITEMS（协议 0 手写即可）；目标类 `__init__` 的参数个数与描述器 `__set__` 被调用时传入的 `(obj, value)` 两参数兼容（常见两参构造即可）。

## 利用步骤

1. 确定可引用的类名与业务赋值的属性名（如 `User.privileged`），确认 `__init__(self, name, group)` 为两参。
2. 用 tuple-state BUILD 设置 `User.__set__ = User`（slotstate 走 setattr）。
3. `User('des','des')` 实例化描述器，`p0` 存入 memo。
4. 用 tuple-state BUILD 设置 `User.privileged = <memo0>`。
5. 再实例化并返回正常 user 对象；业务 `user.privileged = False` 被描述器吞掉，`if not user.privileged` 为假，读取 flag。
6. 用 `pickletools.dis` 核对栈与 memo：两次 BUILD 的目标都是类对象、state 都是 `(None, slotdict)`，结束时栈只剩返回对象。

## PoC

协议 0 载荷（本地 Python 3.12 实测：`user.privileged = False` 后实例 `__dict__` 不变、`user.privileged` 返回描述器实例、`not user.privileged` 为 False；类名 `__main__.V` 按目标替换）：

```text
c__main__\nV\n(N}(S'__set__'\nc__main__\nV\nutb0
c__main__\nV\n(S'des'\nS'des'\ntRp0\n0
c__main__\nV\n(N}(S'privileged'\ng0\nutb0
c__main__\nV\n(S'u'\nS'u'\ntR.
```

- 第 1 行：`GLOBAL V` → `(N}` 构造 `(None, {})` 骨架 → `S'__set__'` + `GLOBAL V` + `u` 填 dict → `t` 成二元组 → `b` BUILD（slotstate）设置 `V.__set__=V` → `0` 清栈。
- 第 2 行：`GLOBAL V` + `('des','des')` + `tR` 实例化描述器 → `p0` 存 memo0 → `0` 弹栈。
- 第 3 行：同上用 `g0` 取描述器，设置 `V.privileged=des`。
- 第 4 行：实例化正常 `V('u','u')` 并作为返回值。

对应 Python 验证片段：

```python
import pickle, pickletools
class V:
    def __init__(self, name, group):
        self.name = name; self.group = group
payload = (b"c__main__\nV\n(N}(S'__set__'\nc__main__\nV\nutb0"
           b"c__main__\nV\n(S'des'\nS'des'\ntRp0\n0"
           b"c__main__\nV\n(N}(S'privileged'\ng0\nutb0"
           b"c__main__\nV\n(S'u'\nS'u'\ntR.")
user = pickle.loads(payload)
user.privileged = False          # 被描述器吞掉
assert user.privileged is not False and bool(user.privileged)
```

## 变体与关联

- 同系列 CTF find_class 绕过：`web-python-deserialization-pickle-sys-modules-self-rebind`（只放行 sys 时改 `sys.modules`）、`web-python-deserialization-restricted-unpickler-import-hijack-module-getattribute`（空模块白名单劫持 `__import__`）、`web-python-deserialization-restricted-unpickler-getattr-bypass`（放行 getattr 后动态取危险对象）。
- 状态篡改类：`web-python-deserialization-pickle-global-module-state-tamper-bypass`（BUILD 改模块全局变量通过比较校验）——与本卡同属「不调用危险函数、只滥用 pickle 语义改状态」的思路，但本卡改的是类属性并利用描述器协议拦截后续赋值。
- 变体：`__get__` 同样可伪造，让读取属性返回任意假值；`__delete__` 可拦截删除；若业务在赋值后做 `isinstance`/类型校验或从可信存储重新读取权限，则失效。
- 边界：BUILD 被禁用、目标类不可经 `find_class` 引用、`__init__` 参数个数与 `(obj, value)` 不匹配（会抛 TypeError 中断反序列化）、业务在反序列化前已完成权限初始化时本手法不适用。

## 检测与防御

- 检测：pickle 载荷中出现对类对象 BUILD、设置 `__set__`/`__get__`/`__delete__`、或把实例赋到类属性上的 opcode 序列（正常序列化不会这样做）；对 `pickle.loads` 输入做 opcode 级审计与类型白名单。
- 防御：不要反序列化不可信 pickle；`find_class` 双白名单（模块+名字）且不放行业务类/魔术方法名；权限状态不要依赖反序列化对象的属性赋值——在加载后用服务端可信数据重建权限对象，或使用不可变凭据与显式类型校验。
