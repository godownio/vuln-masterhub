---
id: web-python-recursive-merge-function-kwdefaults-pollution
title: Python 递归合并污染函数 __kwdefaults__：篡改关键字默认参数伪造返回值绕过业务校验
type: scenario
domain: web
path: web/python
technique: python-merge-pollution-function-kwdefaults
tags:
- python
- class-pollution
- attribute-pollution
- function-object
- kwdefaults
- json-merge
- flask
- business-logic-bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1160
  verified_at: '2026-12-13T13:40:30+08:00'
  notes: 已对照原文与图14核对：__init__ __globals__ heaven create __kwdefaults__ 载荷及回显一致；与既有递归合并类污染卡为不同污染目标，非重复
url: /docs/web/python/web-python-recursive-merge-function-kwdefaults-pollution/
draft: false
kb_aliases:
- __kwdefaults__ 污染
- 函数关键字默认参数篡改
- merge 污染函数默认值
- __init__.__globals__ 到函数对象
- 伪造函数返回值
---

## 一句话结论

当 Python 应用的递归合并入口（`hasattr` + `getattr` + `setattr`）允许双下划线键时，攻击者可沿 `__init__.__globals__` 从实例一路走到模块内的函数对象，把它的 `__kwdefaults__` 字典改成攻击者选定的关键字默认参数；此后调用方只要没有显式传参，该函数就会按污染后的默认值运行——本例把“已被删除”的关键数字重新伪造出来，并用它解锁了后续 SSTI 的黑名单清除逻辑。

## 原理

- **函数对象保存默认值的位置**：Python 函数的 keyword-only 参数默认值存放在 `__kwdefaults__` 这个普通 dict 中（位置参数默认值在 `__defaults__` tuple 中）。调用时若未传对应关键字参数，解释器直接取这里的值，因此改写它等价于改写函数行为，无需碰源码或字节码。
- **递归合并可达函数对象**：脆弱 merge 的分支是 `hasattr(dst, k) and type(v) == dict → merge(v, getattr(dst, k))`。从服务端对象出发：
  - `__init__` 是实例的绑定方法；绑定方法在自身属性查找失败时会把查找转发给底层函数对象，所以 `instance.__init__.__globals__` 能拿到定义模块的全局命名空间字典；
  - 在 `__globals__` 字典里 `dst.get("<模块名>")` 命中模块对象，继续递归；
  - 模块上的函数（如 `heaven.create`）是函数对象，`hasattr(f, "__kwdefaults__")` 为真且其值是 dict，递归分支最终把攻击者 JSON 的键值写进该 dict。
- **为什么能骗过业务判断**：示例函数用 `confirm`（默认为 False）与 `"lucky_number" in create.__kwdefaults__` 两个条件决定是否返回“幸运数字”。污染后 `confirm` 被写成真值、`lucky_number` 键存在，函数在调用方未显式传 `confirm` 时返回攻击者指定的数字；该数字随后被提交到 `/check`，触发“清空黑名单”逻辑，打开 SSTI 通道。
- **为什么值得单列**：与直接污染模块全局变量不同，这里改的是**函数对象的默认参数**——它跨越“配置读取”与“逻辑分支”，可以让鉴权开关、验证码/口令校验、功能开关等以“默认值”形式存在的判断整体失真，且 JSON 中的字符串/布尔值已足够操纵真值与键存在性。
- **持久性**：修改发生在进程内存，同一 worker 进程后续请求都会受影响；不同进程/worker 需分别命中。

## 触发条件

- 应用存在把用户可控嵌套 JSON 递归合并进对象的入口，且未过滤 `__` 开头/结尾的键（与类污染的入口前提相同）。
- 目标函数可从 `__globals__` 经模块属性到达（模块级函数或类方法），且其 keyword-only 默认参数参与安全/业务判断。
- 调用点依赖默认值（调用方没有每次显式传参）。
- 需要伪造的值能被 JSON 表达（字符串、数字、布尔、null、嵌套 dict）；若目标参数期望非 JSON 类型，需视 merge 实现决定能否写入。

## 利用步骤

1. 确认 merge 入口与 dunder 可达性：先用 `{"__class__":{"__base__":{...}}}`、`{"__init__":{"__globals__":{...}}}` 之类载荷验证能写入类属性/模块全局。
2. 读源码或借助报错确定目标模块名、函数名与 keyword-only 参数名（即 `__kwdefaults__` 的键）。
3. 构造嵌套 JSON，把 `__kwdefaults__` 下的目标键改成期望的值：布尔开关用任意真值字符串（`"True"`）即可，参与字符串比较的键要写成字符串。
4. 请求会调用该函数的业务接口，函数按污染后的默认值返回伪造结果（本例返回被“删除”的幸运数字）。
5. 用伪造结果通过后续校验，进入被保护的功能（本例：/check 清空 SSTI 黑名单后打模板注入读 flag）。
6. 也可按同一路径污染 `__defaults__`（位置参数默认值，注意它是 tuple）或 `__code__` 等更深的函数属性，视 merge 对 list/tuple 的处理而定。

## PoC

污染载荷（POST JSON）：

```http
POST /magic HTTP/1.1
Host: target
Content-Type: application/json

{"__init__":{"__globals__":{"heaven":{"create":{"__kwdefaults__":{"confirm":"True","lucky_number":"5346"}}}}}}
```

对应的服务端脆弱函数：

```python
def create(kon="Kon", pure="Pure", *, confirm=False):
    if confirm and "lucky_number" not in create.__kwdefaults__:
        return {"message": "no"}
    if confirm and "lucky_number" in create.__kwdefaults__:
        return {"lucky_number": create.__kwdefaults__["lucky_number"]}
    return {"lucky_number": "nope"}
```

污染后调用 `create()`（未传 confirm）即返回 `lucky_number: 5346`；后续 `/check` 用该值清空 SSTI 黑名单，再以 `{% for c in [].__class__.__base__.__subclasses__() %}` 一类模板注入读取 flag。

## 变体与关联

- 目标键变体：`__kwdefaults__`（dict，keyword-only 默认值）、`__defaults__`（tuple，位置默认值）、`__code__.co_consts`（更强但更依赖 merge 对元组的处理）、模块级常量与白名单字典。
- 入口变体：任何 dunder 可达的递归合并/属性路径写入都适用（`hasattr`+`setattr` 递归、`__dict__` 递归、pydash 点路径写入等）。
- 关联：[[web-python-recursive-merge-class-pollution-globals-rce]]（同类 merge 污染，但目标是类属性与模块全局变量，摘要中的提权/改 secret_key/改命令白名单与本卡的“改函数默认参数伪造返回值”是不同污染目标与 PoC）；[[web-python-pydash-set-attribute-path-pollution]]（点路径污染入口）。
- 边界：模块内函数/方法不可达（不在 `__globals__` 属性链上）、merge 过滤 dunder、或调用点每次都显式传参时失效；跨 worker 进程不共享污染。

## 检测与防御

- 根本修复：不要用通用递归合并处理用户输入；改为显式字段白名单/Pydantic 模型并丢弃未声明字段。
- 若必须递归：拒绝所有 `__` 开头/结尾的键；对函数对象、模块对象、类对象的属性写入做额外禁止。
- 设计层面：安全开关（confirm、校验结果、口令）不要以函数默认参数或模块级可变对象承载；关键判断显式取值并每次校验。
- 检测：请求 JSON 中出现 `__kwdefaults__`、`__defaults__`、`__globals__`、`__init__`、`__code__` 等键；运行期审计函数默认值/全局变量被修改；同一进程内校验结果异常返回“本应不存在”的数据。
