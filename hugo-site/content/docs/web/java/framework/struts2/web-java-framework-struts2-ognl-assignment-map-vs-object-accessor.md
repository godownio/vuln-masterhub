---
id: web-java-framework-struts2-ognl-assignment-map-vs-object-accessor
title: OGNL 赋值走哪条 Accessor 决定沙箱开关能否翻转：#context[...] 经 XWorkMapPropertyAccessor 原样 map.put（数组不解包），#_memberAccess 属性经 ObjectAccessor 反射 setter 会把数组参数拆成单元素
type: scenario
domain: web
path: web/java/framework/struts2
technique: struts2-ognl-assignment-map-vs-object-accessor
tags:
- java
- struts2
- ognl
- xwork
- accessor
- securitymemberaccess
- payload-construction
- sandbox-bypass
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1514
  verified_at: '2026-12-22T07:45:13+08:00'
  notes: 已对照原文问题3核对：denyMethodExecution 在 OgnlContext.values（HashMap）经 XWorkMapPropertyAccessor 直接 map.put、数组原样赋值且 [0] 只是字符串 false 导致失败；allowStaticMethodAccess 在 OgnlValueStack.securityMemberAccess 对象属性经 ObjectAccessor 反射 setAllowStaticMethodAccess 可拆数组为单元素；互换实验结论与原文一致；dedup_review 成立（既有 S2-005 卡不含 accessor 语义内容，final 反射卡版本与机制不同）；PoC 未本机执行
url: /docs/web/java/framework/struts2/web-java-framework-struts2-ognl-assignment-map-vs-object-accessor/
draft: false
kb_aliases:
- OGNL 赋值模型不可互换
- allowStaticMethodAccess 赋值模型
- denyMethodExecution 赋值模型
- XWorkMapPropertyAccessor 原样 map.put 数组
- ObjectAccessor 反射 setter 拆数组元素
- S2-005 两个开关 payload 写法
---

## 一句话结论

Struts2 的 OGNL 沙箱有两个开关：`denyMethodExecution` 在 OgnlContext 的 HashMap 里（`#context[...]` 赋值，走 XWorkMapPropertyAccessor，直接 `map.put`）；`allowStaticMethodAccess` 在 OgnlValueStack 的 SecurityMemberAccess 对象里（`#_memberAccess[...]` 赋值，走 ObjectAccessor，反射调用 setter）。两者赋值模型不能互换：给 context map 的键赋 HTTP 参数数组时数组会被原样 put（`[0]` 只是字符串），而反射 setter 能把数组参数拆成单元素——所以 `denyMethodExecution` 不能照 `allowStaticMethodAccess` 的写法直接赋值，要先算出真正的 Boolean 对象再赋。

## 原理

- **两个开关存放位置不同**（原文问题 3）：
  - `denyMethodExecution` 存在于 `OgnlContext.values`（即对外暴露的 context 本身，HashMap）中；
  - `allowStaticMethodAccess` 存在于 `OgnlValueStack.securityMemberAccess`（与 context 同级，可用 `#_memberAccess` 取到）对象中。
- **赋值走的 Accessor 不同**：
  - `denyMethodExecution` 的 accessor 是 `XWorkMapPropertyAccessor` 类型：赋值就是对 context 执行 `map.put()`。当 value 是数组（请求参数在这里是数组）时，会原样把数组 put 进去，`[0]` 元素只是字符串 “false”，开关没有拿到期望的 Boolean → 失败。
  - `allowStaticMethodAccess` 的 accessor 是 `ObjectAccessor` 类型：赋值即通过反射调用对应的 `setAllowStaticMethodAccess()` 方法；传入的数组参数刚好能被正常拆解成其中的单个元素 → 成功。
- **原文的互换实验**：将 `allowStaticMethodAccess` 参照 `denyMethodExecution` 模型改写，执行成功；将 `denyMethodExecution` 参照 `allowStaticMethodAccess` 模型改写，执行失败（原因即上面的 accessor 差异）。
- **实践含义**：给 `#context[...]` 这类 map 键赋值，要先把值算成真正的对象（如 `#foo=new java.lang.Boolean(false)` 再 `=#foo`）；给对象属性（`#_memberAccess` 的字段）赋值可以直接 `=true` 走 setter。

## 触发条件

- 目标为 xwork/Struts2 的参数名 OGNL 注入（原文调试环境 struts2-core-2.1.8.1 / xwork-core-2.1.6 / ognl-2.7.3，即 S2-005 一代）。
- 注入点通过 HTTP 参数把值传给 OGNL 赋值表达式（请求参数值以数组/字符串形式进入 value）。
- 需要改写 OgnlContext 中的 `xwork.MethodAccessor.denyMethodExecution` 或 `#_memberAccess` 的 `allowStaticMethodAccess` 等开关。

## 利用步骤

1. 明确要改写的开关落在哪：`denyMethodExecution` → OgnlContext map（键 `xwork.MethodAccessor.denyMethodExecution`）；`allowStaticMethodAccess` → `#_memberAccess` 对象属性。
2. 开关在 context map 中时：先构造 Boolean 对象再赋值，例如 `(#foo=new java.lang.Boolean(false))` 后用 `#context['xwork.MethodAccessor.denyMethodExecution']=#foo`（配合 `(one)(two)` 括号链把字符串表达式二次求值）。
3. 开关在对象属性上时：直接 `#_memberAccess['allowStaticMethodAccess']=true`。
4. 不要把 `denyMethodExecution` 按 `allowStaticMethodAccess` 的写法直接赋请求参数值——数组会被 map 原样存下，开关不生效。

## PoC

原文 S2-003 / S2-005 PoC 中的对应片段（示意，`\u0023` 解码为 `#`、`\u003d` 解码为 `=`）：

```text
# denyMethodExecution 所在的 context map：值需是对象（#foo=new java.lang.Boolean(false)）
('\u0023context[\'xwork.MethodAccessor.denyMethodExecution\']\u003d\u0023foo')(\u0023foo\u003dnew\u0020java.lang.Boolean(false))

# allowStaticMethodAccess 所在的 #_memberAccess 对象属性：走反射 setter，数组参数可拆成单元素
('\u0023_memberAccess[\'allowStaticMethodAccess\']')(meh)=true
```

说明：以上取自原文 S2-003/S2-005 PoC 的相应片段；互换实验只见于原文文字（“参照…模型改写”），原文未贴出改写后的完整请求。

## 变体与关联

- 关联 [[web-java-framework-struts2-s2-005-memberaccess-allowstatic-bypass]]：S2-005 的完整利用链与四参数 PoC；本卡解释其中两个开关赋值写法为何不可互换。
- 关联 [[web-java-framework-struts2-s2-003-unicode-hash-param-name-ognl-rce]]：S2-003 的 `#context[...]=#foo` 写法来源。
- 关联 [[web-java-expression-ognl-asteval-one-two-double-evaluation]]：payload 中用 `('...')(...)` 括号链绕过字面字符检测并二次求值。
- 边界：accessor 行为来自原文在 struts2-core-2.1.8.1 / xwork-core-2.1.6 的调试；更高版本的 SecurityMemberAccess / OgnlUtil 结构不同，不要直接套用。

## 检测与防御

- 检测：参数名/值中出现 `xwork.MethodAccessor.denyMethodExecution`、`_memberAccess`、`allowStaticMethodAccess`、`java.lang.Boolean` 等 OGNL 特征。
- 防御：升级 Struts2、参数名白名单、收敛 OGNL 求值入口；本卡只是 payload 构造细节，根治仍靠补丁与白名单。
