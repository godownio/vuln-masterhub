---
id: binary-pwn-learnx-cmpgetwordscore-index-oob-read-leak
title: LearnX 控件 CMPGetWordScore 无界索引读：return this[index + 1141] 按页面输入索引读 this 对象内的数据/指针，造成信息泄露
type: scenario
domain: binary
path: binary/pwn
technique: learnx-cmpgetwordscore-index-oob-read-leak
tags:
- activex
- ocx
- info-leak
- oob-read
- windows
- com
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1381
  verified_at: '2026-12-18T21:48:59+08:00'
  notes: 已对照原文及截图21核对：CMPGetWordScore(_DWORD *this, int a2) 实现 return this[a2 + 1141]，原文结论 this 对象内指针可被读出造成信息泄露；卡片已注明原文未给 PoC 与后续利用，属完整可用的越界读信息泄露原语（与规则中的可用原语一致）。
url: /docs/binary/pwn/binary-pwn-learnx-cmpgetwordscore-index-oob-read-leak/
draft: false
kb_aliases:
- CMPGetWordScore 越界读
- LearnX 信息泄露
- ActiveX 索引读 this
- CMPGetWordScore 信息泄露
- LearnX.ocx OOB read
---

## 一句话结论

LearnX.ocx（CLSID `31F4B58F-5981-488D-94A6-6CA7AC034FAC`）暴露的 COM 方法 `CMPGetWordScore(_DWORD *this, int a2)` 实现为一行 `return this[a2 + 1141];`：把网页传入的整数 `a2` 直接当数组索引，从 `this` 对象里取第 `a2+1141` 个 DWORD 返回给页面；索引不做范围校验 → 相对 `this` 的越界读，`this` 对象里的指针等数据可被读出，造成信息泄露。

## 原理

- **IDA 伪代码**（原文截图）：
  ```c
  int __thiscall CMPGetWordScore(_DWORD *this, int a2)
  {
      return this[a2 + 1141];
  }
  ```
- `this` 是 COM 对象的 `this` 指针（控件对象，内部含若干指针字段）。`a2` 由页面 `target.CMPGetWordScore(n)` 传入，函数没有边界检查：`this[a2+1141]` 等价于 `*(DWORD*)(this + 4*(a2+1141))`，`a2` 取正/负都能读 `this` 前后任意 4 字节对齐的地址。
- 原文说明：“这个函数直接使用我们的输入作为索引去读取 this 对象里面的数据返回。this 对象里面会有一些指针，会造成信息泄露。”返回值会回传给页面，因此可枚举 `this` 周边内存（含指针）。
- **限制**：每次只读 4 字节 DWORD；原文只给了伪代码和这句结论，没有给 PoC，也没演示如何把泄露的指针用于后续利用（如同控件 LoadWaveFile/SaveMp3 溢出的地址泄露）。

## 触发条件

- 装了 LearnX 控件（CLSID `31F4B58F-5981-488D-94A6-6CA7AC034FAC`）的 IE/ActiveX 宿主；页面可调 `target.CMPGetWordScore(index)`。

## 利用步骤

1. 页面 `<object classid='clsid:31F4B58F-5981-488D-94A6-6CA7AC034FAC' id='target'></object>`；
2. 调 `target.CMPGetWordScore(idx)`：按伪代码 `this[idx+1141]`，`idx=-1141` 读 `this[0]`（一般是 vtable 指针），随后按 DWORD 步进（idx 每次 +1）枚举 `this` 前后内存；
3. 把读出的指针用于其它接口的利用（如堆喷/溢出时的地址定位）——该组合原文未演示。

## PoC

按伪代码构造的调用示意（原文未给 PoC）：

```html
<html>
<object classid='clsid:31F4B58F-5981-488D-94A6-6CA7AC034FAC' id='target'></object>
<script>
// 伪代码 this[a2 + 1141]：a2=-1141 读 this[0]，之后按 +1 步进枚举 DWORD
document.write(target.CMPGetWordScore(-1141));
</script>
</html>
```

## 变体与关联

- 同控件：[[binary-pwn-stack-learnx-loadwavefile-sprintf-stack-overflow-heapspray]]、[[binary-pwn-stack-learnx-savemp3-sprintf-stack-overflow]]、[[pentest-initial-access-activex-rundoscommand-method-command-exec]]。
- 同类“索引未校验 → 越界读泄露指针”的通用模式；可作 ActiveX 栈溢出利用的 ASLR 绕过原语。

## 检测与防御

- 修复：对 `a2` 做范围校验（只允许合法索引区间），或改为服务端按内容查找。
- 防御：IE 对不受信站点禁用 ActiveX、注销/不装 LearnX.ocx。
- 检测：`CMPGetWordScore` 收到负数或远超合法范围的索引。
