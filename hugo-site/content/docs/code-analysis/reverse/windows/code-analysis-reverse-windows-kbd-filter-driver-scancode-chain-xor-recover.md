---
id: code-analysis-reverse-windows-kbd-filter-driver-scancode-chain-xor-recover
title: 键盘过滤驱动加密存储扫描码的还原：IRP_MJ_READ 存储循环的链式异或逆推
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: kbd-filter-driver-chained-xor-scancode-recovery
tags:
- reverse
- windows
- kernel
- driver
- keyboard
- scancode
- obfuscation
- xor
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1269
  verified_at: '2026-12-14T19:50:39+08:00'
  notes: 已对照原文核对：链式异或存储语义、16 字节分组清零、逆推公式与 16 字节密文解密结果均与原文一致；原文未执行静态解密脚本，PoC 为按文章逻辑重写未实测。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-kbd-filter-driver-scancode-chain-xor-recover/
draft: false
kb_aliases:
- 键盘过滤驱动扫描码加密还原
- Magic code 链式异或逆推
- KEYBOARD_INPUT_DATA MakeCode 解密
- 驱动按键记录还原
---

## 一句话结论

键盘过滤驱动在 IRP_MJ_READ 路径把按键扫描码以「上一密文字节 + 42 再异或 MakeCode」的链式变换存入 16 字节循环缓冲时，该变换可无密钥逆推：取出密文后按 `MakeCode = ((prev_cipher + 42) & 0xFF) ^ cipher` 逐字节还原，再查 PS/2 扫描码表即得完整按键序列，无需动态执行驱动。

## 原理

- **拦截点与数据来源**：驱动把过滤设备挂到 `\Driver\Kbdclass` 设备栈上，`IRP_MJ_READ` 处理例程取 `Irp->AssociatedIrp.SystemBuffer` 指向的 `KEYBOARD_INPUT_DATA` 数组，条数为 `IoStatus.Information / 0xC`；`Flags == 0` 表示按下，`MakeCode` 为扫描码（弹起事件 `Flags` 置位、被跳过）。
- **存储变换**：对每个按下事件执行 `stored = (last + 42) ^ MakeCode`，随后 `last = stored`——链输入是「上一个密文字节」而非明文。每写满 16 字节（`input_count == 16`）计数器与 `last` 归零，密文以 16 字节为组独立，组内可逆。
- **可逆性**：解密端同样知道 `prev_cipher`（块首视为 0），加法常量 42 与异或均无密钥，故 `MakeCode = ((prev_cipher + 42) mod 256) ^ cipher` 可精确还原。这种「加密」只防肉眼不防逆向：变换是自同步的，密文本身就是下一字节的链输入。
- **明文验证**：逆推得到的 MakeCode 与真实按键一一对应（0x0F=Tab、0x30=B、0x02=1、0x05=4、0x2E=C、0x25=K、0x31=N、0x1E=A、0x0E=Backspace、0x13=R、0x15=Y、0x1C=Enter），得到 Tab Tab B 1 4 C K B 1 N A Backspace 4 R Y Enter，证明逆变换正确。
- **特征定位**：驱动常以 `DbgPrint("Magic code %d: %02x")` 之类调试串暴露存储下标与值；`KEYBOARD_INPUT_DATA` 的 0xC 长度除法、`Flags` 判断、全局数组写入是静态定位存储循环的关键特征。

## 触发条件

- 样本为绑定 Kbdclass 的键盘过滤驱动（按键记录/输入篡改类），在 IRP_MJ_READ 路径把扫描码变换后写入全局或设备扩展缓冲区。
- 可获得缓冲区密文：样本内嵌常量、调试器 dump、或驱动通过调试输出打印。
- 目标按键序列不超过缓冲容量（本例 16 键一组，超出后旧值被覆盖）。

## 利用步骤

1. DriverEntry 中定位 `IRP_MJ_READ` 派遣函数（本例还注册 PNP/POWER/DEVICE_CONTROL 与卸载例程）。
2. 在派遣函数/完成例程中找到按 `Information/0xC` 遍历 `KEYBOARD_INPUT_DATA` 的循环，识别 `Flags==0` 过滤与 `stored=(last+42)^MakeCode` 写缓冲语句。
3. 确认链更新语义：`last` 取上一密文，每 16 字节清零。
4. 取得 16 字节密文（内嵌数据或调试器读出）。
5. 按逆变换求 MakeCode 序列，查扫描码表还原按键。

## PoC

按文章逻辑重写的解密脚本（未执行原文 PoC；扫描码对照按 PS/2 Set 1）：

```python
data = [0x25,0x40,0x5a,0x86,0xb5,0xf1,0x3e,0x58,0x80,0x9b,0xdb,0x0b,0x30,0x49,0x66,0x8c]
prev = 0
keys = []
for c in data:
    keys.append(((prev + 42) % 256) ^ c)
    prev = c          # 链输入是上一密文字节，不是明文
print([hex(k) for k in keys])  # 0x0f 0x0f 0x30 0x02 ... -> Tab Tab B 1 4 C K B 1 N A Backspace 4 R Y Enter
```

## 变体与关联

- 变体：单字节异或/加减常量的存储同样可直接逆推；若变换为哈希或查表替换，则需在调试器断点处读取明文 MakeCode。
- 关联：构造侧的 Kbdclass 过滤驱动机制 [[code-analysis-reverse-windows-kbdclass-filter-driver-irp-read-scancode-tamper]]；Linux `input_event` 按键还原 [[ctf-forensics-linux-input-event-keylogger-decode]]；RDP fastpath scancode 还原 [[defense-forensics-rdp-pfx-tls-decrypt-scancode-replay]]（同为按键序列还原，载体不同）。
- 边界：只记录按下事件；16 字节分组会丢失更早按键；若缓冲区仅在 IRP 完成例程中临时存在而不落全局，则需动态断点取数。

## 检测与防御

- 检测：枚举 Kbdclass 设备栈上的未知过滤设备与未知驱动服务；扫描驱动中的 `KEYBOARD_INPUT_DATA` 结构访问、`IoAttachDeviceToDeviceStack`、调试串（如 "Magic code"）等特征；监控驱动加载事件。
- 防御：驱动签名强制/HVCI、EDR 内核驱动完整性监控；敏感输入使用安全输入通道或硬件令牌；发现可疑键盘过滤驱动时卸载并离线取证。
- 说明：本卡为逆向分析方法，severity 记为 medium，仅用于授权的驱动分析、取证与防御研究。
