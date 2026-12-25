---
id: iot-industrial-modicon-umas-reservation-token-sidechannel-mitm
title: Modicon UMAS 预定令牌旁路：1 字节令牌暴力/旁路复用与 ARP 中间人截获预定
type: scenario
domain: iot
path: iot/industrial
technique: modicon-umas-reservation-token-sidechannel-mitm
tags:
- iot
- industrial
- plc
- modbus
- umas
- authentication-bypass
- mitm
- side-channel
- token
- schneider
cve: []
severity: high
confidence: low
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V895
  verified_at: '2026-11-17T08:23:33+08:00'
  notes: '已对照原文核对：1 字节预定令牌、断开后 PLC 保留状态数秒、旁路注入 TCP RST 后复用令牌或暴力 255 个值（PLC 不在多次失败后重置令牌）、ARP 欺骗中间人转发认证报文取得令牌，均与原文『未来的研究』两节一致；原文明确称这两类绕过披露时仍未修复。保留决定：原文无报文级 PoC，但攻击条件与机制描述具体（令牌空间、状态保持时间、失败不重置），属厂商研究中报告的未修复场景而非纯臆测，故降级保留（confidence low，正文已注明无 PoC 与边界），不删除。核对中移除误挂的 cve: CVE-2021-22779——原文中该 CVE 专指 MemoryBlockRead 泄露哈希的增强预定绕过（主卡），旁路/MITM 是另两个未编 CVE 的绕过技巧。未实测。'
url: /docs/iot/industrial/iot-industrial-modicon-umas-reservation-token-sidechannel-mitm/
draft: false
kb_aliases:
- UMAS 令牌暴力
- man-on-the-side PLC
- Modbus TCP RST 注入
- ARP 欺骗 UMAS 中间人
- 预定令牌复用
- Modicon PLC 认证绕过
---

## 一句话结论

Modicon PLC 预定成功后只返回 1 字节令牌，且断开后仍在数秒内保留预定状态；位于工程站与 PLC 之间的攻击者可注入 TCP RST 切断合法连接，随后在时间窗内复用观察到的令牌（或暴力尝试 255 个值，PLC 不会在失败后重置令牌）冒充工程站；通过 ARP 欺骗的中间人位置还可直接截获密码哈希/令牌并转发认证报文取得预定。

## 原理

- UMAS 增强预定成功后 PLC 返回 1 字节令牌，后续所有需要预定的命令都携带它；令牌空间只有 256 个可能值。
- PLC 在工程站断开后仍保留预定令牌状态数秒；攻击者若处于网络旁路位置，可看到合法工作站与 PLC 的 Modbus/TCP 流量。
- **旁路（man-on-the-side）**：攻击者不参与正常会话，只注入伪造的 TCP RST 把工程站与 PLC 的连接打断；PLC 保留令牌状态，攻击者立即连接并在窗口内重放观察到的令牌；若看不到令牌，也可以遍历 255 个可能值尝试——原文称 PLC 拒绝错误令牌且多次失败后不会重置令牌。
- **中间人（MITM）**：用 ARP 欺骗把自身置于工程站与 PLC 之间，从合法预定请求中截获凭据/令牌；由于协议无加密、无完整性校验，攻击者只需把认证报文原样转发给 PLC 就能获得预定令牌，之后可发送任意需预定的命令改变 PLC 配置或触发 RCE 链。
- 根因是 UMAS/Modbus 缺乏加密与对端认证、令牌过短且无防重放/锁定机制；文中称这两类绕过在披露时仍未被修复。

## 触发条件

- 攻击者与工程站/PLC 同网段或位于其通信路径上，能观察/注入 Modbus TCP 流量（旁路）或实施 ARP 欺骗（MITM）。
- PLC 的预定机制按 1 字节令牌实现且断开后短时间保留状态（文中描述的行为）。
- 合法工程站会在攻击窗口内发起预定，或攻击者可触发/等待其发生。
- 仅限授权测试的工业环境；实际 PLC 上测试可能导致生产中断。

## 利用步骤

1. 在工程站与 PLC 之间做流量观察（镜像端口或 ARP 欺骗），识别 Modbus/TCP 功能码 0x5A 与 UMAS 预定命令（0x10/0x6E）及响应中的 1 字节令牌。
2. 旁路方式：向工程站与 PLC 的连接注入 TCP RST，使其中断；PLC 保留预定状态数秒。
3. 立即用攻击者连接发送携带观察到的令牌（或逐一尝试 0x00-0xFF）的需预定命令，抢在状态过期前完成操作。
4. 中间人方式：ARP 欺骗后完整转发认证报文，从合法预定过程中获得令牌；随后复用该令牌执行任意需预定的 UMAS 命令。
5. 结合 `WritePhysicalAddress`/`PrivateMessage` 等未公开命令进一步利用（见关联卡）。

## PoC

无 PoC。原文仅描述攻击场景与条件，未给出报文级脚本；令牌观察与 0x00-0xFF 遍历可按 UMAS 预定命令的响应格式自行实现。

## 变体与关联

- 变体：延长令牌长度、失败锁定、把预定与源地址绑定可缓解暴力与复用，但无法解决未加密带来的旁路/中间人问题。
- 关联：[[iot-industrial-modicon-umas-reservation-bypass-downgrade-native-rce]]（CVE-2021-22779 哈希泄露绕过及降级 RCE 主链）。

## 检测与防御

- 检测：同一 PLC 短时间内出现多个源 IP 的预定请求、大量失败令牌、异常 TCP RST；工程站与 PLC 之间出现 ARP 冲突或网关 MAC 变化。
- 防御：网络分段与 ACL，仅允许工程站访问 PLC；启用端口安全/动态 ARP 检测；部署 OT 流量监控与异常 Modbus/UMAS 检测。
- 加固：采用具备加密与双向认证的 Modbus Security/TLS；延长令牌并加失败锁定/防重放；升级厂家缓解措施。
- 边界：原文未提供实测 PoC，令牌保留时间、失败是否锁定等行为依固件版本而异，需在授权环境验证。
