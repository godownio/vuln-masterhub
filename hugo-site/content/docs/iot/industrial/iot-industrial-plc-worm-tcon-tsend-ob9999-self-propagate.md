---
id: iot-industrial-plc-worm-tcon-tsend-ob9999-self-propagate
title: PLC 驻留蠕虫实现（S7-1200 场景）：在用户程序里用 TCON/TSEND/TRCV 扫 102 端口、判断未感染后按 S7 时序下载自身程序、以高位 OB（OB9999）为入口在新宿主上启动并回连 C&C
type: scenario
domain: iot
path: iot/industrial
technique: plc-resident-worm-tcon-tsend-ob9999-self-propagate
tags:
- iot
- industrial
- plc
- siemens
- s7
- s7comm
- worm
- tia-portal
- scl
- self-propagation
- c2
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1517
  verified_at: '2026-12-22T08:34:03+08:00'
  notes: 已对照原文核对：PLC 驻留蠕虫四阶段、TCON/TDISCON 1s 换 IP、TSEND/TRCV 按 TCP→COTP→S7 时序传输、先判已感染再停机-下装-重启、OB9999 作入口、C&C 主动回连与在线/离线比较、S7-1200 V3 三台演示均与原文一致；原文约 20 张外链图未下载，卡未杜撰逐字节 S7 报文模板且已注明代码在图中；厂商名按库内先例保留；未设 affected_versions；未实机复现。
url: /docs/iot/industrial/iot-industrial-plc-worm-tcon-tsend-ob9999-self-propagate/
draft: false
kb_aliases:
- PLC 蠕虫
- PLC-Blaster 复现
- S7-1200 蠕虫
- PLC 逻辑内蠕虫
- TCON TDISCON 连接探测
- TSEND TRCV 传播感染
- OB9999 病毒入口
- PLC 自传播
- 工控蠕虫
---

## 一句话结论

PLC 蠕虫完全寄生在 PLC 的用户程序里：用梯形图/SCL 调用 PLC 自身的通信块——`TCON`/`TDISCON` 逐个 IP 尝试连 102 端口，连上后用 `TSEND`/`TRCV` 按 S7 协议（TCP → COTP → S7 连接）询问目标是否已感染；对未感染的 PLC 先停机、把自身程序块下装进去、再启动，并放一个高位组织块（原文用 OB9999）作入口让病毒在新宿主上被周期调用、继续扫描传播；被感染 PLC 还会主动 TCP 回连 C&C 接收启停/改输出等指令（原文在 3 台 S7-1200 V3 上演示了 PLC0 感染后 PLC1、PLC2 上线即被感染并各自回连）。

## 原理

- 经典蠕虫的四个阶段（搜索目标→感染目标→在目标上执行→添加恶意功能）同样可在 PLC 上实现，因为现代 PLC 自带网络通信能力；寄生体是 PLC 的用户程序块（LAD/FBD/SCL），可与正常控制逻辑混在一起。原文强调：工控蠕虫寄生在控制器逻辑代码中，传统（基于文件/进程的）防御方式不适用。
- **搜索目标**：西门子 S7 PLC 通信走 TCP 102。用通信块 `TCON` 发起连接、`TDISCON` 断开：`TCON` 只需触发一次就会一直尝试连接；程序以 1s 为窗口——超时未连上就换下一个 IP，连上则进入通信（判断设备型号或下载程序），完成后断开并换 IP。
- **感染判定与传播**：连上后按 S7 协议时序与报文格式（TCP 三次握手 → COTP 连接 → S7 协议连接建立）用 `TSEND`/`TRCV` 收发。先判断目标是否已感染（避免重复感染）；未感染则执行程序传送——停止目标 PLC、下装病毒程序、重新启动。
- **激活与驻留**：PLC 按 OB1 → … → OB9999 的顺序周期性调用组织块。新建一个高位编号的 OB（原文用 OB9999；编号尽量大以避免与 PLC 正常 OB 重复）作为病毒入口，随程序一并植入目标 PLC，就会被系统直接调用，实现驻留并继续向下一台传播。
- **C&C**：一旦感染，PLC 主动用 TCP 连 C&C 服务器；C&C 可下发 PLC 启停、输出值改变等指令，PLC 解析执行（原文以点灯程序演示解析部分）。
- **为什么难查**：病毒是合法的 PLC 程序块，没有主机文件/进程痕迹（掉电不丢失，程序存于 PLC）；可用博途（TIA Portal）在线/离线比较把异常块找出来——块后绿色圆圈=在线与离线一致，蓝橙=不一致，虚线块=离线工程没有而 PLC 里有。

## 触发条件

- PLC 处在可被其他 PLC 访问的工业网络（同网段或路由可达 102/TCP）。
- 目标 PLC 允许未授权/低权限的程序下载（如 S7-1200 V3 的下载认证缺陷或 CPU 未设访问密码），可被停机、下装并重启。
- 蠕虫已存在于至少一台初始 PLC（或攻击者能首次下装/通过工程文件植入）。
- 目标 PLC 支持 S7 协议下载时序（TCP→COTP→S7 建成）与 TSEND/TRCV 通信。
- 被感染 PLC 能出站到 C&C（可选）。

## 利用步骤

1. 在 TIA Portal（博途）为 S7-1200 建工程并用 LAD/FBD/SCL 编写（S7-1200 支持这三种语言；下载会先停机、下载后重启）。
2. 建高位 OB（如 OB9999）作入口，调用主病毒 FC/FB；逻辑：取一个候选 IP → `TCON` 连 102 → 1s 内没建立连接就换下一个 IP → 连上则进入通信。
3. 用 `TSEND`/`TRCV` 按 S7 建立连接时序（TCP 三次握手 → COTP → S7）与报文格式与目标交互，先查该目标是否已感染；已感染则 `TDISCON` 换 IP。
4. 未感染：停止目标 PLC → 下装病毒程序块（含自身与 OB9999）→ 重新启动 → 断开并换下一个 IP。
5. 被感染 PLC 主动 TCP 连 C&C；C&C 下发启停/输出控制命令，PLC 解析后执行。
6. 验证：多台 PLC 依次上电，观察传播与回连（原文 3 台 S7-1200 V3：PLC 正常时红灯/绿灯状态；PLC0 感染后回连 C&C；PLC1、PLC2 接入网络即被 PLC0 感染并各自回连）；也可在博途里用在线/离线比较看到目标 PLC 多出的虚线块与不一致块。

## PoC

原文没有贴出完整代码清单（梯形图/SCL 实现与 S7 报文在原文截图中，本次未读取图片），仅给出块与流程：TCON/TDISCON（连接/断开）、TSEND/TRCV（收发）、OB9999（入口）。等价伪代码：

```text
// OB9999 入口（被系统周期调用）
for ip in candidate_ip_list:
    TCON(ip:102)                        // 触发一次即持续尝试；1s 内未连上则换下一个 IP
    if connected:
        s7_connect()                    // TCP 三次握手 -> COTP -> S7 连接
        if not infected(target):        // 先询问/判断，避免重复感染
            stop_plc(target)
            download_blocks(target, self_program + OB9999)
            start_plc(target)
        TDISCON()
// 感染后：PLC 线程/循环里主动连 C&C，TRCV 收指令解析（启停、写输出）
```

说明：原文只给出 S7 建立连接的三段时序（TCP→COTP→S7），未给出逐字节报文模板与完整 SCL 代码。

## 变体与关联

- 概念来源：Black Hat 2016 议题《PLC-Blaster: A Worm Living Solely in the PLC》提出 PLC 蠕虫并指出 S7-1200 V3 协议认证缺陷（无实现细节）；本卡是其梯形图+SCL 复现要点。
- 关联 [[iot-industrial-s7comm-unauth-cpu-start-stop-control]]：S7comm 无认证启停 CPU 的协议层基础（本卡"停止目标 PLC/重新启动"步骤的协议依据）；[[iot-industrial-s7comm-write-var-payload-extraction]]：S7comm 写变量报文提取；[[iot-industrial-s7comm-elevator-multi-db-state-forgery]]。
- 变体：C&C 可换成任意可达的 TCP 服务；入口 OB 编号可换（避开正常 OB 即可）；传播范围可限定同网段/按 IP 表；"是否已感染"可改读某 DB 标记或检查 OB 是否存在；有写保护的 PLC 需要先有下载权限（密码/工程文件/认证缺陷）。
- 对比：PC 蠕虫靠文件/进程驻留需落盘；PLC 蠕虫寄生在用户程序的组织块里，断电重启不掉、无文件可查。
- 关联：[[iot-industrial-mms-filewrite-firmware-upload-forensics]] 等工控取证/检测卡可借程序完整性对比思路。

## 检测与防御

- 检测：TIA Portal 在线/离线比较（多出虚线块、蓝橙不一致块）；对 PLC 程序块清单/校验和做基线并定期比对；工控流量审计——102 端口上异常的程序上下载/停机/启动序列、单台 PLC 向大量 IP 的 102 发起连接、PLC 主动出站外部 IP（C&C 回连）；监测审计系统按特征告警控制器启停、程序上下载。
- 防御：给 CPU 设访问密码、禁止未授权上下载（不用弱口令）；工控网络安全分区与边界工控防火墙；定期备份 PLC 程序以便被感染后快速重置；对工控网络做风险评估与核心资产识别；建立应急处理预案。
- 注意：PLC 蠕虫是合法控制程序，宿主式杀毒/文件扫描基本无效，检测须落在 PLC 程序层与 OT 网络流量层。
