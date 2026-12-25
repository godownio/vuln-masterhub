---
id: iot-vehicle-gps-spoofing-bladerf-lbs-nearby-step-counter
title: 消费级 App 定位/计步欺骗：BladeRF + gps-sdr-sim 伪造 GPS L1 信号，令 LBS「附近的人」跨城显示、无 root 伪造运动 App 轨迹里程
type: scenario
domain: iot
path: iot/vehicle
technique: gps-l1-spoofing-bladerf-lbs-fitness-fraud
tags:
- iot
- gps
- gnss
- spoofing
- sdr
- bladerf
- gps-sdr-sim
- lbs
- location-spoofing
- fitness-fraud
- l1
- wireless
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1513
  verified_at: '2026-12-22T07:40:37+08:00'
  notes: 已对照原文全文核对：BladeRF 工具/固件/FPGA 安装与 bladeRF-cli 验证、gps-sdr-sim 编译与静态坐标（-l 30.286502,120.032669,100 -b 16）/动态轨迹（-u circle.csv）、默认 300 秒与 15 分钟约 5GB 数据限制、室内走廊约 25 米有效范围及 LBS「附近的人」跨城与运动计步 App 里程欺骗的实测描述均与原文一致，无杜撰；原文外链图片与视频未下载，卡片仅依据正文文字；测试目标 App 名与人名已匿名化，未入卡；affected_versions 未设（原文无版本表述）；dedup_review 与两张既有 GPS L1 卡（HackRF 车机基础卡、KML/SatGenNMEA 链路卡）对比成立，非同一条链；wiki 链接均可达。
url: /docs/iot/vehicle/iot-vehicle-gps-spoofing-bladerf-lbs-nearby-step-counter/
draft: false
kb_aliases:
- GPS 信号伪造
- GPS Hacking
- BladeRF GPS 伪造
- gps-sdr-sim BladeRF
- LBS 附近的人跨城伪造
- 运动计步 GPS 作弊
- 无 root 计步作弊
- GPS spoofing 消费级 App
---

## 一句话结论

民用 GPS L1（1575.42MHz）信号未加密、室内本就极弱，攻击者用可收发的 BladeRF 等 SDR 搭配开源的 gps-sdr-sim 生成目标经纬度（静态坐标或动态圆轨迹）的伪造 GPS 基带信号并近距离发射，即可覆盖真实信号让手机 GPS 解算出攻击者指定的位置；不需要 root 或 Hook 插件，就能让 LBS 类 App 的「附近的人」显示为另一城市，或让基于 GPS 位移计量的运动计步 App 刷出虚假里程。

## 原理

- **GPS 定位与 L1 信号**：GPS 用至少 4 颗卫星三角定位；卫星同时播发民用 L1 与军用 L2，常用的是未加密的 L1 民用 1575.42MHz。信号含伪随机码（卫星 ID）、星历（卫星运行状态/时间日期）、历书（轨道与时段位置）。
- **为什么能覆盖**：真实 GPS 信号从约 2 万公里高空到达地面已非常微弱，室内几乎检测不到；在室内/近距离用 SDR 发射同频的伪造信号，接收机便会被伪造信号主导解算，得出攻击者给的坐标。原文室内无障碍走廊约 25 米直线距离内实测能改变接收设备的经纬度（有效距离受发射功率、天线增益与其他干扰影响）。
- **SDR 硬件选择**：早期 USRP 昂贵；电视棒（RTL-SDR）只能收数据；HackRF 与 BladeRF 支持收发且更便宜，其中 BladeRF 是全双工。本场景发射端用 BladeRF。
- **gps-sdr-sim 生成样本**：`gcc gpssim.c -lm -O3 -o gps-sdr-sim` 编译；静态坐标 `gps-sdr-sim -e <RINEX星历> -l 纬度,经度,海拔 -b 16`（BladeRF 用 16-bit I/Q，原文 I/Q 基带数据为 16）；动态轨迹 `gps-sdr-sim -e brdc3540.14n -u circle.csv -b 16`（按 CSV 轨迹生成运动中的坐标序列），生成的数据文件再由 BladeRF 发送。
- **数据时长限制**：gps-sdr-sim 为省磁盘默认只生成约 300 秒数据（源码 `#define uSER_MOTION_SIZE (3000)`，10Hz 下 300 秒）；可改参数延长，但仅延长到 15 分钟数据就可达约 5GB。
- **应用层为什么会中招**：LBS 的「附近的人」直接按手机 GPS 坐标拉取附近用户列表——伪造坐标后约 5 分钟列表即切到伪造位置（原文把坐标伪造成另一城市后看到当地用户）；运动计步类 App 用 GPS 位移算里程——伪造绕圈动态轨迹（circle.csv）即可在被窝里刷出跑步里程；相比 Android Hook 计步作弊需 root + 安装插件、且换计步 App 还得改插件，GPS 伪造在信号层完成、无需动手机。

## 触发条件

- 攻击者持有可发射 SDR（BladeRF / HackRF 等）与对应天线，在目标设备附近（原文室内约 25 米走廊内有效，实际取决于功率、天线增益、干扰）。
- 目标手机使用民用 GPS L1 定位，目标 App 直接信任 GPS 坐标（无蜂窝/Wi-Fi 交叉验证、无速度异常校验）。
- 有匹配时间的 RINEX 星历文件（原文 brdc354a.14n、brdc3540.14n）；动态模式还需轨迹 CSV（circle.csv）。
- 仅限合法授权测试；无线发射须遵守当地无线电管理法规。

## 利用步骤

1. 安装 BladeRF 工具、固件与 FPGA 镜像：`sudo add-apt-repository ppa:bladerf/bladerf`、`sudo apt-get update`、`sudo apt-get install bladerf libbladerf-dev bladerf-firmware-fx3 bladerf-fpga-hostedx4a`（原文 Ubuntu 14.04.3）；安装后在 `/usr/share/nuand/BladeRF/` 可见 `hostedX40.rbf` 与 `bladerf_fw.img`。
2. 插入 BladeRF，系统自动载入 FPGA 镜像，或手动 `bladerf_cli -l /路径/hostedX40.rbf`；板载 3 个 LED 亮起，`bladeRF-cli -p` 验证。
3. 编译 gps-sdr-sim：`git clone https://github.com/osqzss/gps-sdr-sim.git; cd gps-sdr-sim; gcc gpssim.c -lm -O3 -o gps-sdr-sim`。
4. 生成静态坐标数据：`gps-sdr-sim -e brdc354a.14n -l 30.286502,120.032669,100 -b 16`，得到带目标经纬度的数据文件。
5. 用 BladeRF（bladerf_cli）发送伪造的 GPS 数据（原文该命令行排印有误，需按 BladeRF 工具文档构造发送参数）。
6. 动态模式：`gps-sdr-sim -e brdc3540.14n -u circle.csv -b 16` 生成绕圈轨迹的样本后发送，可骗过运动计步 App 的里程统计。
7. 观察效果：约 5 分钟后 LBS「附近的人」变为伪造坐标所在城市的用户；运动 App 记录到虚假里程/轨迹。

## PoC

```bash
# 1) BladeRF 环境与固件（原文 Ubuntu 14.04.3）
sudo add-apt-repository ppa:bladerf/bladerf
sudo apt-get update
sudo apt-get install bladerf libbladerf-dev
sudo apt-get install bladerf-firmware-fx3 bladerf-fpga-hostedx4a
bladeRF-cli -p                 # 设备验证

# 2) 编译 gps-sdr-sim
git clone https://github.com/osqzss/gps-sdr-sim.git
cd gps-sdr-sim
gcc gpssim.c -lm -O3 -o gps-sdr-sim

# 3) 静态坐标，16-bit I/Q
gps-sdr-sim -e brdc354a.14n -l 30.286502,120.032669,100 -b 16

# 4) 动态轨迹（圆周运动）
gps-sdr-sim -e brdc3540.14n -u circle.csv -b 16

# 5) 由 BladeRF 发送生成的伪造 GPS 数据（原文仅提及用 bladerf_cli 发送）
```

数据时长限制（源码）：

```c
/*!  \brief Maximum number of user motion waypoints */
#define uSER_MOTION_SIZE  (3000)  // max 300 sec at 10Hz
```

## 变体与关联

- 关联：[[iot-vehicle-gps-l1-spoofing-gps-sdr-sim-hackrf]]（同手法基础卡：GPS L1 无认证原理、静态/动态与检测防御，发射端为 HackRF）。
- 关联：[[iot-vehicle-gps-l1-spoofing-kml-satgen-nmea-brdc-cddis-pipeline]]（轨迹与星历获取的实操链路卡：KML→SatGenNMEA→gps-sdr-sim→HackRF）。
- 本卡差异：发射端为 BladeRF（全双工 SDR，`-b 16` 采样）；攻击目标是消费级 App 的业务层欺诈（LBS「附近的人」跨城显示、运动计步 App 里程作弊，均无需 root/Hook）；并记录 gps-sdr-sim 默认约 300 秒、15 分钟约 5GB 的数据时长限制与室内约 25 米的有效范围。
- 与 Android Hook 计步作弊对比：Hook 需 root 与插件、换 App 要改插件；GPS 伪造在信号层，不改动手机。
- 边界：室外真实信号强时需更高发射功率/更近距；星历过期、接收端有惯导/蜂窝交叉验证或速度异常检测时不成立。

## 检测与防御

- 检测：GPS 坐标与基站/Wi-Fi/惯导/网络时间不一致；静止时出现持续里程或速度突变（瞬时跨城）；卫星信号强度/数量异常（恒定强度、卫星数突增）。
- 防御：LBS 与计步类业务不要只信任 GPS 单一来源，交叉校验蜂窝/Wi-Fi 定位与加速度计等传感器数据；对异常速度/位移做风控；对 1575.42MHz 频段做频谱监测告警；高安全场景使用多星座/信号认证（如 OSNMA）或抗欺骗天线。
