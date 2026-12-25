---
id: ctf-misc-osint-image-geolocation-exif-domain
title: OSINT 图片地理定位：EXIF GPS/设备元数据 + 环境线索（车型、方向盘、车牌、教堂、桥梁、积雪）交叉验证拍摄点，再按组织名找官网域名
type: scenario
domain: ctf
path: ctf/misc
technique: osint-image-geolocation-exif-environment-clues
tags:
- ctf
- misc
- osint
- geolocation
- exif
- image-analysis
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1030
  verified_at: '2026-12-10T06:25:44+08:00'
  notes: 已对照原文核对：exiftool iPhone SE、GPS 20deg47m27.52s N 156deg57m50.03s W、Lanai Cat Sanctuary、官网 lanaicatsanctuary.org、flag flag{...} 均与原文一致；哥德堡环境线索变体（凯迪拉克/左舵/积雪/教堂/桥/河/Google 图片反查与地图核对）与原文一致。已修正一处原文未支持的细节（删去“德国教堂”中的“德国”）。图片抽读 5/61（EXIF 截图 13-15、Gothenburg 照片 16 与图片反查 17），其余为工具/网站界面截图，策略性未读（本地 img 未含正文末尾 CTF 题外链图，结论以正文文本为准）。PoC 未实机复跑
url: /docs/ctf/misc/ctf-misc-osint-image-geolocation-exif-domain/
draft: false
kb_aliases:
- 图片定位 OSINT
- Lanai Cat Sanctuary
- exiftool GPS 提取
- Geoguessr 环境线索
- 通过照片找官网域名
---

## 一句话结论

拿到一张照片要求定位或找所属组织时，先用 `exiftool` 提取 EXIF（设备型号、拍摄时间、GPS 经纬度）；无 EXIF 时按画面线索（车型与方向盘左右、车牌样式、路牌语言、教堂/桥/河流、积雪与植被）判断国家城市，再用图片反查与地图街景交叉验证到具体地点，最后按"国家+城市+机构类型"检索官网，把域名作为答案/flag。

## 原理

- EXIF 是相机写入的元数据：`GPSLatitude/GPSLongitude`（度分秒）、`GPSDateStamp`、`Model`、`DateTimeOriginal` 常直接给出坐标、拍摄时间与设备。带 GPS 的照片等于自带定位答案，只需换算坐标并在图上核对。
- 无 EXIF 时照片仍含地理指纹：车型是否在目标市场销售、方向盘在左/右（左舵/右舵国家）、车牌与路牌样式语言、建筑风格与教堂尖顶、桥梁/河道/分岔口拓扑、积雪（高纬度/北半球）、植被等。单条线索只缩小范围，多条组合可收敛到城市甚至街口。
- 图片反查（Google Images、Yandex、TinEye）能把原图与已有页面关联；地图卫星/街景用来核对"教堂+桥+分岔口+路牌+河流"等特征组合是否同址，从而确认精确拍摄点。
- CTF 常要求"该地点所属组织的网站域名"：定位到具体机构名后，按 `US <城市> <机构类型>` 检索官网，域名即答案。

## 触发条件

- 题目给出照片并要求确定拍摄地点、所属组织或官网域名；或社工/渗透场景需从公开照片还原目标位置；
- 照片存在至少一类可判别线索（EXIF/GPS、地标、文字、车牌、车辆市场分布、天气植被）；完全无特征的纯色图片不可行；
- 可访问图片搜索与地图/街景类公开服务做交叉验证。

## 利用步骤

1. `exiftool photo.jpg` 查看全部元数据，重点 `Model`、`DateTimeOriginal`、`GPSLatitude`、`GPSLongitude`、`GPSPosition`、`GPSDateStamp`。
2. 有经纬度则直接换算（度分秒→十进制）输入地图定位；确认街景中的机构、路牌与照片一致。
3. 无 EXIF/GPS 时做画面分析：方向盘左右、车牌样式、路牌语言、教堂/桥/河流/分岔口、积雪与植被、车型的市场分布。
4. Google Images/Yandex/TinEye 反查图片或相似场景；用"城市+地标"关键词在地图上比对拓扑特征，逐项核对后确定坐标。
5. 定位到机构后检索官网取域名；若题目规定格式（如 `flag{...}`）按格式提交。

## PoC

```text
exiftool CATS.jpeg
# ... iPhone SE 拍摄；GPS Position: 20 deg 47' 27.52" N, 156 deg 57' 50.03" W
# 坐标 + 画面标签（Lanai 猫保护区）→ Google 关键词 "US Lanai Cat Sanctuary"
# 官网 https://lanaicatsanctuary.org/ → flag: flag{...}
```

## 变体与关联

- 无 GPS 的纯环境线索版：先用车型销售市场 + 方向盘 + 车牌判断国家，再由教堂/桥/河流组合在地图上比对（瑞典哥德堡案例：凯迪拉克+左舵+教堂尖顶+桥+河 → Google 图片反查 gothenburg → 地图关键词“瑞典哥德堡 教堂”核对街景）。
- Geoguessr 类技巧可系统化环境线索（道路标线、路桩、车牌、语言、植被），用于批量判断国家/地区。
- 与 ctf/misc 其它 OSINT 卡（用户名跨平台关联、历史论坛帖定位、作品溯源）同属公开信息溯源族，本案是"图片→地理→组织"维度。

## 检测与防御

- 发布图片前剥离元数据（`exiftool -all=`，注意社交平台二次压缩后仍可能残留 GPS）；对含密级地点的照片同时避免路牌、门牌、独特地标与车牌入镜。
- 同一地点的多角度照片会暴露可拼合的地标拓扑，裁剪/模糊不足以防御环境线索定位；敏感设施照片应整体避免公开。
- 自查：定期用图片反查检查组织内部照片的扩散面；公开渠道出现带 GPS 元数据的内部照片应视为位置泄露事件处置。
