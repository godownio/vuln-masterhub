---
id: web-php-rce-godzilla-php7-gc-bypass-disable-functions
title: 蚁剑不可用时改用哥斯拉：php7-gc-bypass 载荷绕过 disable_functions/open_basedir 执行命令与跨目录文件管理，工具被查杀则 base64 文本上传后解码
type: scenario
domain: web
path: web/php/rce
technique: godzilla-php7-gc-bypass-disable-functions-open-basedir
tags:
- webshell
- godzilla
- php7
- disable-functions
- open-basedir
- bypass
- c2
- socat
cve: []
severity: critical
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V905
  verified_at: '2026-11-17T13:42:54+08:00'
  notes: '已对照原文与22图核对：图10哥斯拉连接/Addons/test/config.php(PHP 5.6.30)、图11 wwwroot跨目录浏览、图12 payload php7-gc-bypass执行whoami回显www、图13 nc监听、图14上传成功、图15/16/17/18 test1与base64 -d还原test2(1.27MB)、图19 socat tty监听、图20 bash-4.2 ifconfig与插件页签(BypassOpenBasedir/PZip/代码执行/BypassDisableFunctions)、图21 Linux_Exploit_Suggester(kernel 3.10.0 CVE-2014-0038)、图22 dcow Exploit failed且id仍为www，均与卡一致。已修正：原文初期shell为PHP 5.6.30，php7-gc-bypass需换PHP7 shell使用（原文“这条shell的php版本是5所以我找寻了一个php7的进行bypass”），卡内利用步骤/PoC原把两者混为同一URL，已澄清；open_basedir原文未点名，改为“目录受限/推断”表述；knowledge与staging已同步。dedup：与php7-backtrace-uaf(蚁剑插件, bug #76047)、PHP8 UAF zif_system、concat-array UAF(bug #81705)机制与工具均不同；库内无其它godzilla gc-bypass卡，非同链。未验证点：php7-gc-bypass内部利用细节原文未展开，卡内按已知载荷机制概述;未复现；目标环境版本不等同受影响版本，未设affected_versions；frontmatter无sources/source_url。'
url: /docs/web/php/rce/web-php-rce-godzilla-php7-gc-bypass-disable-functions/
draft: false
kb_aliases:
- 哥斯拉 php7-gc-bypass
- Godzilla 绕过 disable_functions
- BypassDisableFunctions 插件
- BypassOpenBasedir 插件
- 蚁剑连不上换哥斯拉
- base64 上传 socat 绕过查杀
---

## 一句话结论

已有 PHP webshell 但目标 `disable_functions` 禁用 system/exec 等函数、目录访问受限，且蚁剑无法连接时，改用哥斯拉（Godzilla）客户端；在可用的 PHP 7 shell 上把 payload 切换为内置的 `php7-gc-bypass`，配合 BypassDisableFunctions/BypassOpenBasedir 插件，即可在不调用被禁函数的前提下执行命令（whoami 回显 www、ifconfig 正常输出）并在文件管理中跨目录浏览定位目标站点；上传 socat 等二进制被查杀时，可 base64 成文本上传后在目标端 `base64 -d` 还原执行。

## 原理

- **disable_functions/open_basedir 是调用层限制**：它们约束脚本能调用哪些函数、能访问哪些路径，但不阻止解释器内部的漏洞利用。`php7-gc-bypass` 是哥斯拉内置的 PHP7 专用绕过载荷（利用 PHP7 垃圾回收机制的 UAF 获得不受 `disable_functions` 约束的代码执行），因此普通一句话马调用 system/exec 无回显时，切换该 payload 即可恢复命令执行；取得内部执行能力后 `open_basedir` 的路径限制同样不再拦得住文件管理器的跨目录访问（原文只描述“不能跨目录→换哥斯拉后可直接浏览 wwwroot”，未点名 open_basedir，此处为该现象的常见成因，属推断）。
- **管理端与马是两个层面**：蚁剑连不上不代表马失效——本例作者称目标带 gov 字样导致蚁剑无法连接，而浏览器直连与哥斯拉连接均正常。不同管理端的协议与流量特征不同，切换管理端是常见替代路径（另一种常见情形是明文流量被 360 等拦截，见关联卡）。
- **插件化绕过**：哥斯拉把绕过逻辑封装为可开关插件（BypassDisableFunctions、BypassOpenBasedir、PZip、代码执行等），用户不需要自己实现利用；`php7-gc-bypass` 提供执行能力，插件负责在受限环境下调用它完成命令执行、目录访问与上传等操作。
- **base64 上传绕过文件查杀**：socat 等工具以二进制上传时可能被内容检测查杀；base64 后文件是纯文本，原始二进制特征消失，目标端 `base64 -d` 还原后仍是原程序，行为不变。本例 VPS 上 `base64 ./socat > test1`，上传后目标端 `base64 -d /www/wwwroot/test1 > /www/wwwroot/test2` 得到约 1.27MB 的可用文件。

## 触发条件

- 已获得可执行的 PHP webshell（本例入口为 OneThink 后台的插件配置路径 `/Addons/<plugin>/config.php`），目标为 PHP 7.x。
- `disable_functions` 禁用 system/exec/shell_exec 等命令函数；存在目录限制（原文表现为前一个 shell“不能跨目录”，换哥斯拉后可浏览 wwwroot，未明确说明是否为 open_basedir）。
- 哥斯拉客户端可连上（其加密流量未被拦截），目标允许写入文件。
- base64 上传方案要求目标端存在 base64 命令与可写目录。

## 利用步骤

1. 确认 webshell 可用但命令无回显：浏览器直连正常、蚁剑连接失败或执行命令无输出。
2. 哥斯拉新建 shell，URL 填现有 shell 路径（原文初期 shell 为 OneThink 插件路径 `http://host/Addons/test/config.php`，PHP 5.6.30）；`php7-gc-bypass` 是 PHP7 专用载荷，需换用 PHP 7 的 shell 再选该 payload（原文 img/12 的 whoami=www 即 PHP7 shell 下的回显）。
3. 命令执行/虚拟终端运行 `whoami` 确认回显（本例 `www`），再运行 `ifconfig` 等确认网络与权限。
4. 打开 BypassDisableFunctions/BypassOpenBasedir 插件或直接使用文件管理，跨目录浏览 wwwroot 下各站点目录，定位目标站点文件。
5. 上传工具：攻击机 `base64 ./socat > test1`，经文件管理上传 test1；目标端 `base64 -d /path/test1 > /path/test2` 还原并执行。
6. 尝试反弹 shell/提权（本例直接 bash/php/openssl/msf 反弹均被拦截，提权 exp 也均失败，未拿到 root）。

## PoC

```text
# 哥斯拉连接（原文）
URL:     http://<target>/Addons/test/config.php   # 初期 PHP 5.6.30 的插件 shell
payload: php7-gc-bypass                            # 用于另寻的 PHP 7 shell（img/12）
command: whoami      -> www
command: ifconfig    -> 正常网络配置回显

# 工具被查杀时的 base64 文本上传
# 攻击机：
base64 ./socat > test1
# 目标端（test1 经 webshell 上传后）：
base64 -d /www/wwwroot/test1 > /www/wwwroot/test2
chmod +x /www/wwwroot/test2
```

## 变体与关联

- 管理端替换：蚁剑→冰蝎（360 拦明文流量）、蚁剑→哥斯拉（本例）；也可换用自定义加密马。
- 绕过引擎：哥斯拉还内置 php_xor、php_base64 等编码器及 BypassOpenBasedir、PZip 等插件，按目标 PHP 版本和限制组合使用。
- 工具落地：base64 文本化上传、分卷上传、压缩后上传再解压。
- 关联：[[pentest-c2-antsword-blocked-switch-behinder-encrypted-channel]]、[[pentest-c2-godzilla-memorype-inmemory-pe-cs-beacon]]、[[defense-forensics-godzilla-php-webshell-traffic-decode]]、[[defense-forensics-godzilla-php-payload-param-framing-module-dispatch]]、[[pentest-c2-reverse-shell-tty-upgrade-pty-stty-script-socat]]。

## 检测与防御

- `disable_functions`/`open_basedir` 不能作为唯一防线：结合 PHP-FPM 池隔离、禁用危险扩展、WAF 与 webshell 检测；监控 `php7-gc-bypass` 特征流量与异常 PHP 进程。
- 哥斯拉流量识别见关联取证卡；重点监控 `/Addons/<随机名>/config.php` 一类非常规 PHP 文件的访问与写入。
- 监控 web 目录内的大体积单行 base64 文本文件，以及随后出现的 `base64 -d`、`chmod +x`、socat/nc 执行行为。
- 禁止 web 进程写可执行目录和主动外联；对出站连接做限制与告警。
