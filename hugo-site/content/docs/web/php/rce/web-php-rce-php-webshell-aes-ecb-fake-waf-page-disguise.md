---
id: web-php-rce-php-webshell-aes-ecb-fake-waf-page-disguise
title: PHP 加密 WebShell 免杀与伪造云 WAF 拦截页伪装：AES-128-ECB 加密 eval 载荷 + 类/变量函数间接调用，无参访问返回阿里云 WAF 405 页
type: scenario
domain: web
path: web/php/rce
technique: php-webshell-aes-ecb-fake-waf-page-disguise
tags:
- php
- webshell
- evasion
- av-bypass
- waf
- disguise
- aes
- godzilla
- scanner-bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1055
  verified_at: '2026-12-10T23:16:35+08:00'
  notes: 已对照原文与全部20张图核对：AES-128-ECB静态密文常量+openssl_decrypt+$$filename/@eval间接调用、$cfile=$_GET[随机参数]类分发、文件末尾405/493阿里云WAF伪造页（真实errors.aliyun.com/g.alicdn.com资源）、哥斯拉连接Success（16）、修复前GetConfigKey页（18）、493页（19）、405页（20）均与图一致。验证中修正两处：1) AES密钥派生应为md5(key).substring(16)即后16位（原文生成器代码），原卡误写前16位；2) WAF模板厂商名改为实际类名AliyunWAF/TmshenWAF/TsecWAF/AnyuWAF/SafeLineWAF/SafedogWAF/WangsuWAF，并补JSPX模板数。dedup最近邻godzilla-aes-session-webshell-disguise为session两阶段+假登录页，非同一利用链；无来源作者URL泄漏，原文未标组件版本
url: /docs/web/php/rce/web-php-rce-php-webshell-aes-ecb-fake-waf-page-disguise/
draft: false
kb_aliases:
- XG_NTAI phpdemo6
- PHP 免杀马
- 伪造阿里云 WAF 页面
- 加密 webshell 伪装
- openssl_decrypt eval webshell
- 405 假页面 webshell
- WebShell 免杀模板
---

## 一句话结论

把 PHP WebShell 的 eval 载荷用 AES-128-ECB 加密成 Base64 常量写入文件，运行时 `openssl_decrypt` 解密后经变量函数（`$$name`）与类/静态方法分发间接 `eval`，同时在文件末尾输出一段伪造的阿里云 WAF 拦截页（405/493 状态 + 真实阿里云 CDN 资源引用）；直接访问或扫描器请求看到的是“被云 WAF 拦截”，哥斯拉等客户端带参数连接时才执行真正的加密载荷，从而同时规避静态查杀与人工/扫描识别。

## 原理

- **静态特征隐藏**：落地文件不含明文命令、`eval($_POST[...])` 直连结构或可读的 payload；真正的 PHP 载荷以 AES-128-ECB 密文 Base64 常量的形式存在，密钥取生成密钥串 MD5 十六进制串的后 16 位（原文生成器 `key2 = md5(key).substring(16)`，写入 `$sign`；密钥串缺省时可随机生成），只有运行时才解密。
- **间接调用链**：示例结构为 `$file = openssl_decrypt(base64_decode($fileurl), "AES-128-ECB", $sign, OPENSSL_PKCS1_PADDING); $file_error = $$filename; @eval($file_error);`——先解密得到方法名/代码字符串，再通过可变变量与 `@eval` 执行；外层用随机命名的类与静态方法（如 `getPriv()` 返回方法名、`[$cfile,[$cfile,'getPriv']()]` 动态调用）增加阅读与规则匹配难度。
- **入口参数门控**：客户端连接时带随机 GET 参数（如 `?z7asuj=cfile`）选择类名并触发分发；不带参数或参数不符时，载荷逻辑不执行，只剩页面伪装部分输出。
- **伪造 WAF 页伪装**：文件末尾输出一段从真实阿里云 WAF 拦截页复制的 HTML（含 `errors.aliyun.com` 图片、`g.alicdn.com` 脚本等真实资源引用），并设置 `http_response_code(405)`（或 493）与 `Content-Type: text/html`。浏览器/扫描器直接访问时看到“抱歉，由于您访问的 URL 有可能对网站造成安全威胁，您的访问被阻断”，误以为目标站点有云 WAF 保护、该 URL 已被拦截，从而降低进一步人工审计的概率；部分扫描器还会把 405/493 当作“被防护”而跳过。
- **生成器与模板**：这类马可由免杀生成器产出（如 XG_NTAI 的 phpdemo6 模板，内置 1 种 ASP、8 种 PHP、8 种 JSP、5 种 JSPX 模板、7 种 WAF 伪装页与 2 种流量加密方式），WAF 伪装页模板类包括 AliyunWAF、TmshenWAF、TsecWAF、AnyuWAF、SafeLineWAF、SafedogWAF、WangsuWAF（另可 custom）；也可手工把同类 HTML 片段追加到任意 webshell 之后。
- **为什么成立**：静态查杀依赖明文特征与已知 webshell 结构，加密载荷 + 间接调用使文件看起来像“普通类 + 一段 HTML”；访问层伪装则利用防护产品的“拦截页”语义，把 webshell 文件本身包装成被拦截的受害 URL，欺骗扫描与人工判断。文章的实测（2025-03 时点）中，原始哥斯拉马多引擎告警，此类模板生成的马在微步 1/26、长亭 WebShell 检测“无风险”，且哥斯拉可正常连接执行命令。

## 触发条件

- 目标 PHP 环境可写入/上传 PHP 文件，且未禁用 `openssl_decrypt`、`eval`、可变变量与动态方法调用。
- 攻击者掌握生成器（或手工构造同等结构），并能用哥斯拉等客户端以对应加密器/参数连接。
- 目标静态查杀以明文特征/正则为主，未启用强 RASP 或针对加密载荷的行为检测；扫描器/蓝队依赖页面外观判断。
- 伪装页只在访问层生效，不改变实际执行逻辑；若防护对文件内容做深度解码或内存行为检测，仍可能被发现。

## 利用步骤

1. 生成或构造加密马：将哥斯拉 payload（或自定义代码）用 AES-128-ECB 加密并 Base64 编码，写入 `$fileurl` 常量；密钥写入 `$sign`；类方法中 `openssl_decrypt` 后经 `$$filename`/`@eval` 执行。
2. 在文件末尾追加伪造 WAF 页：随机变量存放 Base64 的 WAF HTML，设置 405/493 状态码并输出；可按需选择 AliyunWAF/SafedogWAF/SafeLineWAF 等模板。
3. 上传到目标 Web 目录；直接浏览器访问（不带入口参数）应看到伪造的 WAF 拦截页，确认伪装生效。
4. 用哥斯拉等客户端配置 URL（带入口参数，如 `?z7asuj=cfile`）、密码、密钥与对应加密器，测试连接并执行 `whoami` 等命令验证载荷。
5. 通过代理抓包确认业务流量为加密数据、页面响应与 WAF 页外观一致，再开展后续操作。
6. 若伪装页未出现，检查输出条件（如被 `if(count($_REQUEST))` 之类的判断包住，而入口参数使其恒为真），改为无条件输出或调整判断。

## PoC

最小结构示意（密钥/载荷为占位，非可用马）：

```php
<?php
error_reporting(0);
class cFile {
    public static function selectFile($filename){
        $sign = '<md5(key) 后 16 位，即 substring(16)>';
        $fileurl = '<AES-128-ECB 加密载荷的 Base64>';
        $file = openssl_decrypt(cFile::de($fileurl), "AES-128-ECB", $sign, OPENSSL_PKCS1_PADDING);
        $file_error = $$filename;
        @eval($file_error);
        return "filename";
    }
    public static function getPriv(){ return 'selectFile'; }
    public static function de($fileurl){ return base64_decode($fileurl); }
}
$cfile = $_GET['<随机入口参数>'];
$error = [$cfile, [$cfile, 'getPriv']()];
$error('file');

$wafPage = '<Base64 编码的伪造 WAF 拦截页 HTML>';
header('Content-Type:text/html;charset=utf-8');
http_response_code(405);
echo base64_decode/**/($wafPage);
```

伪造页可取真实云 WAF 拦截页的 HTML（标题、错误码、事件 ID、拦截 URL、返回按钮，引用云厂商 CDN 的图片/JS），按需替换为 405 或 493 状态。

## 变体与关联

- WAF 模板变体：AliyunWAF（405/493）、TmshenWAF、TsecWAF、AnyuWAF、SafeLineWAF、SafedogWAF、WangsuWAF 等；伪装页也可换成普通 404/403 页面。
- 加密变体：AES-128-ECB 可换成 AES-CBC、XOR+Base64 或自定义编码；入口分发可改为固定参数、Cookie 或 UA 判断。
- 免杀强度差异：原始哥斯拉默认马、ByPassGodzilla（Chr 字符串 + 垃圾注释 + 变量重命名）、Webshell_Generate（`preg_replace` 拼 `base64_decode` + 类包装）在 2025-03 时点的多引擎与微步检测中仍有告警；本模板（加密载荷 + WAF 页）告警最少。
- 关联卡片：[[web-php-rce-godzilla-aes-session-webshell-disguise]]（同为 AES-128-ECB 加密马，但采用 session 两阶段载荷 + 用户名不匹配返回 403 假登录页，本卡为静态加密常量 + WAF 页伪装）；[[web-php-rce-godzilla-default-php-xor-base64-encoder-defender-bypass]]（哥斯拉默认编码器的 Defender 免杀）；[[web-php-rce-godzilla-xor-base64-multiversion-scanner-bypass]]。
- 边界：RASP、内存行为监控、流量解密/重放分析可识破加密通道；WAF 页与真实防护产品响应头、Server 指纹、站点域名不一致时，细心的蓝队可识别伪造；查杀结果随时间与特征库变化，不代表长期有效。

## 检测与防御

- **检测（文件）**：PHP 文件中出现大段 Base64 常量 + `openssl_decrypt`/`base64_decode` + 可变变量/动态方法调用组合；文件末尾附带与本机防护产品不符的 WAF 拦截页 HTML 或 405/493 输出逻辑；随机命名类 + `getPriv` 式方法分发。
- **检测（访问）**：同一 URL 不带参数返回“WAF 拦截页”，带特定参数却返回加密二进制/异常内容；响应头中缺少真实云 WAF 的标识（如 `Server: Tengine`、`Ali-Swift` 等）而页面却自称阿里云拦截；拦截页中的事件 ID/拦截 URL 与本机日志不对应。
- **防御**：部署 RASP 或 PHP 扩展级 hook，监控 `eval`/动态函数调用/解密后执行的组合行为；文件完整性监控与上传目录不可执行策略；WAF 日志与页面响应一致性校验；对“自称 WAF 拦截页”的响应核验真实防护产品指纹。
