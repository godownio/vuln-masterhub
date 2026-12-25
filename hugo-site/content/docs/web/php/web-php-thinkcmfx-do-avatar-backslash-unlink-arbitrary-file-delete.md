---
id: web-php-thinkcmfx-do-avatar-backslash-unlink-arbitrary-file-delete
title: ThinkCMFX 2.2.3 前台头像 do_avatar 任意文件删除：str_replace('/', '') 只滤正斜杠，Windows ..\ 反斜杠穿越 sp_delete_avatar → Storage::unlink
type: scenario
domain: web
path: web/php
technique: thinkcmfx-do-avatar-backslash-unlink-file-delete
affected_versions: ThinkCMFX 2.2.3
tags:
- php
- thinkcmf
- cms
- arbitrary-file-delete
- path-traversal
- unlink
- windows
- backslash
- avatar
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1388
  verified_at: '2026-12-19T13:37:14+08:00'
  notes: 已对照原文 content.md 与 14 张图核对：ProfileController::do_avatar 的 str_replace('/','',$imgurl) 过滤、sp_delete_avatar 拼 data/upload/avatar/ 后 Storage::has/unlink(image 09/10)一致；原文明确只能 Windows 删除、演示字段写作 mgurl 而源码为 I('post.imgurl') 均已在卡内注明；图 07/08 未见删除前后对照，删除结论系源码推导，confidence=medium 合理；affected_versions 2.2.3 有文章标题与正文依据；dedup 候选 MetInfo/YXcms 等为不同应用或不同过滤手法，非同链。
url: /docs/web/php/web-php-thinkcmfx-do-avatar-backslash-unlink-arbitrary-file-delete/
draft: false
kb_aliases:
- ThinkCMFX 任意文件删除
- do_avatar 路径穿越
- sp_delete_avatar unlink 穿越
- ThinkCMF 2.2.3 头像删除文件
- imgurl 反斜杠穿越
- str_replace 正斜杠过滤绕过 unlink
---

## 一句话结论

ThinkCMFX 2.2.3 前台用户保存头像的 `User/Profile::do_avatar` 只做了 `$imgurl=str_replace('/','',$imgurl)`，把正斜杠删掉却留下 `\` 和 `..`；在 Windows 上 `\` 同样是目录分隔符，`imgurl=..\..\..\..\..\1.txt` 这类串被存进用户头像后，下一次请求的 `sp_delete_avatar($old_img)`（或保存失败分支的 `sp_delete_avatar($imgurl)`）会把它拼成 `data/upload/avatar/` + 穿越串，经 `\Think\Storage::has()` 判断存在后 `\Think\Storage::unlink()` 删除服务器上任意文件（仅 Windows 生效）。

## 原理

- **入口**：`application/User/Controller/ProfileController.class.php` 的 `do_avatar()`（前台用户头像保存）：

```php
public function do_avatar() {
    $imgurl=I('post.imgurl');
    //去'/'
    $imgurl=str_replace('/','',$imgurl);
    $old_img=$this->user['avatar'];
    $this->user['avatar']=$imgurl;
    $res=$this->users_model->where(array("id"=>$this->userid))->save($this->user);
    if($res){
        //更新session
        session('user',$this->user);
        //删除旧头像
        sp_delete_avatar($old_img);
    }else{
        $this->user['avatar']=$old_img;
        //删除新头像
        sp_delete_avatar($imgurl);
    }
    $this->ajaxReturn($res);
}
```

- **过滤缺陷**：`str_replace('/','',$imgurl)` 只删正斜杠 `/`，不删反斜杠 `\`，也不处理 `..`。在 Windows 文件系统里 `\` 与 `/` 都是目录分隔符，把 `/` 删干净后反斜杠路径仍能正常解析与上跳；Linux 只认 `/`，删掉 `/` 后剩下的 `..\..` 只是一个带点号的普通文件名，因此文章明确此漏洞「只能 windows 删除」。
- **删除点**：`application/Common/Common/function.php` 的 `sp_delete_avatar($file)`：

```php
function sp_delete_avatar($file)
{
    if($file){
        $file='data/upload/avatar/'.$file;
        if (\Think\Storage::has($file)) {
            \Think\Storage::unlink($file);
        }
    }
}
```

  它把用户可控的 `$file` 直接拼在 `data/upload/avatar/` 后面，`Think\Storage::has` 做存在性判断、`Think\Storage::unlink` 最终 `unlink`（本地存储）。
- **触发哪个分支**：`if($res)` 成功分支删除的是 `$old_img`（本次请求前 session/DB 里保存的旧头像值），所以需要两次请求：第一次用 `imgurl=..\..\..\1.txt` 这样的穿越串把头像保存下来（`str_replace` 后仍是合法字符串，`save` 成功），第二次再调 `do_avatar`，`$old_img` 就是上次的穿越串 → `sp_delete_avatar($old_img)` 删除目标文件。若 `save($this->user)` 返回 0/`false`（无变化或出错），则走 else 分支 `sp_delete_avatar($imgurl)` 直接用本次参数删除。
- **为何能删任意文件**：相对路径 `data/upload/avatar/../..` 被 Windows 逐段消去，`..\` 的层数按目标文件相对站点根目录/入口目录的位置调整；只要目标文件存在且 Web 进程有删除权限，`has()` 为真即进入 `unlink`。文章演示把 `1.txt` 建在站点目录、以 `..\..\..\..\..\1.txt` 作 `imgurl`。
- **前提**：走的是前台用户头像接口，需要前台用户登录态（`$this->user`、`$this->userid` 来自 session）；文章原文在演示处把字段写成 `mgurl=`，而源码是 `I('post.imgurl')`，实际请求字段名应为 `imgurl`（原文疑为笔误）。
- **证据强度**：文章只给出源码截图（do_avatar、sp_delete_avatar）与演示目录截图，截图 07/08 中 `1.txt` 仍可见、未见删除成功后的对比截图，删除效果系按源码推导，未在本文复现，故 confidence=medium。

## 触发条件

- 目标为 ThinkCMFX 2.2.3（文章标题与源码路径标记的版本）。
- Web 运行在 Windows（反斜杠 `\` 可作目录分隔符）；Linux 下不成立。
- 存在前台用户登录态，可访问 `index.php?g=User&m=Profile&a=do_avatar` 并 POST `imgurl`。
- `data/upload/avatar/` 目录可解析到（相对路径基目录为站点入口所在目录），目标文件真实存在且 Web 进程有删除权限。
- `Think\Storage` 使用本地存储（默认）时 `unlink` 走本地文件系统。

## 利用步骤

1. 注册/登录前台用户，抓取头像保存请求：`POST /index.php?g=User&m=Profile&a=do_avatar`（表单字段 `imgurl`）。
2. 准备并确认目标文件存在（文章演示在站点下新建 `1.txt`），按 `data/upload/avatar/` 到该文件的相对层级数出 `..\` 个数。
3. 第一次请求提交 `imgurl=..\..\..\..\..\1.txt`，让穿越串被 `str_replace('/','')` 后原样保存进用户头像字段（`save` 成功即进入 session 与 DB）。
4. 第二次请求再次调用 `do_avatar`（`imgurl` 可换成任意普通字符串），成功分支的 `sp_delete_avatar($old_img)` 拿到上一次的穿越串 → 拼成 `data/upload/avatar/..\..\..\..\..\1.txt` → `has()` 为真 → `unlink()` 删除目标文件。
5. 若某次 `save()` 返回 0/`false`，else 分支会直接 `sp_delete_avatar($imgurl)`，用当前 `imgurl` 的穿越串即可当场删除。
6. 验证目标文件消失；按需调整 `..\` 层数删除站点内其它文件（配置、安装锁、日志等）。

## PoC

```http
POST /index.php?g=User&m=Profile&a=do_avatar HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: <前台用户会话>

imgurl=..\..\..\..\..\1.txt
```

原文演示处该字段写作 `mgurl`；按源码 `I('post.imgurl')` 参数名应为 `imgurl`。发送两次（第二次 `imgurl` 用普通值触发删除旧头像），或一次让 `save` 失败走 else 分支。穿越层数需按目标文件相对 `data/upload/avatar/` 的深度调整。

## 变体与关联

- 同模式不同应用：[[web-php-metinfo-dodelete-zip-backslash-unlink-traversal]]（MetInfo `dodelete_zip` 同样 `str_replace('/','')` 只滤正斜杠 + Windows `..\` 穿越 + unlink，但需后台管理员）；[[web-php-ibos-database-restore-key-unlink-traversal]]（IBOS 数据库恢复 `key[]` 同类过滤缺陷）。
- 变体：第二次请求若只需触发旧头像删除，可传任意合法地址；若想走 else 分支直接删除，需要让 `users_model->save()` 返回 0/`false`。
- 边界：Linux 不成立；过滤同时去掉 `\` 与 `/`、`basename()` 截断文件名、或 `realpath()` 后校验前缀时失效；目标文件必须先存在（`has()` 为真）且 Web 进程可删。

## 检测与防御

- 修复：头像字段只接受白名单文件名（`basename()` + `^[A-Za-z0-9_.-]+$` 且拒绝 `..`），删除前用 `realpath()` 确认目标位于 `data/upload/avatar/` 内；过滤同时处理 `/` 与 `\`。
- 检测：`do_avatar` 的 `imgurl` 参数出现 `..`、`\`、`%5c`；`data/upload/avatar/` 之外的文件被 Web 进程删除；头像字段出现带 `..` 的异常值。
- 加固：Web 进程最小权限、禁止 Web 目录可写敏感文件；文件完整性监控与操作审计。
