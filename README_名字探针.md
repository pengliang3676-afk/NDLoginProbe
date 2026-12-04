# BDSNameProbe 1.5

只记存放名字。不读剪贴板内容，不读钥匙串里的值，不读登录记录。

## 用法

1. TrollFools 注入 `BDSNameProbe.dylib` 到百度极速。可以和现有极速插件一起注。
2. 打开极速，按平时从上号到上完号走一遍。
3. 上完后点右边绿色「名字」，把文本发回来。

## 文本里看什么

上号过程中记到的名字在前；点导出时的整体盘点在后。

- `钥匙串Copy/Add/Update`：上号过程中读到或写过的 service / account / group
- `钥匙串现有`：点导出时极速还能看见的全部钥匙串条目名
- `剪贴板名=` / `剪贴板现有`：具名剪贴板；OpenUDID 槽和 MTJ 槽会专门查一遍
- `UserDefaults套名=` / `套件键`：百度相关套件里的键名
- `AppGroup组名=` / `AppGroup文件`：组路径和组里的文件相对路径
- `iCloud键=`：iCloud 键值名
- `Cookie名=` / `域=`：Cookie 名字和域名

`com.apple` 开头的套件不展开键。
