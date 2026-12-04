# BDSNameProbe 1.1

只记存放名字。不读剪贴板内容，不读钥匙串里的值，不读登录记录。

## 用法

1. TrollFools 注入 `BDSNameProbe.dylib` 到百度极速。可以和现有极速插件一起注。
2. 打开极速，进一次登录页。
3. 打开后等十几秒，再点右边绿色「名字」，把文本发回来。1.1 会主动调用广告唯一号和语音身份的读取。剪贴板是空的时候，极速自己会新建一串。文本里只出现名字。

## 文本里看什么

- `剪贴板名=` 广告唯一号、语音身份用的剪贴板全名
- `AppGroup组名=` 和 `SAPILoginShareService.appGroupID=` 上次登录那组的组名
- `AppGroup键=` 这组里读过的键名
- `钥匙串Copy/Add/Update` 后面的 `service` `account` `group`
- 带 `★zid调用期间` 的那几行，是读 `sf_zid` 时碰到的名字
