# 2FA · 本地动态验证码

[English](docs/README.en.md) · [需求与验收](docs/requirements.zh-CN.md) · [单文件离线版](docs/review.html)

https://betaer.github.io/2fa/

下载离线版后在可信浏览器打开，或将本项目部署到 HTTPS 静态站点。所有依赖随仓库提供，无需安装 npm 包。仅使用本人或获授权的设置密钥，切勿在 Issue 中提交密钥、配置链接或二维码。

## 使用方式

粘贴密钥、配置链接或单个绑定二维码图片。粘贴不会切换模式。在「密钥 / 链接」页面空白处粘贴有效配置时，只会填入空的密钥框。粘贴图片请先切到「二维码图片」，在输入框外粘贴。支持选择、拖放或粘贴 PNG、JPEG、WebP 和 GIF 图片（单张不超过 8 MiB、1600 万像素）。旧版保存的静态 GIF 可以直接导入，动图仅识别默认画面或首帧。时间型验证码自动刷新，点击复制才写入剪贴板。临时多账号各自独立计时或计数。

| 输入 | 处理方式 |
| --- | --- |
| Base32 密钥 | 默认 TOTP、SHA-1、6 位、30 秒。支持分组空格、短横线、大小写以及正确填充 |
| 带前缀的密钥 | 用 `hex:` 或 `base64:` 明确指定编码。编码本身不能决定 OTP 类型 |
| `otpauth://totp/` 或 `otpauth://hotp/` | 读取标签、issuer、secret、algorithm、digits、period 或 counter，二维码与文本使用同一解析器 |
| `steam://BASE32`、`otpauth://steam/`、TOTP 带 `encoder=steam` | SHA-1、30 秒、5 个 Steam 字符 |
| `otpauth://battle/`、`battle.net://BASE32`、TOTP 带 `encoder=battle` | Battle.net 兼容预设，SHA-1、30 秒、8 位。仅处理已有密钥 |

高级参数默认折叠，可修改类型、算法、位数和周期或计数器。服务商与用户名从配置自动读取，保留用于多账号区分和二维码导出，无需填写。Steam 与 Battle.net 收在「专用格式」下。「恢复自动识别」重新读取原始输入，HOTP 也会回到原始计数。不会从账号名猜算法。普通网址、多条配置和 Google Authenticator 批量迁移包不支持。

- **TOTP / HOTP** 支持 6、7、8 位。默认 SHA-1，也可选 SHA-256、SHA-512、GOST 34.11-2012 256 或 512。建议保持签发方给出的值。周期为 1–999 秒。
- **HOTP** 需填写当前计数器，范围为 0 到 2⁶⁴−1。只有点击「下一个码」才递增。工具不持久化进度，随意推进可能与原服务失步。
- **兼容性** [RFC 4226 §5.3](https://www.rfc-editor.org/rfc/rfc4226.html#section-5.3) 允许 7 位，[Google Key URI](https://github.com/google/google-authenticator/wiki/Key-Uri-Format) 列出 6 和 8 位。GOST、Steam 和 Battle.net 使用扩展配置，其他验证器未必能识别。没有平台登录、提取密钥、推送确认或恢复功能。
- **本机处理** 页面不主动上报、不加载第三方网络脚本、不写本地存储。切到后台时遮挡验证码，连续 5 分钟无操作或刷新会清空。托管方仍可能记录访问元数据。扩展、剪贴板和截图可能留存敏感信息。绑定二维码等同于长期密钥。低于 10 字节的密钥会被拒绝，10–15 字节仅允许取码。

导入二维码图片后，密钥（Base32）会自动填入图片下方的输入框，可直接替换或点击「显示」再修改。展开「编辑参数」可修改配置链接、账号名称、发行方、类型、算法、位数和周期或计数器。链接与密钥默认遮挡，收起后重新隐藏。参数有变化时才显示「重新生成二维码」，点击「恢复原始参数」可撤销修改。修改仅在本机生效，不会更新原服务的验证设置。

确认显示二维码后，点击「下载 PNG」即可将图片保存到本地，默认文件名为 `2FA-betaer.github.io.png`。图片含完整密钥，收起二维码不会删除已下载的文件。导出时，缺少账号名称的配置默认显示为 `betaer.github.io`。原有账号名称和发行方会保留，显示名称不参与验证码计算。

## 开发与自托管

在仓库根目录执行以下命令。测试使用 Node.js 22+，本地预览可运行 Python 3 静态服务器并打开 http://localhost:8080/ 。

```sh
node scripts/build.mjs
node --test tests/otp.cjs
node tests/ui.cjs
python3 -m http.server 8080 --bind 127.0.0.1
```

静态部署保留 index.html、style.css、app.js、totp.js、qr.js 和 vendor/。建议使用独立来源、HTTPS 以及 HTTP 响应头 Content-Security-Policy 的 frame-ancestors 'none' 指令。离线版由构建脚本生成，脚本及样式受 CSP 哈希约束。UI 测试使用 Node VM 和简化 DOM，不能替代真实浏览器验收。

本地 ESM 接口见 [otp.mjs](otp.mjs)，调用方自己保管输入，勿记录返回配置。示例使用 RFC 公开测试数据。

```js
import {parseSecret,getTotp} from './otp.mjs'
const c = parseSecret('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ')
const result = await getTotp(c, 59000) // 毫秒，result.code 为 287082
```

generate(config, seconds) 使用秒。HOTP 调用 generate(config)，需推进时调用 advance(config) 取得新配置。formatOtpAuth(config) 返回含密钥的完整 URI。

## 许可和验证

原创代码采用 [MIT](LICENSE)。[qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) 2.0.4 使用 MIT，[jsQR](https://github.com/cozmo/jsQR) 1.4.0 使用 Apache-2.0。[streebog](https://github.com/li0ard/streebog) 0.2.6 和 [noble-hashes](https://github.com/paulmillr/noble-hashes) 2.2.0 使用 MIT，合并为浏览器脚本。许可见 vendor/。测试采用 RFC 4226、6238 和 7836 的公开向量。请通过 GitHub 私密安全报告反馈安全问题，勿粘贴个人凭据。
