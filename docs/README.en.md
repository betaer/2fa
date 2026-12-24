# 2FA · Local OTP tool

Open the [offline build](review.html) locally or serve the project over HTTPS. Paste an authorized setup key, a single OTP URI or a QR image. The app computes locally, with no remote OTP endpoint, analytics or persistent account store.

A bare Base32 key defaults to TOTP, SHA-1, 6 digits, 30 seconds. Expand advanced settings to override those values. HOTP requires a counter and only advances on explicit request. Reloading clears the counter. Extended formats include 7 digits, GOST R 34.11-2012 (256 and 512), Steam and Battle.net presets. Other apps may not accept these extensions. No platform enrollment, credential extraction or account recovery is provided.

Images can be PNG, JPEG, WebP or GIF (including legacy exports). Only the default image or first frame is scanned. For an imported image, expand “编辑参数” to edit the decoded URI or individual fields. The URI and secret are masked by default. Use “恢复原始参数” to restore the scanned configuration. After revealing a QR code, click “下载 PNG” to save it as `2FA-betaer.github.io.png`. The file contains the full secret and remains on disk after the dialog closes. QR exports use `betaer.github.io` as the account label only when the name is missing. Existing account names and issuers are preserved.

Treat configuration links and QR codes like long-term secrets. Use trusted devices and never post secrets to an issue. See the [main README](../README.md) for input formats, tests, deployment, local JS API and third-party licenses.
