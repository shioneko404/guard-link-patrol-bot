# ⛓️ 看守（惡意連結巡邏機器人）

> 粉絲自製，與《魔法少女ノ魔女裁判》官方無關；角色圖片版權屬於原作，這裡不附頭像。其他魔女在 [witch-bots](https://github.com/shioneko404/witch-bots)。

（看守不說話。只會默默巡邏，把貼惡意連結的人帶出去。）

## 怎麼運作

- **確定是惡意的連結**（假冒 Discord／Steam 的網域、免費 Nitro 之類的詐騙網址、管理員加進封鎖清單的網域）：刪除訊息並直接踢出，頻道會出現「（已處決一名共犯）」。
- **可疑的連結**：刪除訊息並記一次警告；滿 3 次就踢出。
- 短網址會先展開，看最後連到哪裡再判斷。
- 白名單裡的網站（YouTube、Twitter、Pixiv 等）不會檢查。
- 管理員、有踢人或停權權限的人不會被巡邏。

## 指令

| 指令 | 誰能用 | 說明 |
|---|---|---|
| `/warnings view / clear / remove 成員` | 踢出成員 | 查看、清除或扣除某人的警告 |
| `/guard-setup log 頻道` | 管理伺服器 | 警告和處決紀錄要送到哪 |
| `/guard-setup log-off` / `status` | 管理伺服器 | 停送紀錄／查看設定和權限 |

## 架設

照 [共通架設教學](https://github.com/shioneko404/witch-bots#共通架設教學nodejs-的機器人) 做，這隻要注意：

- **特權 Intent**：要開「**Message Content Intent**」（要看得到訊息裡的連結）。
- **邀請權限數字**：`274878000130`（踢出成員、管理訊息、看頻道、發訊息、嵌入連結、讀取訊息紀錄）
- `.env` 填 `DISCORD_TOKEN`。
- **看守的身分組要拖到一般成員上面**，不然踢不了人。
- 選填 `WARDEN_ENV`：如果你也架了[典獄長](https://github.com/shioneko404/warden-guide-bot)，填典獄長 `.env` 的路徑，警告和私訊就會改用典獄長的帳號發出（典獄長不在的伺服器自動改回看守的旁白）。不填就全部是看守的旁白。

## 設定檔 `config.json`

- `warningsBeforeKick`：幾次警告後踢出（預設 3）。
- `whitelistDomains`：不檢查的網站。
- `extraBlockDomains`：一律當成惡意的網域（自己加）。
- `exemptRoleIds`：不巡邏的身分組 ID。

警告次數存在 `state.json`，各伺服器設定存在 `guildConfig.json`。

## 授權

MIT
