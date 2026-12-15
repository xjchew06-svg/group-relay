# 小組接力 Group Relay

**第13組｜115-1 程式設計概論期末專題**

小組任務協作與進度管理平台，讓成員集中管理任務、進度、行程與會議，減少反覆詢問及資訊分散的問題。

- [正式成果展示網站](https://group-relay-test.vercel.app)
- [已驗收的 v1.1.0 程式碼](https://github.com/xjchew06-svg/group-relay/tree/v1.1.0)

## 1. 專題動機與目標

小組作業常透過通訊軟體分配工作，但訊息容易被洗掉，成員也不一定知道其他人的進度、截止時間或可開會的時段。因此我們以學生小組合作為主要使用情境，開發能在電腦與手機使用的集中式協作平台。

## 2. 核心功能

| 模組 | 功能 |
| --- | --- |
| 帳號 | 註冊、登入、登出、電子郵件綁定與驗證、找回帳號及重設密碼 |
| 個人化 | 五種主題色、個人總覽、任務與行程快速跳轉 |
| 專案 | 建立及切換專案、邀請連結、成員權限管理 |
| 團隊 | 成員資料及技能管理、指派任務、移除與復原成員 |
| 任務 | 新增、編輯、指派、認領、截止時間、進度更新、提交及審核、取消與復原 |
| 行事曆 | 月曆切換、專案任務與行程、個人待辦及行程、到期提示 |
| 會議 | 候選時段、成員回覆、最終時段定案 |
| 回收機制 | 支援部分已刪除或取消項目的復原，依項目及權限而異 |
| 跨裝置 | 響應式網頁、PWA 安裝、雲端資料共享 |

## 3. 操作方式

1. 開啟成果展示網站，註冊並登入帳號。
2. 建立專案，透過邀請連結邀請其他成員加入。
3. 建立任務、設定截止時間，由成員認領或依權限指派。
4. 更新任務進度，透過個人總覽及專案頁查看最新狀態。
5. 使用行事曆安排工作，透過會議功能收集成員可參與的時段。

### 手機 PWA

- iPhone：使用 Safari 開啟網站，選擇分享 → 加入主畫面。
- Android：使用 Chrome 開啟網站，在選單選擇安裝應用程式或加到主畫面（依瀏覽器版本而異）。
- PWA 並非原生 App，核心操作需要網路；離線時顯示提示，不提供私人資料的離線快取。

## 4. 技術架構

```mermaid
flowchart TD
    A[電腦瀏覽器 / 手機 PWA] --> B[Python Flask]
    B --> C[database.py]
    C --> D[本機 SQLite]
    C --> E[雲端 Neon PostgreSQL]
    B --> F[Resend 電子郵件 API]
    G[GitHub] --> H[Vercel 新加坡部署]
    H --> B
```

前端使用 HTML、CSS、JavaScript，主要頁面模板由 Flask 渲染。後端使用 Python 處理帳號、權限、任務、會議及資料庫操作。正式環境使用 Vercel 與 Neon；本機可使用 SQLite。

## 5. 檔案結構

```text
app.py                  # Flask 路由、頁面模板、業務邏輯、PWA 路由
database.py             # SQLite / PostgreSQL 連線及查詢介面
schema_postgres.sql     # PostgreSQL 資料表結構
requirements.txt        # Python 套件需求
.python-version         # Python 3.12
.gitignore              # 排除本機環境、快取及資料庫檔案
static/pwa/             # PWA 圖示
tests/test_auth_access.py # 帳號、權限及功能測試
tests/test_postgres.py    # PostgreSQL 整合測試
README.md               # 專案說明（文件完善版新增）
```

## 6. 本機安裝與執行（Windows PowerShell）

先安裝 Python 3.12，下載 GitHub 的 ZIP 並解壓縮，在含有 `app.py` 的資料夾開啟終端機。

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

在同一個終端機設定本機專用的隨機密鑰，並清除可能繼承的雲端設定，以免誤連正式資料庫：

```powershell
Remove-Item Env:DATABASE_URL,Env:VERCEL,Env:SESSION_COOKIE_SECURE -ErrorAction SilentlyContinue
$env:SECRET_KEY = (.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))")
.\.venv\Scripts\python.exe -m flask --app app run
```

瀏覽器開啟 http://127.0.0.1:5000 。本機模式會使用 `group_relay.db`，與正式網站資料分開。停止服務可按 Ctrl+C。重新產生 SECRET_KEY 會使舊登入工作階段失效。

## 7. 雲端環境變數

| 名稱 | 用途 |
| --- | --- |
| `SECRET_KEY` | Flask 工作階段及 CSRF 安全密鑰，必填 |
| `DATABASE_URL` | PostgreSQL 連線字串，Vercel 環境必填 |
| `SESSION_COOKIE_SECURE` | HTTPS 正式環境建議設為 `1` |
| `PUBLIC_BASE_URL` | 正式 HTTPS 網站網址，用於郵件連結等 |
| `RESEND_API_KEY` | Resend 郵件服務金鑰 |
| `RECOVERY_FROM_EMAIL` | 郵件寄件者地址 |

`VERCEL` 是平台提供的環境標記。不要將真實密鑰、連線字串或使用者資料提交至 GitHub。若自行建立新的 PostgreSQL 測試資料庫，可在設定該測試庫的 DATABASE_URL 與 SECRET_KEY 後執行 `python -m flask --app app db-init` 初始化結構；不要對不明或正式資料庫執行初始化或測試。

## 8. 測試與驗收

本機自動化測試：

```powershell
Remove-Item Env:DATABASE_URL,Env:TEST_DATABASE_URL,Env:PGHOSTADDR,Env:VERCEL -ErrorAction SilentlyContinue
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_auth_access.py -v
```

開發紀錄顯示 v1.1.0 的 15 項自動化測試全部通過，另有 7 項 Preview 效能優化專項人工驗收通過。測試涵蓋帳號、權限、主題、任務、行事曆、回收、PWA 與帳號找回等。

PostgreSQL 整合測試另需 `TEST_DATABASE_URL`，應使用獨立測試資料庫；最新版本尚未重新執行此組測試，不將其列為最新版本已通過項目。

## 9. 開發困難與效能優化

- 雲端資料持久化：以 PostgreSQL 支援跨裝置共享，保留 SQLite 本機模式。
- 帳號安全：使用密碼雜湊、CSRF 防護、專案權限及工作階段版本檢查。
- 頁面延遲：將 Vercel Functions 從美國調整至與 Neon 相同的新加坡區域，減少跨區連線延遲。
- 查詢優化：v1.1.0 將部分會議資料改為批次查詢，減少資料庫往返次數。

依開發者人工操作回報，區域調整前常見等待約 5–10 秒，調整後約 1–2 秒。這不是標準化壓力測試，也不能將全部改善歸因於程式查詢優化。

## 10. AI 協作與學習

開發採 Research → Plan → Execute 流程，使用 ChatGPT、GitHub Copilot 等工具協助需求整理、程式撰寫、除錯、測試設計與部署操作。開發者透過實際操作、測試結果與 Git 版本紀錄驗證修改。AI 協助比例由小組依實際分工及老師要求另行確認，不以未經核實的數字代替。

## 11. 已知限制

- 免費雲端服務可能有冷啟動、使用額度及延遲限制。
- 未驗證自訂寄件網域時，Resend 測試寄件功能有收件者限制。
- PWA 核心功能需連線，不支援完整離線協作。
- 最新 PostgreSQL 整合測試尚未重新執行。
- 行事曆內建固定日期節日不等同完整官方放假日曆。

## 12. 版本紀錄

| 版本 | 內容 |
| --- | --- |
| v1.0.0 | 核心協作功能、帳號找回、PWA 與行事曆改善 |
| v1.1.0 | 會議查詢效能優化，正式程式 commit `e4b25af` |
| v1.1.1（文件更新計畫） | 新增 README，不變更功能程式 |

## 13. 組員分工

組員姓名、實際分工及 AI 協助比例由小組於正式簡報補充。公開文件不放入不必要的個人識別資料。
