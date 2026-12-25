# HsuLab 安全白皮書

版本 1.4，2026-12-25。[English](SECURITY-WHITEPAPER.en.md)。兩份內容相同，有出入時以本中文版為準。

本文說明 HsuLab 各系統如何保護帳號、機器與資料，信任哪些根源，以及我們接受哪些風險。內容對應上列日期時公開 repo 的程式；依賴特定檔案的敘述會寫出檔名，方便查核。

## 目錄

1. [範圍](#1-範圍)
2. [威脅模型與信任根源](#2-威脅模型與信任根源)
3. [身分與 session](#3-身分與-session)
4. [授權與管理員](#4-授權與管理員)
5. [Connect 架構與簽章鏈](#5-connect-架構與簽章鏈)
6. [SSH](#6-ssh)
7. [網頁終端機](#7-網頁終端機)
8. [應用閘道](#8-應用閘道)
9. [資料保護與保留](#9-資料保護與保留)
10. [供應鏈與發行簽章](#10-供應鏈與發行簽章)
11. [基礎設施](#11-基礎設施)
12. [監控與事件應變](#12-監控與事件應變)
13. [接受的風險](#13-接受的風險)
14. [回報弱點](#14-回報弱點)

---

## 1. 範圍

| 系統 | 作用 | Repo |
|---|---|---|
| Portal | 帳號、登入、角色、通知；OIDC／SAML 身分提供者；管理主控台；應用閘道的控制面 | [hsulab-portal](https://github.com/ncku-hsulab/hsulab-portal) |
| 應用閘道 | `*.apps.hsulab.net` 與自訂網域的登入、存取權杖與簽章身分標頭 | hsulab-portal（`apps/api/src/features/app-routes`） |
| 實驗室網站 | 公開網站、發佈工作區、行事曆與預約 | [hsulab-web](https://github.com/ncku-hsulab/hsulab-web) |
| Connect API 與 relay | 機器、分享、簽章文件、SSH CA，以及承載機器連線的 relay | [hsulab-connect](https://github.com/ncku-hsulab/hsulab-connect) |
| 協定模組 | 正規化 JSON、簽章文件規則、Noise、傳輸、瀏覽器網頁終端機 | [hsulab-connect-protocol](https://github.com/ncku-hsulab/hsulab-connect-protocol) |
| `hsulab` CLI 與 `hsulabd` | 使用者的指令列工具，以及每台機器上做最終授權判斷的常駐程式 | [hsulab-cli](https://github.com/ncku-hsulab/hsulab-cli) |
| 共用 UI | 登入後各 app 共用的元件 | [hsulab-ui](https://github.com/ncku-hsulab/hsulab-ui) |

不在範圍內：實驗室其他自架服務（它們自己的授權）、虛擬化主機與 NAS 的作業系統強化，以及實體安全。

### 設計原則

1. **擴大存取要有機器自己驗證的簽章。** 個人機器上，只有擁有者以 Passkey 為根的裝置鏈能授予存取。伺服器不能直接授予；Portal 能把成員的新 Passkey 加入這條鏈。
2. **多數縮小存取的操作不需簽署。** 伺服器下發變更，接收端重新檢查並關閉失去授權的連線。
3. **機器之間的連線與 SSH 採端對端加密。** 對外網址經過閘道，TLS 在閘道終止。
4. **管理員是集中的角色**，以強 session、即時重新驗證與稽核保護。這是 Tailscale 與 Teleport 的模型；我們不宣稱管理員權限能抵抗 Portal 被入侵。

---

## 2. 威脅模型與信任根源

### 2.1 元件與各自持有的東西

```mermaid
flowchart LR
  subgraph User["使用者裝置"]
    B["瀏覽器<br/>Passkey、不可匯出的 session 金鑰<br/>網頁終端機（WASM）"]
    C["hsulab CLI<br/>裝置金鑰（作業系統金鑰圈）"]
    L["本機 hsulabd<br/>這台電腦的機器金鑰"]
  end
  subgraph Cluster["實驗室叢集"]
    P["Portal<br/>帳號、角色、目錄簽章金鑰"]
    G["閘道代理<br/>記憶體中的存取狀態"]
    A["Connect API<br/>公開金鑰、簽章文件<br/>加密保存的 SSH CA"]
    E["Connect 入口服務<br/>對外網址、網頁終端機"]
    R["relay<br/>只轉送密文"]
    DB[("PostgreSQL")]
  end
  subgraph Machine["目標機器"]
    D["hsulabd（root）<br/>機器金鑰、已驗證的政策<br/>最終判斷"]
    S["OpenSSH"]
  end
  B -- "HTTPS、session cookie" --> P
  C -- "HTTPS、OAuth 權杖" --> P
  B & C -- "HTTPS、短效 JWT" --> A
  P -- "簽章的目錄快照" --> A
  A -- "文件、存取變更" --> R
  D == "mTLS：QUIC／TCP／WebSocket" ==> R
  L == "mTLS" ==> R
  C -- "本機" --> L
  L == "WireGuard 端對端<br/>優先直連，否則經 relay" ==> D
  B == "WASM 內的 Noise＋SSH<br/>一路加密到目標機器" ==> E
  G -- "檢查通過的請求" --> E
  E == "WireGuard，經 relay" ==> D
  G -. "直連：核准網路內的 HTTP" .-> D
  D --> S
  P -- "推送存取狀態" --> G
  P & A --> DB
```

| 元件 | 持有 | 不持有、不做 |
|---|---|---|
| `hsulabd` | 機器私鑰、已驗證的政策鏈、撤銷表、新鮮的目錄快照 | 其他機器的金鑰 |
| CLI | 使用者裝置私鑰（Ed25519 與 X25519） | Passkey 私鑰；它留在驗證器裡 |
| Connect API | 公開金鑰、簽章文件、分享、稽核、加密保存的 SSH CA 私鑰 | 個人機器的任何政策、分享或裝置連結簽章；機器私鑰 |
| relay | 線上狀態、記憶體中 24 小時的指標、路由狀態 | 轉送與 SSH 的明文；粗略檢查以外的授權 |
| Portal | 帳號、角色、session、Passkey 公開金鑰、目錄與閘道簽章金鑰、成員金鑰 | 成員的裝置私鑰；轉送內容 |

最終判斷永遠在目標機器的 `hsulabd`。Connect 與 relay 只保存、轉交文件並做粗略限制（`hsulab-connect/docs/PROTOCOL.md` §1）。

### 2.2 信任根源

| 根源 | 錨定什麼 | 在哪裡檢查 |
|---|---|---|
| 使用者的 Passkey | 使用者的裝置鏈，並經由它錨定該使用者個人機器上每一次擴大存取 | `hsulabd` 與 Connect（`pkg/policy`） |
| Portal 網址的 TLS 憑證 | Portal 目錄金鑰組（誰是成員、角色、管理員身分、鏈根、撤銷），以及 Portal 的成員金鑰（把成員的新 Passkey 加入裝置鏈） | `hsulabd` 只從 Portal 網址以 HTTPS 取得金鑰 |
| 機器金鑰 | 機器在 relay 上的身分（mTLS），以及它簽署的主機金鑰 | relay、Connect、用戶端 |
| Connect SSH CA | SSH 使用者憑證 | `sshd` 的 `TrustedUserCAKeys` |
| Portal 閘道金鑰 | 給應用程式的 `X-HsuLab-Identity` | 各應用程式，透過 Portal 公開的 JWKS |
| GitHub Actions OIDC 與 Sigstore | 發行檔與映像 | `hsulab update`、`hsulabd` 的更新程式、Flux、發行接收端 |

### 2.3 要防的對象

| 攻擊者 | 目標 | 主要防線 |
|---|---|---|
| 網路旁觀者或中間人 | 讀取或竄改流量 | TLS 1.3、對 relay 的 mTLS、端對端加密（WireGuard、Noise） |
| 偷到密碼、信箱或社群帳號的人 | 以成員身分登入 | Passkey 優先、裝置核准的數字配對、登入限流；開啟驗證器的帳號要先通過強驗證，才能新增 Passkey |
| 控制 relay 或 Connect 的人 | 連進個人機器、讀取轉送內容 | 擴大存取需擁有者簽章，由機器驗證；端對端加密 |
| 控制 Portal 的人 | 接管成員的個人機器 | 只能部分防範：Portal 不能用成員現有的金鑰簽署，但能替成員加入新的 Passkey，再用它簽署 |
| 被撤銷的使用者 | 繼續使用既有連線 | 目標機器切斷進行中的連線；經 relay 轉送的，relay 也會切斷；SSH 憑證 1 小時 |
| 目標機器上的其他本機使用者 | 冒用別人的 SSH 憑證 | 憑證只在 `hsulabd` 為該使用者開的通道上有效 |
| 網路上未驗證的用戶端 | 耗盡 relay 或 API 的資源 | 驗證前限制、QUIC Retry、有上限的連線管制表（§5.8） |

### 2.4 不防的情況

- Portal 被完全入侵。攻擊者取得帳號與網站資料，並能把自己設為管理員，進而在允許管理員以 root 登入的實驗室機器上取得 root 權限（§4.3）。攻擊者也能替任何成員加入 Passkey，再用它控制該成員的個人機器，包含 SSH。
- 發行流程或 GitHub 組織被入侵：惡意版本會由我們自己的 workflow 簽章（§10）。
- 使用者裝置或機器被入侵，以及惡意的管理員。這些以撤銷、稽核與通知限制，無法事前阻止。

### 2.5 假設

- Passkey 驗證器沒有被入侵，並做使用者驗證（UV）。
- 機器時鐘與 relay 相差在 5 分鐘內；超過時 `hsulabd` 拒絕（`pkg/policy/time.go`，`MaxClockSkew`）。
- 用代碼加入機器時，使用者會比對兩邊畫面上的 6 個指紋字。
- 瀏覽器的 WebCrypto、作業系統金鑰圈與 TLS 根憑證正確。

---

## 3. 身分與 session

### 3.1 登入方式

| 方式 | 說明 |
|---|---|
| Passkey | 主要方式。要求使用者驗證、可探索的憑證、不收集裝置證明。 |
| 在其他裝置核准 | 由已登入的裝置核准新的登入（§3.3）。 |
| Email 驗證碼 | 備援。8 位數字、10 分鐘、最多 5 次；只存 HMAC 摘要並以固定時間比較；每種用途有 60 秒冷卻與每日上限。輸入 email 的步驟有 Cloudflare Turnstile。 |
| GitHub、Discord | 綁定的帳號。供應商 ID 唯一；email 相同不會合併帳號。 |
| 驗證器 App（TOTP）、復原碼 | 額外的驗證方式。用復原碼登入時是一般成員工作階段：沒有管理員權限，也不能做其他高風險操作，但可以設定替代的驗證方式。管理員重設 MFA 後的工作階段只能設定新的驗證方式（5 分鐘，不帶任何角色）。 |

不存在的帳號在登入頁看到相同的回應。Portal 也是實驗室應用的 OIDC 與 SAML 身分提供者；OIDC 授權綁定中央 session，refresh、token exchange 與 UserInfo 都會重新檢查。

### 3.2 強 session

每個 session 記錄驗證它的方式。Passkey、驗證器代碼、在已登入裝置核准，以及從**已開啟兩步驟驗證**的 GitHub 或 Discord 帳號登入，算是**強**驗證；Email 驗證碼與沒有兩步驟驗證的 OAuth 不算。

- **管理員。** 管理員角色只在強 session 中生效。較弱的 session 裡，管理員以一般成員身分操作；管理主控台會在原地要求重新驗證（Passkey、驗證器代碼，或已開啟兩步驟驗證的綁定帳號），通過後才開啟。
- **INFRA 路由。** INFRA 區的閘道路由（虛擬化主機、備份伺服器、監控）需要強的 Portal session；Portal session 不再是強 session 時，這些路由的閘道 session 會被移除。
- **高風險操作**需要 10 分鐘內的強驗證（`packages/recent-sign-in.ts`，Connect 以 `auth.RecentSignInWindow` 對應，並有測試固定兩者一致）。授予或移除管理員、停用或刪除帳號，一律需要強驗證（`apps/api/src/http/context.ts`，`highRiskRefusal`）。帳號還沒有任何強驗證方式時，一般高風險操作接受 10 分鐘內的 Email 驗證碼或 GitHub、Discord 登入。重設成員的驗證方式只有在強 session 中的管理員能做。
- **新增 Passkey** 需要 10 分鐘內的登入或驗證，Email 驗證碼也可以，帳號已有 Passkey 時也一樣。開啟驗證器的帳號要先通過強驗證，或用復原碼登入（`apps/api/src/http/context.ts`，`addPasskeyRefusal`）。同樣的規則適用於管理員：沒有開啟驗證器的管理員，也能在 Email 登入後新增 Passkey，再用它取得強 session。一把公開金鑰只能註冊到一個帳號。
- 重新驗證會更新目前 session 的驗證時間與驗證方式，所以可能改變它是不是強 session；不會建立、延長或恢復 session。
- 自動化測試帳號以金鑰登入，不能當作本人的重新驗證，也永遠不能成為管理員。
- Portal 發給 Connect 的權杖帶有 `amr`（`auth_time` 背後的驗證方式），讓 Connect 套用同樣的規則。

### 3.3 在其他裝置核准

- 可核准的裝置：7 天內用過且已開啟推播的裝置，以及正開著 Portal 的裝置。
- 新裝置顯示一個兩位數；核准端從三個選項中選出相同的數字，再用 Passkey 確認。
- 請求 2 分鐘內有效、只能用一次、綁定發出請求的瀏覽器。核准端看得到請求者的瀏覽器與作業系統、IP 和請求時間，不做地理定位。
- 沒有可核准的裝置時，改用 Email 驗證碼。

### 3.4 Session 與 API 存取

- Cookie `__Host-hsulab_session`：`HttpOnly`、`Secure`、`SameSite=Lax`，有效 30 天。資料庫只存 token 的 SHA-256。
- 每個請求都重新檢查 session 未撤銷、未過期、帳號為啟用，所以撤銷、停用與角色變更立即生效。
- 以 cookie 送出、會改變狀態的請求必須帶 Portal 的 Origin，否則回 403。帶 `Authorization: Bearer` 的請求不讀 cookie。
- CLI 以 OAuth 登入（PKCE＋本機回呼，或 RFC 8628 裝置授權）。存取權杖 5 分鐘；refresh token 會輪替，30 天。CLI 登入可限制為「僅限 Connect」，並和成員的其他登入一起列出、可撤銷。
- 給腳本用的 API 權杖有範圍、只顯示一次，可輪替與撤銷。

### 3.5 瀏覽器簽章金鑰

用 Passkey 登入時，同一次驗證也授權瀏覽器以 WebCrypto 產生的一把 P-256 金鑰，**不可匯出**。它在這次登入期間代為簽署 Connect 文件，一般變更不必再跳 Passkey。

- 授權文件 `hsulab.session-key/1` 由 Passkey 簽署，最長 30 天；登出或撤銷即失效。
- **高風險**文件（授予 SSH 或管理員存取、變更機器的簽署者或擁有者）只有在授權它的 Passkey 驗證後 10 分鐘內，才能由 session 金鑰簽署；之後由 Passkey 簽署，或在其他裝置核准。Portal 移交機器時一律要求 Passkey。
- 由 session 金鑰簽署的機器政策，`issuedAt` 必須在 Connect 時鐘的 2 分鐘內、且不超前 30 秒，避免以倒填時間延長高風險視窗；網頁終端機金鑰是 5 分鐘（`PROTOCOL.md` §12.11）。
- 新增簽署裝置、加入機器、開放連接埠與變更機器群組，永遠不能用 session 金鑰簽署，要由 Passkey 或已授權的 CLI 裝置直接簽署。
- 沒有 Passkey 的裝置不會得到 session 金鑰，改用其他裝置核准（終端機也可用 `hsulab approve`）。

---

## 4. 授權與管理員

### 4.1 角色

所有帳號與角色授予都在 Portal。角色經 Portal **簽章的目錄快照**傳到 Connect 與機器：成員、狀態、角色、管理員身分、目前的鏈根與裝置金鑰撤銷。應用程式仍負責自己物件與欄位層級的授權；應用出現在清單上不等於授權。

### 4.2 管理員

管理員是 Portal 的一個角色。

- 授予或移除這個角色需要 10 分鐘內的強驗證，寫入稽核，並通知當事人。
- 機器從目錄快照得知誰是管理員；`hsulabd` 以 Portal 網址提供的金鑰組驗證快照（§5.6）。
- 擁有者沒有允許時，管理員不能登入或連線到成員的個人機器（§4.4）。管理員可以檢視機器資訊、分享與活動，縮小存取，重新啟動或更新 `hsulabd`，以及把機器移出 Connect；這些操作都不能擴大存取。

### 4.3 機器種類

| 種類 | 擁有者 | 誰能擴大存取 |
|---|---|---|
| 個人 | 一位成員 | 只有擁有者的裝置鏈 |
| 實驗室 | 實驗室 | 目前的 Portal 管理員 |

實驗室機器由現任管理員管理。加入者沒有永久擁有權。SSH、服務與管理員帳號的政策要由機器簽署者中的管理員簽署，新管理員先由現有簽署者加入；連線規則由任何現任管理員簽署。管理員使用 Connect 憑證登入時，機器必須允許 SSH 和該本機帳號。只有政策明列 `root` 且主機接受時，才能以管理員身分登入 root。管理員離任後，目錄更新會收回管理員權限，並撤銷該使用者所有網頁終端機金鑰。仍有其他授權的人可以重新驗證。

機器可以移交給另一位成員或實驗室。移交是一個簽章的政策版本；對象是個人時，對方要先用自己的簽章接受（`PROTOCOL.md` §12.1b、`pkg/policy/handover.go`）。移交後原有的連線規則不再適用，新擁有者要重新加入這台機器，才能開放連接埠、網頁終端機或對外網址。擁有者的鏈無法再加入 Passkey 時，機器上的 root 是最後的信任錨點：`hsulab connect machine reset-lock` 以機器自己的金鑰把機器改釘到新的鏈。

### 4.4 個人機器：授權與撤銷

下列**擴大存取**必須由擁有者的裝置鏈簽署，並由 `hsulabd` 驗證：

- 分享給成員、角色或機器群組，可設期限；SSH 只能分享給成員；
- 核准存取請求；
- 允許 Portal 管理員登入：可登入的本機帳號，以及 root（`policy.AdminAccessOf`，`PROTOCOL.md` §12.28）；
- 開放服務、開啟 SSH。

**分享範圍。** 每筆分享列出對象能使用的服務或連接埠，由目標機器逐一檢查封包。擁有者也可以開放全部連接埠，包含所有 TCP、UDP 與 ping。SSH 要另外列出可登入的本機帳號；分享不含建立對外網址的權限。

- 權限是單向的。要雙向連線，兩台機器都要授權。
- 給成員與機器群組的連接埠權限閒置 30 天後停止，要重新授權。給角色的權限預設相同，簽署者可以取消閒置期限。擁有者自己的其他個人機器、SSH 分享與對外網址沒有閒置期限。
- 個人、角色與群組授權可以並存，撤回一筆後仍可能透過其他授權重連。
- 機器群組由管理員簽署。加入群組不會開放連接埠，每台機器還要各自授權。群組的證明 10 分鐘內有效；同步中斷時，權限隨證明失效。

**縮小存取**（停止分享、關閉 SSH、移除服務、立即停止所有管理員存取、停用使用者、撤銷裝置、移除機器）是同一個模型：**存取變更**（`internal/accesschange`、`PROTOCOL.md` §12.15）。一筆變更在一個交易內記錄，每次機器重新連線都會重播，並且：

- 經 relay 轉送的連線，relay 會結束它涵蓋的資料流，並不再接受該對象；
- 目標 `hsulabd` 在每次撤銷或政策變更後立即重新套用授權，另外每 30 秒檢查一次。網路封包逐一檢查；進行中的 SSH 每 0.5 秒檢查一次，不再允許就關閉；
- 被撤銷的金鑰與分享 ID 永久保存，舊政策無法讓它們復活。金鑰的撤銷只對撤銷文件所指名的成員有效；把別人的金鑰列在自己的撤銷文件裡，不會影響對方。

未簽章的「移除服務」會讓服務下架並停止它的對外網址，但不會關閉連線規則已開放的連接埠；要關閉，就停止整筆分享，或簽署新的連線規則。擁有者的縮小會併入下一個簽章政策。一個政策版本只清除在它之前被接受的縮小，依 feed 順序判斷，而不是簽署者自填的 `issuedAt`（`Policy.feed_seq`）。分享到期也會成為存取變更，所以到期同樣切斷進行中的連線。

**個人機器上的管理員**（`PROTOCOL.md` §12.28）

- 三項設定：機器的 SSH 登入、允許 Portal 管理員 SSH（`adminsAllowed.sshAccounts`，不含 root）、允許管理員以 root 登入（清單中的 `root`）。管理員能否連到服務的連接埠，由連線規則中給成員、角色或機器群組的分享決定。
- 開啟任一項是高風險的簽章版本。關閉也是簽章版本，session 金鑰即可簽署，`hsulabd` 以 `PolicyResult` 確認。未簽章的 `disable_admins` 一次關閉所有管理員設定，不影響機器的 SSH 登入；`hsulabd` 不回報縮小，所以用戶端只顯示「已送出」。
- root 只有在 `hsulabd` 回報 `sshd -T` 的 `permitrootlogin` 允許時才提供；`hsulabd` 不改 sshd 設定。這不是實際登入測試，PAM 或帳號規則仍可能拒絕 root。
- 管理員登入需要強 session 與新的 Passkey 驗證。每張憑證只帶一個帳號，key ID 記下來源（`admin`）；登入寫入稽核，並列在機器的活動。
- 管理員從網頁終端機登入，每條通道都帶著登入帳號（`StreamHeader.ssh_account`）。關閉 root 只結束管理員的 root 通道，關閉管理員 SSH 只結束管理員的通道；個別分享不受影響。
- 沒有期限（`adminsAllowed` 沒有 `expiresAt`），直到關閉。

### 4.5 機器金鑰

個人機器以 MACHINE 金鑰連到擁有者的鏈上。實驗室機器的金鑰記在核准它的管理員鏈上，但不代表任何人，只能使用機器群組的授權。金鑰能連到哪些連接埠，由目標機器的簽章政策決定。擁有者可以讓自己的其他個人機器連到指定或全部連接埠；加入機器時預先勾選全部連接埠。這項授權不含 SSH 登入與管理員存取。

取得一台個人機器的 root 後，可以連到擁有者其他機器與機器群組開放給它的連接埠，以及別人分享給擁有者或其角色的連接埠（限定其他裝置的分享除外）。機器外洩時要先移除它，再檢查其他機器的授權。`hsulab connect ssh` 經本機 `hsulabd` 連到目標機器的 22 埠，登入時另外檢查本人裝置金鑰的 SSH 憑證。

---

## 5. Connect 架構與簽章鏈

### 5.1 金鑰

| 金鑰 | 演算法 | 位置 |
|---|---|---|
| Passkey | P-256（ES256）或 Ed25519 | 使用者的驗證器 |
| CLI 裝置金鑰 | Ed25519 與 X25519 | 作業系統金鑰圈；沒有可用的金鑰圈、指定使用檔案，或自動化帳號時，存在權限 0600 的檔案 |
| 瀏覽器 session 金鑰 | P-256，不可匯出 | 瀏覽器（WebCrypto） |
| 網頁終端機金鑰 | Ed25519 與 X25519，不可匯出，只在記憶體 | 一個瀏覽器分頁 |
| 機器金鑰 | Ed25519 與 X25519 | `/var/lib/hsulabd/machine.key`，權限 0600，root |
| 機器的 WireGuard 金鑰 | X25519 | `hsulabd` 的記憶體，每次啟動重新產生，簽章最長 30 天 |
| 入口服務金鑰 | Ed25519 | 各入口服務；公開金鑰由 Portal 簽署證明，每次 10 分鐘 |
| Portal 目錄金鑰 | Ed25519 | Portal |
| Portal 成員金鑰 | Ed25519 | Portal；只用來簽署加入成員 Passkey 的文件 |
| Portal → Connect 權杖金鑰 | ES256 | Portal；Connect 經 JWKS 讀取 |
| 閘道身分金鑰 | ES256 | Portal 加密保存；閘道代理的記憶體，用來簽署每個請求的身分 |
| SSH CA | Ed25519 | Connect 資料庫，以執行期機密中的金鑰做 AES-256-GCM 加密 |

金鑰 ID 是 `sha256:` 加上公開金鑰位元組 SHA-256 的十六進位。機器金鑰存在檔案中；硬體保護（TPM）尚未實作。

### 5.2 裝置鏈

每位使用者有一條只能附加的裝置鏈。

- **鏈根是 Passkey**（`hsulab.chain-root/1`）。沒有 Passkey 的帳號無法建立鏈，CLI 金鑰永遠不能當鏈根。
- 新增電腦或機器要由鏈上一把有效金鑰簽署 `hsulab.device-link/1`。
- **新的 Passkey 立即能簽署。** 成員在 Portal 新增 Passkey 後，由 Portal 的成員金鑰簽署加入文件，不需其他裝置核准（`PROTOCOL.md` §12.36、`pkg/policy/portallink.go`）。成員金鑰只能把 Passkey 加入已存在的鏈，不能加入電腦或機器，也不能建立鏈。Portal 只在目前的瀏覽器 session 可以新增 Passkey 時，為該帳號已註冊的 Passkey 簽署，並寫入稽核。Connect 只在 Portal 的目錄仍列出這把 Passkey 時接受；被撤銷過的金鑰不能再加入。鏈上沒有有效金鑰時也能用這個方式恢復，不必重設鏈。
- Portal 的成員金鑰和目錄金鑰從同一個網址公開。每把金鑰至少在使用前兩小時列出，讓 Connect 與機器先取得；列出後不移除，因為它簽過的文件必須一直能驗證。
- 鏈根用來識別這條鏈，被撤銷或移除後仍然如此。每項檢查看的是實際簽署的金鑰是否有效。
- 每一環帶序號與前一環的雜湊，無法插入或分岔。一個證明最多 1024 環，一份文件最多 8 個證明（`pkg/policy/chain.go`）。
- **撤銷**是簽章文件 `hsulab.key-revocation/1`，記下撤銷時的鏈位置。Connect、relay 與每台機器都拒絕被撤銷金鑰的新簽章；它在這個位置之前加入的裝置仍在鏈上，除非一併撤銷。撤銷無法復原。撤銷 Passkey 需要同一條鏈上的另一把 Passkey，或管理員的 Passkey。
- **在 Portal 移除 Passkey** 立即生效，不會被拒絕。它不能再登入，Connect 不再接受它或它授權的瀏覽器金鑰的新簽章，Portal 也不再為它簽署證明。它先前的簽章仍有效，所以成員自己的機器保持連線；與其他成員共用的連線需要 Portal 的證明，要重新簽署。有另一把能簽署的 Passkey 可以確認時，管理介面會先撤銷再移除（`PROTOCOL.md` §12.35）。
- 重設鏈由帳號已註冊、且從未被撤銷的任一把 Passkey 在 10 分鐘內簽署新的鏈根，不必屬於舊鏈。重設會結束所有沒有帶到新鏈的金鑰。個人機器仍信任舊的鏈根，要由機器上的 root 執行 `reset-lock` 才會改用新鏈。
- 兩份已驗證的撤銷在同一位置互相衝突時，該金鑰在所有分岔上都被拒絕（`hsulab-cli/docs/ARCHITECTURE.md`，「Conflicting revocations」）。

### 5.3 簽章文件

| 型別 | 簽署者 | 用途 |
|---|---|---|
| `hsulab.machine-policy/1` | 機器目前的簽署者 | 分享、服務、SSH、管理員開關 |
| `hsulab.machine-policy/2` | Passkey 或 CLI 裝置金鑰 | 連線規則：對象、連接埠、SSH 帳號、對外網址與網頁終端機 |
| `hsulab.mesh-card/1` | 與連線規則同一次簽署 | 讓其他機器驗證這台機器的身分；不含連線規則 |
| `hsulab.mesh-key/1` | 機器金鑰 | 機器的位址與 WireGuard 公開金鑰 |
| `hsulab.machine-group/1` | 管理員的 Passkey 或 CLI 裝置金鑰 | 機器群組的成員 |
| `hsulab.enrollment-approval/1` | 擁有者 | 核准加入，附帶第一版政策 |
| `hsulab.chain-root/1` | Passkey 本身 | 鏈根 |
| `hsulab.device-link/1` | 鏈上現有金鑰；加入 Passkey 時也可以是 Portal 的成員金鑰 | 新增裝置 |
| `hsulab.session-key/1` | 登入時的 Passkey | 授權瀏覽器簽章金鑰 |
| `hsulab.terminal-key/1` | Passkey，或 10 分鐘內的 session 金鑰 | 授權一個網頁終端機 |
| `hsulab.machine-authority-accept/1` | 新擁有者 | 接受移交 |
| `hsulab.key-revocation/1` | 同一條鏈上的金鑰，或管理員的 Passkey | 撤銷裝置金鑰 |
| `hsulab.join-token/1` | 發行者的裝置金鑰 | 實驗室批次加入（最多 7 天、1000 次） |
| `hsulab.host-keys/1` | 機器金鑰 | SSH 主機金鑰；用戶端直接釘選，不靠首次信任 |

### 5.4 正規化與簽章

- 文件以 RFC 8785 JCS 正規化，限定絕對值不超過 2^53−1 的整數；拒絕小數與指數。拒絕重複的鍵、未知欄位與多餘資料；時間固定為 `YYYY-MM-DDTHH:MM:SSZ`。驗證端重新正規化，位元組不同就拒絕（`pkg/jcs`、`PROTOCOL.md` §3.2）。
- Passkey 以 `base64url(SHA-256(文件位元組))` 作為 WebAuthn 挑戰值簽署；文件型別在被簽的內容裡。檢查 RP ID 雜湊、UP 與 UV 旗標、`webauthn.get`、挑戰值、允許的 origin，以及 `crossOrigin` 不為 true。不使用簽章計數器，因為同步型 Passkey 回報 0（協定 repo 的 `docs/WEBAUTHN-CHALLENGE.md`）。
- Go 驗證端與 TypeScript 管理介面共用同一套規則與測試向量（`testdata/vectors`）。

### 5.5 機器接受政策的條件

`hsulabd` 只在下列條件都成立時接受新的政策版本（`PROTOCOL.md` §4.1）：

1. 型別與機器 ID 相符；
2. 版本剛好是目前版本加一；
3. `prevHash` 等於目前的鏈頭；
4. 每個簽章都有效，簽署者都屬於**前一版**的簽署者鏈且未被撤銷；
5. 文件結構正確，並指向本機的金鑰；
6. `issuedAt` 不超前本機時鐘 5 分鐘；
7. 沒有已撤銷的分享 ID 回來，也沒有已過期的分享。

**連線規則**（`hsulab.machine-policy/2`，`PROTOCOL.md` §12.35）的每一版都包含完整規則，並記錄前一版的雜湊，所以只檢查最新版的簽章，簽署的金鑰必須有效；較舊的版本只檢查雜湊鏈。

- 最新規則由被撤銷的金鑰簽署時，這台機器的 Connect 連線會關閉，直到有效的金鑰重新簽署。簽署前，用戶端會顯示完整規則供人核對，因為其中可能有被盜金鑰加入的內容。
- 每台機器分開判斷。一台機器的文件驗證失敗時，只有它被排除，其他機器照常連線。
- 實驗室機器的簽署者由 Portal 證明。撤銷加入這台機器的管理員的金鑰，不會中斷它的連線。
- Connect 只接受由簽署者本人上傳的新版本。機器離線時錯過的版本，會在重新連線後依序補上。

被拒絕的文件不會進入狀態，機器保留最後一份有效政策。Connect 在保存前檢查同樣的規則，並檢查 session 金鑰簽章的高風險規則；`hsulabd` 會再檢查一次。

### 5.6 目錄快照

- 由 Portal 的 Ed25519 金鑰簽署。`hsulabd` 以系統的 TLS 根憑證，從 Portal 網址經 HTTPS 取得金鑰組；離開金鑰組的金鑰立即失效。relay 轉送的金鑰一律忽略。
- 快照在 `issuedAt` 之後 5 分鐘內視為新鮮，超前 2 分鐘以上拒收。保存世代與時間水位，重新啟動後也拒絕較舊的快照。
- **失效即關閉：** 沒有列出使用者目前鏈根的新鮮快照時，使用者的分享、角色、管理員身分與信任錨點都不生效。停用的帳號最晚在新鮮視窗結束時失去存取，存取變更送達時立即失去。

### 5.7 傳輸

- ALPN `hsulab-connect/1`。機器（或 CLI）先以 UDP 443 試 QUIC，300 毫秒後開始 TLS 1.3 over TCP，之後每隔 300 毫秒依序嘗試 WebSocket 和已設定的 WebSocket 代理通道。各方式從啟動時分別計時，QUIC、TCP 各 3 秒，兩種 WebSocket 各 20 秒，先連上的勝出。勝出的方式依網路記住；改用備援後每 5 分鐘重試 QUIC（`pkg/transport`）。
- TCP 443 依 SNI 直通，TLS 在 relay 終止。
- mTLS：用戶端憑證由機器金鑰（或 CLI 裝置金鑰）自簽；relay 從 Connect 取得公開金鑰釘選，只接受有效的金鑰。同一台機器的新連線取代舊連線。
- **經過會檢查 TLS 的代理時**（例如 Codex cloud 這類雲端沙箱），用戶端改走 WebSocket 通道，Portal 顯示為「WebSocket（經代理）」（`PROTOCOL.md` §8.1a）：先以一般 HTTPS WebSocket 連到 `connect.hsulab.net/v1/tunnel`，代理可以解開這一層；再於其中與 relay 進行自己的 TLS 1.3，並出示用戶端憑證。內層憑證必須鏈到用戶端內建的通道 CA，絕不採用系統根憑證，因此裝在機器上的代理 CA 無法冒充 relay。代理只看得到目的地、時間與流量大小，看不到內容。內層交握完成前，通道端點不回應任何內容，交握須在 10 秒內完成；升級要求依來源限速並設上限。

### 5.8 relay 與 API 的限制

每項限制都有回歸測試（`PROTOCOL.md` §12.21，稽核 F1–F11）：

- 訊框以 32 KiB 分段讀到上限為止；每條連線最多 64 個資料流同時等待標頭。
- QUIC 在任何 TLS 運算前以 Retry 驗證來源位址。連線管制表是有上限的 LRU，65,536 個來源（IPv4 位址或 IPv6 /64）。
- mTLS 交握失敗時封鎖該來源 1 秒，之後倍增到 60 秒；未知金鑰依金鑰封鎖，同一 NAT 後的其他人不受影響。
- 機器的控制訊息：每條連線每秒 20 則、突發 100 則。
- 資料流：每台機器 4,096 條、每位請求者 256 條、每個請求裝置 64 條。
- Connect API：請求本文要在 60 秒內送完；未驗證的路由先檢查限流，最多讀 16 KiB。加入代碼與裝置連結代碼是 10 個字元（約 49.5 位元），取自 31 個字母；每位使用者一分鐘內查錯 10 次後會被限流。
- Portal JWKS：共用同一次抓取並退避重試；超過 24 小時的金鑰組不使用。
- HTTP 路由：路由目標回傳的 `Set-Cookie` 會去掉 `Domain` 屬性，路由無法替其他主機設定 cookie。

機器上，`hsulabd` 限制交握前最多 64 條資料流、每個 relay session 最多 1024 條開啟中的資料流、最多 32 個經 Connect 的 SSH 連線、最多追蹤 8,192 條網路連線、同時 4 個命令、一次一個更新，並限制由對方引起的拒絕紀錄的頻率。

### 5.9 端對端加密

- 機器之間的連線使用 WireGuard，優先直連，無法直連時由 relay 轉送密文。每台機器簽署自己的 WireGuard 公開金鑰，對方以簽章的加入資料驗證；relay 不能替換金鑰。
- 目標機器依來源機器的金鑰、連接埠、授權與期限檢查每個封包。relay 與 Connect 可以更換機器的位址，但不能讓一台機器冒充另一台。
- 同一擁有者的機器以簽章鏈互相驗證。別人的機器、實驗室機器、機器群組與入口服務，另外依靠 Portal 簽署、有效 10 分鐘的證明；同時控制 Portal 與 Connect 的人可以偽造這些身分。
- 與另一台機器建立連線時，機器會查詢 Cloudflare 的 STUN 服務以準備直連，在同一個區網內也一樣。Cloudflare 看得到來源 IP 與連接埠，看不到對象或內容。
- 網頁終端機的資料流使用 `Noise_IK_25519_ChaChaPoly_BLAKE2s`（`pkg/noise`）。發起端是瀏覽器分頁，回應端是目標機器；雙方的靜態金鑰都由簽章文件釘選。連上 `sshd` 前，目標機器依鏈狀態、分享、撤銷表與時鐘檢查請求者證明。
- 對外網址的 TLS 在 Traefik 終止，閘道檢查存取後有兩種路徑。經中繼時，由 Connect 的入口服務經 WireGuard 送到機器：Traefik 與入口服務看得到明文，relay 只看到密文。「自動」與「只用直連」在機器位於已核准的網路時，Traefik 直接以 HTTP 連到機器，這一段沒有加密，同一網段上的人可能看到或竄改內容。要加密到機器，選「只經中繼」。
- 所有成員都能在網路地圖看到機器名稱、擁有者、位址、是否在線、開放的連接埠與對象，以及機器之間的即時流量。內容不會顯示。

### 5.10 機器回報

硬體資訊、指標、服務狀態與命令結果，以一般 protobuf 訊框經機器的 mTLS 連線送出。relay 依已驗證連線的機器歸屬回報，內容無法指定是哪台機器。SSH 主機金鑰仍由機器金鑰簽署，Connect 自己驗證，並拒絕較舊的主機金鑰文件。硬體資訊不含序號、UUID、資產標籤或 MAC 位址。

### 5.11 機器管理

relay 可以要求機器回報、重新啟動、更新或移除自己。更新只會安裝簽章驗證通過的最新版本（§10）。**沒有遠端執行指令。** 移除會解除安裝 `hsulabd`，刪除它的狀態（包含機器私鑰與政策）和它寫入的 SSH 設定。本機帳號、家目錄、密碼與原有的 SSH 金鑰都保留。

---

## 6. SSH

Connect 使用機器自己的 OpenSSH 伺服器。`hsulabd` 只寫一個設定檔 `/etc/ssh/sshd_config.d/50-hsulab.conf`，以及它呼叫的 principals 腳本（`internal/daemon/sshd/dropin.go`）：

```
TrustedUserCAKeys <Connect SSH CA 公開金鑰>
AuthorizedPrincipalsCommand /usr/local/libexec/hsulabd-principals %u %i %C
AuthorizedPrincipalsCommandUser nobody
```

- CLI 裝置的 SSH 憑證有效 **1 小時**。key ID 是 `userId:grantId:<裝置金鑰 ID>`（管理員登入的 grantId 是 `admin`）：Connect 只為本人的裝置金鑰簽發（必須帶 `deviceKeyId`），不為 MACHINE 金鑰簽發。
- `AuthorizedPrincipalsCommand` 是 root 擁有的小腳本，執行 `hsulab connect ssh principals`，以 `nobody` 執行。它用 `%C`（連線兩端的位址與埠）找出承載這次登入的 `hsulabd` 通道，沒有對應的通道就拒絕。網頁終端機的通道綁定一把終端機金鑰、一筆授權與一個帳號。`hsulab connect ssh` 的通道由擁有者的另一台個人機器開啟，接受該擁有者鏈上任一把有效的 CLI 金鑰，帳號限於授權列出的。從區網直接用 Connect 憑證登入，或經別人的通道登入，都會被拒絕。
- 經 Connect 的 SSH 由 `hsulabd` 為每條連線啟動一個獨立的 `sshd -i`，只接受憑證登入。上面的設定檔也會載入機器原有的 `sshd`：它信任 Connect SSH CA，但 principals 腳本拒絕所有不是經 `hsulabd` 通道進來的憑證登入。
- 其他成員與管理員用網頁終端機登入。`hsulab connect ssh` 用於擁有者自己的個人機器，目標機器要列出允許的本機帳號。
- 帳號索引與通道表的權限是 `0640 root:<nobody 的群組>`。
- 本機帳號預設與成員的使用者名稱相同，擁有者也可以另外指定；系統與保留名稱不會被自動使用。只有啟用共用伺服器模式的機器能建立帳號，而且要明確對應帳號並由本人確認。同名預設只適用於既有帳號。撤回分享不會刪除帳號或家目錄。
- 撤銷分享、SSH 權限、裝置或使用者，會結束進行中的 SSH session（§4.4）。
- 主機金鑰從機器簽署的 `hsulab.host-keys/1` 釘選，用戶端不靠首次信任。
- 機器上原有的金鑰與密碼照常可用。不經 Connect 的 SSH 不受 Connect 管控。

---

## 7. 網頁終端機

成員可以在瀏覽器開啟機器的 SSH 終端機。它是端對端的 SSH，不是伺服器上的終端機。

- Noise 與 SSH 以 WebAssembly 在瀏覽器內執行（協定模組的 `cmd/webterm`）。Portal、Connect 與 relay 只看到密文。
- 金鑰以 WebCrypto 產生、不可匯出、只存在記憶體；關閉分頁就消失。
- 終端機金鑰（`hsulab.terminal-key/1`）只能用於一台機器的 SSH，不能開啟 Connect 的連接埠連線。最長 8 小時，只能在簽發後 10 分鐘內開新的連線；超過開啟視窗須取得新金鑰，視最近一次驗證時間決定是否再用 Passkey。已連線時不必每 10 分鐘確認。登出、撤銷或到期會提早結束或關閉連線。它的憑證帶有 `source-address` 限制。
- 連線前，終端機以擁有者的 Passkey 金鑰 ID 驗證機器簽章的加入資料，並釘選簽章的主機金鑰。
- 頁面帶 `Cross-Origin-Opener-Policy: same-origin` 與嚴格 CSP：`default-src 'none'; script-src 'self' 'wasm-unsafe-eval'`，只能連到 Portal 與 Connect，禁止內嵌與表單（Portal 的 `deploy/dashboard.conf`）。
- 限制：程式碼由 Portal 提供。Portal 被入侵時可以送出惡意的終端機，端對端加密無法防範（§13）。

---

## 8. 應用閘道

`*.apps.hsulab.net`、`*.int.hsulab.net` 與核准的自訂網域，經 Traefik 與由 Portal 控制的閘道代理。

- **對外網址。** 只有機器擁有者或 Portal 管理員可把 Gateway 路由接到 Connect 機器。機器政策須允許該服務使用對外網址，路由才會轉送。停止私人分享不會下架網站。網站是否免登入由閘道規則決定，原服務的直接連線須另行保護。
- **簽章設定。** 成員管理自己應用的路由，儲存後立即生效；實驗室與基礎設施區域、實驗室網域的主機名稱與核准的網路只有管理員能改。Portal 檢查後簽署整份設定，代理自己驗證簽章與上游後，以原子方式替換設定檔。中繼資料端點、loopback、控制端點與自身一律不能當上游。
- **在記憶體裡判斷。** Portal 推送存取狀態；代理在本機判斷每個請求，不呼叫 Portal 或資料庫。撤銷與角色變更送達後，新請求依新狀態判斷。已建立的長連線須另行確認。簽章狀態自簽發起最多可用 300 秒；超過時受保護的路由拒絕存取，公開路由照常運作。
- **Cookie。** 每條路由有自己的 host-only cookie（`HttpOnly`、`SameSite=Lax`、`Secure`），從不設在 `.hsulab.net`。路由的管理者可以登出所有人。
- **存取方式。** 免登入；單一登入，可限定角色；外部人員以 Email 驗證碼或 magic link 登入，透過名單、規則、邀請或核准。依規則放行的外部人員，在規則不再符合時失去存取。
- **身分標頭。** `X-HsuLab-Identity` 是 ES256 JWS，有效 60 秒，`aud` 為路由的主機名稱。應用程式以 Portal 公開的 JWKS 驗證；一般的 `x-auth-request-*` 標頭本身不可信（Portal 的 `docs/GATEWAY-IDENTITY.md`）。
- **權杖。** 個人存取權杖跟隨擁有者目前的權限；服務權杖綁定一條路由的權杖規則。路徑規則是前綴加 HTTP 方法。
- **目錄查詢。** 應用程式可以列出目前能開啟它的人，也能查詢曾經使用它、之後失去存取的人（約 90 天內），以便停用帳號。查不到其他人。開放給所有成員的應用程式因此能列出所有成員。
- **暫時路由**（`hsulab service --temporary`，別名 `hsulab expose`）在指令最後一次心跳約兩分鐘後刪除，程式當掉也不會留下公開的路由。

---

## 9. 資料保護與保留

### 9.1 儲存

- Portal、網站與 Connect 各有自己的 PostgreSQL 資料庫。每個資料庫有只給遷移使用的 schema 擁有者角色，以及只能變更資料的執行期角色（不能 DDL、不能 `TRUNCATE`、不能停用 trigger）。`PUBLIC` 的 `CONNECT` 權限已收回。
- Session token、Email 驗證碼與復原碼只存雜湊；SSH CA 金鑰以 AES-256-GCM 加密；行事曆訂閱 token 存雜湊，另存一份加密的副本以便再次顯示。
- 私有媒體放在私有物件儲存，經應用程式自己的授權提供。網站的草稿、內部頁、附件與預覽，與已發佈內容使用相同的權限。
- 網站在伺服器以白名單清理 rich text 與匯入的 HTML；不論作者角色，一律拒絕腳本、事件屬性與不安全的網址。

### 9.2 備份

| 備份 | 時間 | 內容 |
|---|---|---|
| 每小時 | 每個 UTC 整點後第 17 分 | Portal、網站與 Connect 資料庫的邏輯匯出 |
| 每天 | 19:10 UTC | 資料庫、私有物件儲存、執行期機密、工作負載與映像 |
| 發行前 | 每次遷移前。Connect 與會變更既有結構的遷移先停止寫入 | 與每天的備份相同 |

- 匯出以加密保存（CMS、AES-256-GCM、RSA 還原公開金鑰）。解密金鑰不在叢集內。
- NAS 接收端檢查長度與 SHA-256 後才確認。備份只有 root 可讀，至少保留 30 天。
- 備份 Job 以非 root 執行，沒有 hostPath 或 Kubernetes 寫入權限；網路政策只允許資料庫、儲存、Kubernetes API 與接收端。GitHub Actions 不持有 NAS 或叢集的任何憑證。

### 9.3 保留

| 資料 | 保留 |
|---|---|
| Portal 稽核紀錄、網站操作紀錄 | 60 天；網站的帳號建立與連結紀錄一直保留 |
| 應用路由的變更紀錄 | 180 天；目前版本一直保留 |
| Portal 與網站的其他歷史、通知與通知紀錄 | 30 天 |
| Connect 稽核、已決定的請求、已解除的存取變更、分享歷史 | 30 天 |
| Connect 連線活動 | 30 天，每台機器最多 5,000 筆 |
| relay 指標 | 24 小時，只在記憶體 |
| 備份 | 至少 30 天 |

只有內容會持續增加。仍有效的存取變更是狀態，會一直保留。

---

## 10. 供應鏈與發行簽章

- **CLI 與常駐程式。** `hsulab` 由 GitHub Actions 建置；`checksums.txt` 以 Sigstore 無金鑰簽章，並附 GitHub 建置來源證明。`hsulab update`、安裝腳本（有 `cosign` 時）與 `hsulabd` 的更新程式，只接受 `ncku-hsulab/hsulab-cli` 的 `release.yml` 在版本 tag 上的簽章（發行者 `https://token.actions.githubusercontent.com`），且壓縮檔必須符合校驗和（`hsulab-cli/internal/update/verify.go`）。
- **自動更新。** `hsulabd` 在 10 分鐘內沒有 SSH 或轉送連線時安裝新版，最晚在第一次看到新版後 24 小時。每台機器可以選擇不自動更新。
- **伺服器映像。** Portal、網站與 Connect 以 Sigstore 無金鑰簽署映像摘要與發行中繼資料。Flux 驗證中繼資料；叢集內的發行接收端在**任何變更之前**，對每個映像執行 `cosign verify`，要求是該 repo 的 `release.yml` 在這個 tag 上簽的。檢查失敗就什麼都不改。
- **復原派送。** 手動重跑發行流程只能部署已發布且通過 CI 的版本；Connect 另外限制為最新或前一個發行版。能派送工作流程或推送版本 tag 的人就能部署，這些權限只給維護者。
- **部署順序。** Flux 只拉取發行中繼資料。接收端依序執行備份 → 遷移 → 更新，從不執行發行物提供的程式或清單。映像以摘要部署。
- **建置。** 第三方 Actions 以 commit SHA 釘選。映像以 `bun install --ignore-scripts` 安裝依賴。Portal 與網站的 CI 會做依賴稽核。
- **公開原始碼。** CLI 與協定模組（MIT）、Connect、Portal、網站與 UI 函式庫都是公開的，用戶端與伺服器的行為都可以審查。

有效的簽章只證明產物由我們的 workflow 從我們的 repo 建置，不證明它無害（§13）。

---

## 11. 基礎設施

- **主機。** 正式環境在實驗室自有的硬體上：Proxmox 上的 K3s 叢集，PostgreSQL 與私有物件儲存在叢集內，加密副本在實驗室的 NAS。
- **入口。** 公開網站與 Portal 只經 Cloudflare 對網際網路提供；實驗室外連到這兩個主機名稱時，來源只接受 Cloudflare 邊緣。Connect、relay 與閘道路由直接提供。內部路由（`*.int.hsulab.net`）只能從實驗室網路與 VPN 連線。
- **Traefik。** RBAC 只給需要的權限：叢集層級只讀 IngressClass、Node 與 Namespace；路由與 Secret 只在有路由的 namespace 中讀取。
- **Pod。** Portal 與網站的 Pod 依 Pod Security `restricted` 設定：固定的非 root UID、唯讀根檔案系統、沒有 capability、seccomp `RuntimeDefault`、資源上限。發行 Job 以非 root 並啟用 seccomp 執行。預設拒絕的網路政策只開放需要的路徑。
- **機密。** 存在 Kubernetes Secret，只給需要的容器讀取。盤點用的 GitHub App 私鑰與 Cloudflare 權杖只提供給盤點容器。
- **限流。** 一般使用與 CLI 不會碰到限制。嚴格限制只用在登入、寄信與推播：邊緣依用戶端位址（IPv6 以 /64 計），應用程式內另有一層。信任網路以外的同一位址登入請求過多，或同一帳號多次輸錯驗證碼，會封鎖 15 分鐘；24 小時內再犯依序為 1 小時、1 天。
- **瀏覽器政策。** 禁止內嵌，限制 `base-uri`、`object-src` 與 `frame-ancestors`，不送 referrer，HSTS；網站另送自己的 nonce CSP。

---

## 12. 監控與事件應變

### 12.1 稽核

- Portal 稽核登入、角色與管理員變更、驗證方式變更、權杖、應用與路由設定，以及刪除。
- Connect 稽核加入、政策、分享、存取變更、SSH 憑證、終端機金鑰與移交。
- 由瀏覽器 session 金鑰簽署的文件會通知簽署者本人。自動化測試帳號簽署的文件會留下稽核紀錄。

### 12.2 告警與通知

- Prometheus 告警經 Portal 的通知系統送達。只有**嚴重**告警會通知；告警解除時更新原本的通知，不另外發送。
- 告警、背景工作、自動化帳號與管理員安全事件，只送給開啟 **IT 通知** 的管理員。預設關閉。
- Portal 的通知預設不寄 Email，成員依類別自己開啟；管理員可以指定某則公告一定寄出。網站的會議邀請與預約結果預設會寄 Email。
- 成員與管理員可以在 **通知紀錄** 看到最近 30 天的每則通知，以及每個管道的結果。
- Grafana 顯示登入活動，以及依機器與使用者的 Connect 流量。叢集內每天比對 CLI 內建的 API 契約與正式環境，不一致時告警。

目前沒有 SSH session 錄影或指令紀錄。

### 12.3 應變工具

事件由實驗室的管理員處理。可用的工具：

| 情況 | 動作 | 效果 |
|---|---|---|
| 帳號被盜 | 停用帳號，或重設它的驗證方式 | Session 結束；目錄標示停用，機器結束它的資料流 |
| 裝置或 Passkey 遺失 | 撤銷裝置，或讓那把 Passkey 停止簽署；遺失的電腦若已加入 Connect，也要移除那台機器；全部遺失時，登入 Portal 新增 Passkey，再撤銷遺失的裝置 | 那把金鑰不能再簽署或登入 SSH；最新規則由它簽署的機器會中斷連線，直到重新簽署；移除機器會結束它的 Connect 網路存取 |
| 網址不應再開放 | 停用或刪除相關路由，檢查其他入口 | 設定套用後停止轉送新請求。登出所有人只結束登入，免登入路徑仍可使用 |
| 機器被入侵 | 移除機器 | 撤銷它的分享，拒絕它的連線 |
| 發行有問題 | Portal、網站與 Connect：手動執行 `release.yml`，指定先前的版本；閘道代理與說明網站：在 infra repo 釘回上一個摘要 | Portal、網站與 Connect 驗證簽章後部署先前的版本；閘道代理與說明網站由 Flux 套用釘選的摘要。資料庫不會自動回復，結構不相容時用發行前備份還原 |
| 資料遺失 | 從加密備份還原 | 步驟見 Portal 的 `deploy/k8s/README.md` |

---

## 13. 接受的風險

| 情況 | 後果 | 接受的理由 |
|---|---|---|
| Portal 被入侵 | 帳號與網站資料；攻擊者可成為管理員，在允許管理員以 root 登入的實驗室機器上取得 root 權限；也能替成員加入 Passkey，控制他們的個人機器，包含 SSH | Tailscale 與 Teleport 的模型。成員遺失所有裝置時，不必到每台機器操作就能恢復 |
| 別人能讀取成員的信箱 | 可以用 Email 驗證碼登入並新增 Passkey，控制該成員的個人機器，包含 SSH | 成員隨時能用信箱恢復存取。開啟驗證器後，新增 Passkey 前要先通過強驗證，門檻較高 |
| Portal 送出惡意的前端程式 | 可在成員登入期間使用瀏覽器 session 金鑰，10 分鐘內也能簽高風險文件；可送出惡意的網頁終端機 | 簽署會產生通知，事後看得到 |
| relay 被入侵 | 中繼資料、阻斷服務、延遲縮小存取；可偽造一般的機器回報（例如命令結果） | 看不到明文，也不能擴大存取。主機金鑰仍有簽章。目標機器也會自己重新檢查資料流。 |
| 發行流程或 GitHub 組織被入侵 | 惡意版本由我們的 workflow 簽章，並自動更新到機器 | 簽章證明來源，不證明意圖 |
| 別人取得 Portal 網址的憑證 | 可以對 `hsulabd` 提供另一組目錄金鑰與成員金鑰 | 與 Teleport、Headscale 對控制伺服器的信任相同 |
| 成員裝置或機器被入侵 | 它的金鑰可被濫用；機器上任何本機帳號都能使用這台機器的 Connect 網路存取，SSH 登入仍需另外的憑證 | 可以撤銷裝置並移除機器。單人使用的電腦才加入為個人機器；共用電腦加入為實驗室機器，由機器群組授權 |
| 機器金鑰存在檔案 | 機器上的 root 可以複製它 | TPM 尚未實作。這把金鑰只能連到其他機器開放給它的連接埠，不能登入 SSH |
| 不經 Connect 的 SSH | 既有的金鑰與密碼不受管控 | 保留，避免把人鎖在外面 |
| 沒有比對指紋字 | 成員可能核准到錯的機器 | 依賴成員比對 6 個字 |
| 別人能讀取管理員的信箱，而該帳號沒有開啟驗證器 | 可以用 Email 驗證碼登入並新增 Passkey，取得 Portal 的管理員權限 | 管理員也能用信箱恢復存取。開啟驗證器後，只有信箱不足以登入或新增 Passkey；建議每位管理員都開啟 |
| 惡意的管理員 | Portal 管理權限與機器政策允許的管理員帳號 | 強 session、稽核與通知；技術上無法阻止 |
| 撤銷簽署過連線規則的裝置或 Passkey | 最新規則由它簽署的個人機器會中斷 Connect 連線，直到有效的金鑰重新簽署；其他機器不受影響 | 失效即關閉：被盜金鑰簽署的規則不能繼續生效 |
| Passkey 已移除，但沒有撤銷 | 只有 Connect 拒絕它的新簽章；它先前簽署的規則仍有效 | 移除不會中斷成員自己的機器。遺失或被盜時要撤銷，機器才會自己拒絕它 |

各元件的細節與接受的風險：`hsulab-cli/docs/AUTHENTICATION.md`（「Accepted risks」）、`hsulab-connect/docs/PROTOCOL.md` §12。

我們沒有外部稽核或認證。

---

## 14. 回報弱點

請在相關 repo 使用 GitHub 的私下回報：**Security › Report a vulnerability**。不要開公開的 issue、PR 或討論。各 repo 的 `SECURITY.md` 列出範圍與支援的版本。

| 元件 | Repo |
|---|---|
| Connect API、relay、SSH CA、本白皮書 | [hsulab-connect](https://github.com/ncku-hsulab/hsulab-connect/security/advisories/new) |
| 協定、簽章文件、網頁終端機 | [hsulab-connect-protocol](https://github.com/ncku-hsulab/hsulab-connect-protocol/security/advisories/new) |
| CLI、`hsulabd`、安裝腳本、更新 | [hsulab-cli](https://github.com/ncku-hsulab/hsulab-cli/security/advisories/new) |
| Portal、登入、閘道、管理主控台 | [hsulab-portal](https://github.com/ncku-hsulab/hsulab-portal/security/advisories/new) |
| 實驗室網站 | [hsulab-web](https://github.com/ncku-hsulab/hsulab-web/security/advisories/new) |
| 共用 UI | [hsulab-ui](https://github.com/ncku-hsulab/hsulab-ui/security/advisories/new) |

請附上元件與版本、重現步驟、影響，以及測試用的帳號或網址。只用你自己的帳號與資料測試；不要做阻斷服務測試，也不要掃描實驗室的網路。我們會盡快回覆，修正後在 advisory 註明回報者（不想具名也可以）。
