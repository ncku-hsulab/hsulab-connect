# 安全性政策 · Security policy

[繁體中文](#繁體中文) · [English](#english)

## 繁體中文

### 回報弱點

請用 GitHub 的私下回報：到本 repo 的 **Security › Report a vulnerability**（[直接開啟](https://github.com/ncku-hsulab/hsulab-connect/security/advisories/new)）。不要開公開 issue、PR 或討論。

請附上：受影響的元件與版本、重現步驟、影響，以及你測試時用的帳號或網址。我們會盡快回覆，修正後在 advisory 註明回報者（你不想具名也可以）。

測試時只用你自己的帳號與資料，不要讀取或修改別人的資料、不要做阻斷服務測試，也不要對實驗室的機器或網路做掃描。

### 範圍

HsuLab Connect：Connect API（`connect.hsulab.net`）、relay（`relay.hsulab.net`、UDP 443）、機器憑證與 SSH CA、簽章文件核心，以及與 Portal 的橋接。

不在範圍內：第三方服務本身（GitHub、Cloudflare、Let's Encrypt）、需要已被入侵的裝置或管理員帳號才能成立的問題、社交工程，以及沒有實際影響的設定建議（例如缺少某個 header 但無法利用）。

### 支援的版本

只支援正式環境正在執行的版本與最新的 release。修正只發佈在新版本。

### 供應鏈

- 正式映像由本 repo 的 `release.yml` 以 Sigstore keyless 簽章；叢集只部署這個 workflow 在版本 tag 簽過的映像。

## English

### Reporting a vulnerability

Use GitHub private vulnerability reporting: **Security › Report a vulnerability** in this repository ([open it directly](https://github.com/ncku-hsulab/hsulab-connect/security/advisories/new)). Do not open a public issue, pull request or discussion.

Include the affected component and version, steps to reproduce, the impact, and the account or URL you tested with. We will reply as soon as we can and credit you in the advisory once it is fixed, unless you prefer not to be named.

Test only with your own account and data. Do not read or change other people's data, run denial-of-service tests, or scan the lab's machines or networks.

### Scope

HsuLab Connect: the Connect API (`connect.hsulab.net`), the relay (`relay.hsulab.net`, UDP 443), machine credentials and the SSH CA, the signed-document core, and the bridge to Portal.

Out of scope: third-party services themselves (GitHub, Cloudflare, Let's Encrypt), issues that need an already compromised device or administrator account, social engineering, and configuration advice without a practical impact (for example a missing header that cannot be exploited).

### Supported versions

Only the release running in production and the latest release are supported. Fixes ship in a new release.

### Supply chain

- Release images are signed with Sigstore keyless signing by this repository's `release.yml`; the cluster deploys only images that workflow signed at a version tag.
