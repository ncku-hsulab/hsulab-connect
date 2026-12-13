# Connect 2 雙機驗收

這是指定測試機的操作手冊。尚未在實驗室 GPU 或正式 K3s 執行。先完成兩台 Linux 主機的 Connect 2 系統介面設定。使用者空間 netstack 沒有主機路由，無法用來做這兩項驗收。DDP 和 K3s 可分開測試。

## 測試前

1. 使用兩台獲准的獨立測試主機，記下各自的租約、機器名稱、版本與目前的直連或中繼狀態。用機器群組授權雙向連線，確認兩端都已套用。僅加入群組不會授予存取權。測試需要動態 TCP 連接埠，K3s 還需要 UDP。不要開放對外網址或放寬外網防火牆。
2. 將下方兩個範例位址替換成實際的 Connect 2 租約。兩端使用相同的 A、B 和可用的 PORT。PORT 是 rank 0 的 rendezvous 連接埠，兩端還會協商其他連接埠。測試機應限制其他網路介面存取這些服務，分散式工作可能監聽所有介面。
3. 在兩台機器上執行以下唯讀檢查。A 看往 B 的路由，B 看往 A 的路由。預期是 `dev hsulab0`，且 `src` 是本機的 Connect 2 位址。若同網段已有其他 VPN 或路由，請先處理衝突。

```sh
A=10.77.1.10
B=10.77.1.11
PORT=29571
ip -brief -4 addr show dev hsulab0
ip link show dev hsulab0
ss -ltn "sport = :$PORT"
# A
ip -4 route get "$B"
# B
ip -4 route get "$A"
```

## 兩台 GPU 執行一次同步更新

兩台主機各需要一張獲准使用的 NVIDIA GPU、既有且相容的 CUDA／NCCL PyTorch 環境、iproute2 和 GNU timeout。將 [ddp.py](ddp.py) 放到兩台主機，啟用各自既有的 uv 虛擬環境，確認 `python` 來自該環境。沿用排程器分配的可見裝置。程式在各自的可見清單中選第一張 GPU，不安裝依賴、不下載模型、不寫訓練存檔。

先在 A 執行，接著於 60 秒內在 B 執行。每台只啟動一個程序，不需要再套 torchrun。

```sh
# A
timeout -k 10s 120s python -B ddp.py --rank 0 --master "$A" --worker "$B" --port "$PORT"
```

```sh
# B
timeout -k 10s 120s python -B ddp.py --rank 1 --master "$A" --worker "$B" --port "$PORT"
```

兩邊應各自以狀態碼 0 結束，分別印出下列其中一行。

```text
PASS rank=0 world=2 weights=[0.25, 0.25]
PASS rank=1 world=2 weights=[0.25, 0.25]
```

兩個 rank 的梯度分別是 1 和 2。平均梯度為 1.5，因此同樣從權重 1 做一次學習率 0.5 的更新後，兩端都必須得到 0.25。程式將 NCCL 限制在 hsulab0 的 IPv4 Socket 路徑，避免誤測到 RDMA。若停在初始化，先檢查 A 的連接埠是否被占用、主機防火牆和雙向授權。若在同步時逾時，檢查動態 TCP 連接埠、MTU 和路徑切換。中止時兩端一起停止，確認程序已結束。

這項檢查只驗證同步結果。要驗收效能，另外記錄直連與中繼的吞吐、介面 MTU、單流連線速率及測試秒數。同機房目標是達到可用網卡速率的 80%。LACP 聚合頻寬不能直接當成單流速率。正式 RDMA 訓練另走核准的實體內網。

## K3s 測試叢集

只套用於另行核准、可銷毀的測試叢集。這份手冊不變更現有叢集、全域 kubectl context 或正式節點位址。先確保主機重新啟動後，hsulab0 和對端路由在 K3s 之前可用。Pod、Service、實體網路和其他 VPN 的 CIDR 都不能與 Connect 2 重疊。

| 節點 | 在既有 K3s 啟動設定使用的參數 |
|---|---|
| 測試 server A | `--node-ip="$A" --flannel-iface=hsulab0 --flannel-backend=vxlan` |
| 測試 agent B | `--node-ip="$B" --flannel-iface=hsulab0` |

B 透過現有受管加入流程連到 A 的虛擬位址，確認伺服器憑證涵蓋該位址。使用既有的權杖檔機制，不將權杖放進命令列或驗收紀錄。先用 VXLAN，確保兩端允許所需的 K3s、kubelet 和 Flannel 流量。VXLAN 的外層走已加密的 Connect 2 路徑。host-gw 需要節點間可直接到達的下一跳及可路由 Pod 網段，目前只驗證節點主機位址，不能假設任意 Pod 來源位址能通過收端檢查。

在具備唯讀權限的管理端指定測試 context。

```sh
kubectl --context "${TEST_CONTEXT:?set the isolated test context}" get nodes -o wide
kubectl --context "$TEST_CONTEXT" get pods -A -o wide
```

兩個節點都要 Ready，InternalIP 對應各自的虛擬位址。請在兩台節點上分別使用既有的測試 Pod，互相讀取同一個測試 HTTP 服務，分別驗證跨節點 Pod IP、Service 名稱和接近實際 MTU 的回應。若僅小封包通過，檢查 Pod 介面 MTU 是否已預留 VXLAN 開銷。記錄雙向結果、Flannel 介面、路由、MTU 與時間。只有節點 Ready 仍不足以判定跨節點流量成功。

## 收尾

停止測試工作。依測試叢集原本的管理程序回收節點與工作負載，再撤回臨時機器群組授權，確認已建立的測試連線中止。確認兩台機器原有網路、DNS 和預設路由未變。保留測試版本、結果與失敗階段，不記錄密鑰或加入權杖。
