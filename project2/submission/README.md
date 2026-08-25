# CSC Project II (Spring 2026) — MITM + Pharming (ICMP Redirect + DNS Spoofing)

本專案實作 `MITM` 與 `Pharming` 攻擊鏈，於Wi‑Fi 網路環境中透過 **ICMP Redirect** 取得中間人位置，並透過 **DNS spoofing** 將 `www.nycu.edu.tw` 導向指定 IP。

---

## 攻擊鏈總覽

攻擊鏈分成 3 個階段：

1. **準備轉發/攔截環境**：設定 kernel 轉發與 iptables，讓受害者流量經過攻擊者時不會全面斷網，並把 DNS(UDP/53) 丟進 NFQUEUE 供使用者程式修改。
2. **ICMP Redirect 取得 MITM**：送出偽造 ICMP Redirect 讓 Victim 將「到特定目的地」的 next-hop 改成 Attacker，使 Victim 對目標位址的流量先經過 Attacker。
3. **Pharming（DNS Spoofing）**：在 Attacker 上攔截 Victim 的 DNS Query，若查詢網域為 `www.nycu.edu.tw`，就偽造 DNS Reply 指向Lab Website IP，並丟棄原始查詢封包。

---

## 如何執行

在Attacker VM上依序執行：

```bash
make
sudo ./firewall.sh
sudo ./icmp_redirect <target addr> <device>
sudo ./pharm_attack
```

### 1) `make`

使用根目錄 `Makefile` 編譯出可執行檔：

- `icmp_redirect`：Task I + Task II（掃描同網段裝置的 IP/MAC + 發送 ICMP redirect）
- `pharm_attack`：Task III（DNS spoofing）

### 2) `sudo ./firewall.sh`

此腳本會做以下設定：

- **開啟 IP forwarding**：`sysctl -w net.ipv4.ip_forward=1`
- **清空舊 iptables 規則**：避免重複執行衝突
- **把轉發中的 DNS 封包導入 NFQUEUE**：
  - `iptables -A FORWARD -p udp --dport 53 -j NFQUEUE --queue-num 0`

### 3) `sudo ./icmp_redirect <target addr> <device>`

用途：對 Victim 發送偽造 ICMP Redirect，讓 Victim 對「**目標位址 `<target addr>`**」的封包路由改走 Attacker（MITM）。

- **參數**
  - `<target addr>`：Victim 想連線的目的地位址（題目示範用來檢查路由，例如 `ip route get <address>`）
  - `<device>`：Attacker 的網卡名稱

### 4) `sudo ./pharm_attack`

用途：對 Victim 的 DNS(UDP/53) 做選擇性 spoofing，把 `www.nycu.edu.tw` 的解析結果改成指定 IP，完成 pharming。

- **攔截位置**
  - 由 `firewall.sh` 把 `FORWARD` 鏈上 UDP/53 丟到 NFQUEUE queue 0
  - `pharm_attack` 用 `libnetfilter_queue` 接收封包並解析
- **選擇性攻擊條件**
  - 只處理 DNS Query（`QR=0`）且 `qdcount=1`
  - 只在 query domain == `www.nycu.edu.tw` 時 spoof
- **偽造回覆內容**
  - 直接在原 DNS Query 後面附加 Answer RR（A record）
  - 把 Answer 的 IP 設成：`140.113.207.227`
  - 同時把原本要送去真正 DNS server 的 query **DROP**，避免 Victim 收到真回覆造成競爭
  - 程式會自行用 raw socket (`IPPROTO_RAW`) 將偽造 DNS reply 送回 Victim

---

