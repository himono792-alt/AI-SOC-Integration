# GỢI Ý CẤU TRÚC AN NINH MẠNG BỔ SUNG CHO DỰ ÁN AI-SOC

**Dự án:** TRUNG TÂM GIÁM SÁT AN TOÀN THÔNG TIN TÍCH HỢP AI (Real-Time AI SOC)  
**Phiên bản hiện tại:** V3.0  
**Ngày phân tích:** 10/04/2026  
**Định hướng:** Chỉ tập trung vào DETECTION (phát hiện tấn công) — không bao gồm prevention/blocking/response.

---

## TỔNG QUAN HIỆN TRẠNG DỰ ÁN

Hệ thống hiện tại gồm 4 Zone mạng, pipeline dữ liệu ELK Stack, và mô hình AI Hybrid (CNN-BiLSTM-Transformer) chỉ phát hiện **một loại tấn công duy nhất: DDoS** bằng **một phương pháp duy nhất: flow statistics**.

### Điểm mạnh hiện tại
- Kiến trúc Zone cách ly rõ ràng (4 Zone)
- Pipeline real-time hoạt động ổn định (CICFlowMeter → Filebeat → Logstash → ES → AI)
- Mô hình AI đã được tối ưu V3.0 (chống data leakage, early stopping, FPR control)
- SOP vận hành chi tiết

### Khoảng trống Detection cần bổ sung
- Chỉ phát hiện DDoS, bỏ lọt PortScan, BruteForce, WebAttack, Botnet...
- Chỉ phân tích flow statistics (14 features), không phân tích nội dung gói tin (payload)
- Chỉ giám sát lưu lượng mạng, không giám sát hành vi bên trong máy chủ (endpoint)
- Không có tương quan đa nguồn: một IP vừa DDoS vừa SSH brute force thì hệ thống không nhận ra mối liên hệ
- Không đối chiếu với nguồn tin tình báo mối đe dọa quốc tế (Threat Intelligence)
- Không phân tích ở tầng protocol (DNS tunneling, C2 beaconing, TLS anomaly)

---

## 6 CẤU TRÚC DETECTION ĐỀ XUẤT BỔ SUNG

---

### CẤU TRÚC 1: SURICATA IDS (Intrusion Detection System) — Phát hiện Xâm nhập dựa trên Chữ ký

**Bản chất:** Signature-based detection — đối chiếu nội dung gói tin với bộ luật (rule) đã biết.  
**Chế độ:** Chỉ dùng **IDS mode** (passive sniffing), KHÔNG dùng IPS mode (inline blocking).

**Vị trí tích hợp:** Zone 3 (SOC Station) — lắng nghe trên **interface ens34 (SPAN)**, song song với CICFlowMeter.

**Mô hình cũ thiếu gì:**  
Hiện tại CICFlowMeter + AI chỉ phân tích flow statistics (tốc độ gói tin, kích thước trung bình, SYN flag count...). Cách tiếp cận này hoàn toàn MÙ trước nội dung payload. Ví dụ: attacker gửi một HTTP request chứa `' OR 1=1 --` (SQL Injection) — flow statistics trông bình thường, AI sẽ classify là "Benign".

**Cải tiến detection so với mô hình cũ:**
- Deep Packet Inspection: phân tích nội dung gói tin, phát hiện SQL Injection, XSS, Command Injection, Exploit Kit
- Bộ luật Emerging Threats (ET Open) cập nhật hàng ngày: hàng nghìn signature cho malware, C2, exploit
- Phát hiện ngay các cuộc tấn công đã biết mà AI chưa được train — bổ sung "mắt thứ hai" cho hệ thống
- Kết hợp: AI phát hiện anomaly (bất thường thống kê) + Suricata phát hiện signature (mẫu đã biết) = bao phủ rộng hơn

**Output detection:**
- File `eve.json`: alert có trường `signature`, `severity`, `src_ip`, `dest_ip`, `protocol`, `payload`
- Đẩy vào Filebeat → Logstash → ES (index: `suricata-alerts`)
- Hiển thị trên Kibana: "SQL Injection attempt from 192.168.1.20 → 10.0.0.10"

**Sơ đồ vị trí:**
```
Zone 3 - Interface ens34 (SPAN mirror):
  ├── CICFlowMeter (giữ nguyên) → flow stats → AI DDoS Detector
  └── SURICATA IDS (MỚI) → eve.json → Filebeat → ES → Kibana
          ↑                                            
    ET Open Ruleset (cập nhật tự động)        
          
  [HAI TẦNG DETECTION SONG SONG]
  Tầng 1: Signature-based (Suricata) — "Đã biết thì bắt ngay"
  Tầng 2: Anomaly-based (AI Model)  — "Chưa biết thì phát hiện bất thường"
```

---

### CẤU TRÚC 2: MULTI-CLASS AI MODEL — Mở rộng Phát hiện Đa loại Tấn công

**Bản chất:** Anomaly-based + Classification — mở rộng khả năng phân loại của mô hình AI.

**Vị trí tích hợp:** Zone 3 (SOC Station) — **chạy song song hoặc thay thế** `live_soc_alert.py` hiện tại.

**Mô hình cũ thiếu gì:**  
AI hiện tại là binary classification: Benign (0) vs DDoS (1). Nếu attacker thực hiện Port Scan hoặc SSH Brute Force, flow statistics sẽ khác DDoS nhưng model chỉ có 2 class → classify thành "Benign" (vì không giống DDoS). Đây là lỗ hổng detection nghiêm trọng.

**Cải tiến detection so với mô hình cũ:**

| Khía cạnh | Mô hình cũ (V3.0) | Mô hình mới |
|-----------|-------------------|-------------|
| Số class | 2 (Benign / DDoS) | 7+ (Benign / DDoS / PortScan / BruteForce / WebAttack / Botnet / Infiltration) |
| Output head | `sigmoid(1)` → xác suất DDoS | `softmax(N)` → xác suất từng loại |
| Dataset train | CIC-DDoS2019 | CIC-IDS2017 + CIC-IDS2018 + CIC-DDoS2019 |
| Alert output | "DDoS Detected" | "PortScan Detected (87%), source: 192.168.1.20" |
| Threshold | 1 ngưỡng chung (0.5) | Ngưỡng riêng cho từng class → giảm false positive |

**Thay đổi code cần thiết:**
- Giữ nguyên kiến trúc `HybridDDoSDetector` (CNN-BiLSTM-Transformer)
- Đổi output layer: `nn.Linear(hidden // 2, 1)` → `nn.Linear(hidden // 2, N_CLASSES)`
- Đổi loss: `FocalLoss (binary)` → `CrossEntropyLoss` hoặc `FocalLoss (multi-class)`
- Đổi inference: `sigmoid > threshold` → `softmax → argmax + confidence`
- Retrain trên dataset đa dạng hơn

**Sơ đồ vị trí:**
```
Elasticsearch (raw-network-logs)
        ↓
live_soc_alert_v4.py
  ├── Model A: DDoS Binary Detector V3 (giữ nguyên, đã chứng minh)
  └── Model B: Multi-class Classifier (MỚI)
        ↓
  Ensemble Decision:
    Model A says "DDoS 0.97" → alert DDoS
    Model B says "PortScan 0.85" → alert PortScan  
    Both say "Benign" → no alert
        ↓
  Kibana Dashboard (hiển thị loại tấn công + confidence)
```

---

### CẤU TRÚC 3: WAZUH SIEM — Giám sát Endpoint & Tương quan Sự kiện

**Bản chất:** Log-based detection — giám sát log hệ thống trên endpoint, phát hiện hành vi bất thường bên trong máy chủ.  
**Lưu ý:** Chỉ sử dụng khả năng **detection + correlation**, KHÔNG bật active response (auto-blocking).

**Vị trí tích hợp:** Wazuh Manager trên **Zone 3 (SOC Station)** hoặc VM riêng trong Zone 3. Wazuh Agent cài trên **Web Server (Zone 2)**, **Kali (Zone 1)**, **Ubuntu User (Zone 1)**.

**Mô hình cũ thiếu gì:**  
Toàn bộ detection hiện tại chỉ nhìn thấy traffic đi qua mạng. Nếu attacker đã xâm nhập thành công vào Web Server và thực hiện hành vi bên trong (đọc /etc/shadow, cài crontab backdoor, tạo user mới, sửa file web), hệ thống hiện tại **không phát hiện được** — vì những hành vi này không tạo ra network flow bất thường.

**Cải tiến detection so với mô hình cũ:**

| Tầng giám sát | Mô hình cũ | Thêm Wazuh |
|---------------|-----------|------------|
| Network flow | CICFlowMeter + AI | Giữ nguyên |
| System logs | KHÔNG CÓ | auth.log, syslog, apache access.log |
| File integrity | KHÔNG CÓ | Phát hiện khi /etc/passwd, /var/www/html bị sửa |
| Process monitoring | KHÔNG CÓ | Phát hiện process lạ, reverse shell |
| Correlation | KHÔNG CÓ | "IP X DDoS" + "IP X SSH fail 50 lần" = severity cao |

**Các detection rule quan trọng của Wazuh:**
- Rule 5710-5712: SSH brute force (nhiều lần đăng nhập thất bại)
- Rule 31100-31199: Web attack detection (Apache/Nginx logs)
- Rule 550-553: File integrity change detected
- Rule 5501-5503: User account created/deleted
- Rule 5901: Sudo privilege escalation attempt
- Custom rule: correlation giữa AI alert + Wazuh alert

**Sơ đồ vị trí:**
```
[TẦNG DETECTION HIỆN TẠI — Network Level]
  ens34 (SPAN) → CICFlowMeter → AI → "DDoS from IP X"

[TẦNG DETECTION MỚI — Endpoint Level]
  Zone 2: Web Server [Wazuh Agent] ──┐
  Zone 1: Kali [Wazuh Agent] ────────┤
  Zone 1: User [Wazuh Agent] ────────┼→ Zone 3: WAZUH MANAGER
  Zone 3: SOC [Wazuh Agent] ─────────┘       ↓
                                         Elasticsearch
                                              ↓
                                    Kibana (SIEM Dashboard)

[TẦNG CORRELATION — Kết hợp cả hai]
  AI alert: "DDoS from 192.168.1.20"
  + Wazuh alert: "SSH brute force from 192.168.1.20 → Web Server"
  + Wazuh alert: "File /var/www/html/index.html modified"
  = CORRELATED INCIDENT: "IP 192.168.1.20 — DDoS + Intrusion + Web Defacement"
```

---

### CẤU TRÚC 4: THREAT INTELLIGENCE FEED — Enrichment Nguồn tin Tình báo

**Bản chất:** Intelligence-based detection — đối chiếu thông tin luồng mạng với cơ sở dữ liệu mối đe dọa quốc tế.

**Vị trí tích hợp:** Tích hợp vào **Logstash filter** (trong ELK pipeline hiện có) trên Zone 3.

**Mô hình cũ thiếu gì:**  
AI phán xét chỉ dựa trên hành vi thống kê của 16 flow gần nhất. Không có cơ chế kiểm tra danh tính IP nguồn. Một IP đã bị toàn thế giới đánh dấu là C2 server (Command & Control), đã nằm trong blacklist của AbuseIPDB với 500 report, nhưng nếu flow statistics bình thường thì AI vẫn coi là "Benign".

**Cải tiến detection so với mô hình cũ:**

| Yếu tố | Mô hình cũ | Thêm Threat Intel |
|--------|-----------|-------------------|
| Đánh giá IP nguồn | Không biết IP là ai | Biết IP có trong blacklist không, đã bị report bao nhiêu lần |
| Đánh giá domain | Không phân tích | Biết domain có phải phishing/malware không |
| Ngữ cảnh địa lý | Không có | Biết IP đến từ quốc gia nào, ASN nào |
| Composite Score | Chỉ AI confidence | AI confidence + Threat Intel score = chính xác hơn |

**Nguồn Threat Intel miễn phí:**
- AbuseIPDB (API miễn phí 1000 check/ngày): IP reputation
- AlienVault OTX (hoàn toàn miễn phí): IoC feed (IP, domain, hash)
- Emerging Threats (ET Open): Suricata ruleset (liên kết Cấu trúc 1)
- abuse.ch: Feodo Tracker (C2), URLhaus (malicious URL), MalwareBazaar

**Cách tích hợp vào pipeline hiện có:**
```
Logstash Pipeline HIỆN TẠI:
  input { beats { port => 5044 } }
  filter { prune → mutate (ép kiểu) }
  output { elasticsearch }

Logstash Pipeline MỚI:
  input { beats { port => 5044 } }
  filter {
    prune → mutate (ép kiểu)                    ← giữ nguyên
    → translate {                                ← THÊM MỚI
        field => "[src_ip]"
        destination => "[threat_score]"
        dictionary_path => "/etc/logstash/threat_intel_ip.yml"
      }
    → geoip { source => "[src_ip]" }             ← THÊM MỚI
  }
  output { elasticsearch }

Cron job cập nhật blacklist: mỗi 6h tải AbuseIPDB → threat_intel_ip.yml
```

**Sơ đồ vị trí:**
```
CICFlowMeter → Filebeat → Logstash
                              ├── prune + mutate (giữ nguyên)
                              ├── THREAT INTEL LOOKUP (MỚI)
                              │     ↑
                              │   threat_intel_ip.yml
                              │   (cron job cập nhật từ AbuseIPDB/OTX)
                              └── geoip enrichment (MỚI)
                                      ↓
                              Elasticsearch
                              (mỗi flow giờ có thêm: threat_score, geo, asn)
                                      ↓
                              AI + Kibana Dashboard
```

---

### CẤU TRÚC 5: HONEYPOT NETWORK — Bẫy Phát hiện Kẻ Tấn công

**Bản chất:** Deception-based detection — mọi traffic vào honeypot = 100% malicious, không cần AI phán xét.

**Vị trí tích hợp:** VM mới trong **Zone 2 (DMZ)**, IP 10.0.0.20, cạnh Web Server thật (10.0.0.10).

**Mô hình cũ thiếu gì:**  
Hệ thống hiện tại chỉ có một mục tiêu duy nhất (Web Server port 80). Detection chỉ dựa vào AI phân tích flow statistics → luôn có false positive. Không có cách nào phát hiện attacker đang reconnaissance (dò tìm) trước khi tấn công thật, vì hành vi scan port/service đối với Web Server thật sẽ lẫn vào traffic hợp pháp.

**Cải tiến detection so với mô hình cũ:**

| Khía cạnh | Mô hình cũ | Thêm Honeypot |
|-----------|-----------|---------------|
| False positive | AI có thể nhầm benign → attack | Honeypot traffic = 100% malicious, zero false positive |
| Reconnaissance detection | Không phát hiện scan | Attacker scan DMZ → chạm honeypot → phát hiện ngay |
| Attack intelligence | Chỉ biết "có DDoS" | Biết attacker dùng tool gì, command gì, khai thác CVE nào |
| Training data | Chỉ có CIC-DDoS2019 | Thu thập real attack data để retrain AI |

**Công cụ Honeypot phù hợp:**
- Cowrie (SSH/Telnet honeypot): ghi lại mọi command attacker gõ
- Dionaea (multi-protocol): giả lập SMB, HTTP, FTP, MySQL, MSSQL
- T-Pot (all-in-one): 20+ honeypot, dashboard ELK tích hợp sẵn

**Logic detection đơn giản nhưng mạnh:**
```
IF traffic.destination == honeypot_ip THEN
    alert = "CONFIRMED MALICIOUS — no false positive possible"
    severity = HIGH
    log(attacker_ip, attacker_commands, exploits_used)
```

**Sơ đồ vị trí:**
```
pfSense NAT hiện tại:
  WAN:80 → 10.0.0.10 (Web Server thật)

pfSense NAT MỚI (thêm):
  WAN:22  → 10.0.0.20 (Honeypot — fake SSH)
  WAN:443 → 10.0.0.20 (Honeypot — fake HTTPS)
  WAN:3306→ 10.0.0.20 (Honeypot — fake MySQL)

Zone 2 (DMZ):
  ├── Web Server (10.0.0.10:80) — THẬT
  └── Honeypot (10.0.0.20:22,443,3306) — BẪY
       ↓ (logs)
       Filebeat → ES (index: honeypot-alerts)
       ↓
       Kibana: "Attacker 192.168.1.20 tried SSH login with root/admin"
```

---

### CẤU TRÚC 6: ZEEK (BRO) NTA — Phân tích Lưu lượng Mạng tầng Protocol

**Bản chất:** Protocol-based detection — phân tích chi tiết từng protocol (DNS, HTTP, TLS, SMB...) thay vì chỉ flow statistics.

**Vị trí tích hợp:** Zone 3 (SOC Station) — lắng nghe trên **interface ens34 (SPAN)**, song song với CICFlowMeter và Suricata.

**Mô hình cũ thiếu gì:**  
CICFlowMeter chỉ xuất thống kê (flow duration, packet count, byte rate...). Không phân tích nội dung protocol. Ví dụ: attacker dùng DNS tunneling (giấu data trong DNS query) để exfiltrate dữ liệu — flow statistics trông bình thường (vài DNS packet nhỏ), AI classify "Benign", nhưng thực tế data đang bị đánh cắp.

**Cải tiến detection so với mô hình cũ:**

| Loại tấn công ẩn | CICFlowMeter detection | Zeek detection |
|-------------------|----------------------|----------------|
| DNS Tunneling | KHÔNG (flow nhỏ, trông bình thường) | CÓ — DNS query entropy cao bất thường |
| C2 Beaconing | KHÓ (periodic nhưng flow nhỏ) | CÓ — phát hiện HTTP/DNS callback đều đặn |
| TLS anomaly | KHÔNG (chỉ thấy encrypted traffic) | CÓ — JA3 fingerprint, certificate anomaly |
| Data exfiltration | KHÓ (flow bytes/s bình thường) | CÓ — HTTP POST lớn bất thường, DNS TXT record |
| Lateral movement | KHÔNG (nội bộ DMZ) | CÓ — SMB/RPC connection patterns |

**Log output của Zeek (rất phong phú):**
- `conn.log`: tương đương CICFlowMeter nhưng chi tiết hơn
- `dns.log`: mọi DNS query + response → phát hiện DGA, tunneling
- `http.log`: mọi HTTP request URI, user-agent, response code → phát hiện web attack
- `ssl.log`: TLS certificate info, JA3/JA3S hash → phát hiện malware C2
- `files.log`: file được truyền qua mạng → phát hiện malware download
- `notice.log`: Zeek tự phát hiện anomaly theo script

**Sơ đồ vị trí:**
```
Zone 3 - Interface ens34 (SPAN mirror):
  ┌─────────────────────────────────────────────────┐
  │        BA TẦNG DETECTION SONG SONG               │
  │                                                   │
  │  [CICFlowMeter] → Flow Statistics → AI Model     │
  │       "Phát hiện bất thường thống kê"             │
  │                                                   │
  │  [SURICATA IDS] → Signature Match → ES Alert      │
  │       "Phát hiện mẫu tấn công đã biết"            │
  │                                                   │
  │  [ZEEK NTA] → Protocol Analysis → ES Logs         │
  │       "Phát hiện bất thường tầng protocol"         │
  └─────────────────────────────────────────────────┘
                        ↓ (tất cả vào Elasticsearch)
                   Kibana Unified Dashboard
                        ↓
            Correlation: kết hợp 3 nguồn detection
```

---

## BẢNG TỔNG HỢP: ĐỘ ƯU TIÊN & PHƯƠNG PHÁP DETECTION

| # | Cấu trúc | Phương pháp Detection | Phát hiện được gì mới | Ưu tiên | Độ khó | Tận dụng hạ tầng cũ |
|---|----------|----------------------|----------------------|---------|--------|---------------------|
| 1 | Suricata IDS | Signature-based | SQL Injection, XSS, Exploit, Malware đã biết | CAO | Trung bình | Dùng ELK pipeline, cùng SPAN interface |
| 2 | Multi-class AI | Anomaly + Classification | PortScan, BruteForce, WebAttack, Botnet | CAO | Thấp | Giữ nguyên pipeline, chỉ retrain model |
| 3 | Wazuh SIEM | Log-based + Correlation | SSH brute force, file tampering, privilege escalation | CAO | Trung bình | Tích hợp vào ES/Kibana |
| 4 | Threat Intelligence | Intelligence-based | Known C2 servers, blacklisted IPs, phishing domains | TRUNG BÌNH | Thấp | Plugin thêm vào Logstash |
| 5 | Honeypot | Deception-based | Reconnaissance, zero false positive, attacker TTP | TRUNG BÌNH | Thấp | VM mới trong DMZ, log vào ELK |
| 6 | Zeek NTA | Protocol-based | DNS tunneling, C2 beaconing, TLS anomaly, exfiltration | TRUNG BÌNH | Trung bình | Cùng SPAN interface, log vào ELK |

---

## MA TRẬN BỔ SUNG: MÔ HÌNH CŨ VS MÔ HÌNH MỚI

```
                    MÔ HÌNH DETECTION CŨ (V3.0)
                    ┌─────────────────────────┐
                    │  1 nguồn dữ liệu        │
                    │  1 phương pháp           │
                    │  1 loại tấn công         │
                    │  1 tầng giám sát         │
                    │                          │
                    │  CICFlowMeter            │
                    │    → AI (DDoS only)      │
                    │    → Kibana alert        │
                    └─────────────────────────┘

                    MÔ HÌNH DETECTION MỚI (V4.0)
  ┌───────────────────────────────────────────────────────────────┐
  │  6 nguồn dữ liệu | 5 phương pháp | 10+ loại tấn công        │
  │  3 tầng giám sát (Network + Protocol + Endpoint)              │
  │                                                               │
  │  NETWORK LEVEL:                                               │
  │    CICFlowMeter → AI Multi-class (anomaly-based)              │
  │    Suricata IDS → Signature matching (signature-based)        │
  │    Zeek NTA → Protocol analysis (protocol-based)              │
  │                                                               │
  │  ENDPOINT LEVEL:                                              │
  │    Wazuh Agents → System log analysis (log-based)             │
  │                                                               │
  │  INTELLIGENCE LEVEL:                                          │
  │    Threat Feed → IP/Domain reputation (intelligence-based)    │
  │                                                               │
  │  DECEPTION LEVEL:                                             │
  │    Honeypot → Trap detection (deception-based)                │
  │                                                               │
  │  ALL → Elasticsearch → Kibana Unified SOC Dashboard           │
  │       → Wazuh Correlation Engine                              │
  └───────────────────────────────────────────────────────────────┘
```

---

## SƠ ĐỒ KIẾN TRÚC TỔNG THỂ (DETECTION-ONLY)

```
┌─────────────────────────────────────────────────────────────────────┐
│                        INTERNET (Giả lập)                          │
│  Zone 1 (Untrusted) - VMnet2 - 192.168.1.0/24                     │
│  ┌──────────┐  ┌──────────────┐                                    │
│  │ Kali     │  │ Ubuntu User  │                                    │
│  │ Attacker │  │ (Benign)     │  ← Wazuh Agent (MỚI)              │
│  └────┬─────┘  └──────┬───────┘                                    │
└───────┼───────────────┼────────────────────────────────────────────┘
        │               │
        ▼               ▼
┌─────────────────────────────────────────────────────────────────────┐
│  Zone 0 (Gateway) - pfSense Firewall                               │
│  ┌──────────────────────────┐                                      │
│  │ pfSense                  │                                      │
│  │ NAT + Port Mirror + SPAN │  (không thay đổi — chỉ detection)   │
│  └──────┬──────────┬────────┘                                      │
│         │          │ (SPAN copy)                                   │
└─────────┼──────────┼───────────────────────────────────────────────┘
          │          │
          ▼          ▼
┌─────────────────────────────┐  ┌───────────────────────────────────┐
│ Zone 2 (DMZ) - 10.0.0.0/24 │  │ Zone 3 (SOC) - Detection Center  │
│                             │  │                                   │
│ ┌─────────────────────┐    │  │ [ens34 SPAN — 3 sensors song song]│
│ │ Web Server (THẬT)   │    │  │   ├── CICFlowMeter (giữ nguyên)  │
│ │ 10.0.0.10:80        │    │  │   ├── SURICATA IDS (MỚI)         │
│ │ ← Wazuh Agent (MỚI) │    │  │   └── ZEEK NTA (MỚI)             │
│ └─────────────────────┘    │  │            ↓ (logs)               │
│                             │  │ [ELK Pipeline - Docker]           │
│ ┌─────────────────────┐    │  │  Filebeat → Logstash              │
│ │ HONEYPOT (MỚI)      │    │  │    (+Threat Intel Lookup MỚI)     │
│ │ 10.0.0.20           │    │  │    (+GeoIP Enrichment MỚI)        │
│ │ Cowrie/T-Pot         │    │  │      → Elasticsearch              │
│ │ Port 22,443,3306     │    │  │          → Kibana                 │
│ └─────────────────────┘    │  │                                   │
│                             │  │ [AI Detection Engine]             │
│                             │  │  ├── DDoS Detector V3 (giữ)      │
│                             │  │  └── Multi-class Model (MỚI)     │
│                             │  │                                   │
│                             │  │ [WAZUH MANAGER] (MỚI)            │
│                             │  │  ← Agents từ Zone 1, 2, 3        │
│                             │  │  → Correlation Engine              │
│                             │  │  → Unified SOC Dashboard           │
└─────────────────────────────┘  └───────────────────────────────────┘
```

---

## LỘ TRÌNH TRIỂN KHAI (DETECTION-FOCUSED)

**Giai đoạn 1 — Quick Wins (1-2 tuần):**  
Multi-class AI Model + Threat Intelligence Feed  
→ Ít thay đổi hạ tầng, retrain model + thêm Logstash filter

**Giai đoạn 2 — Network Detection (2-3 tuần):**  
Suricata IDS + Honeypot  
→ Thêm 2 nguồn detection mới, tất cả đổ vào ELK hiện có

**Giai đoạn 3 — Endpoint + Correlation (3-4 tuần):**  
Wazuh SIEM + Zeek NTA  
→ Mở rộng detection sang endpoint và protocol-level, correlation engine

---

*Tài liệu được cập nhật theo hướng Detection-only, loại bỏ SOAR (response) và Vulnerability Scanner (proactive scanning).*  
*Dựa trên phân tích kiến trúc V3.0 của dự án AI-SOC-Integration.*
