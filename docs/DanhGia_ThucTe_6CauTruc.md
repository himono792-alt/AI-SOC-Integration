# ĐÁNH GIÁ THỰC TẾ 6 CẤU TRÚC DETECTION ĐỀ XUẤT

**Dự án:** AI-SOC-Integration V3.0  
**Ngày đánh giá:** 10/04/2026  
**Phương pháp:** Đối chiếu với nghiên cứu học thuật, triển khai thực tế, và benchmark công nghiệp 2025-2026.

---

## MỤC LỤC

1. [Suricata IDS](#1-suricata-ids)
2. [Multi-class AI Model](#2-multi-class-ai-model)
3. [Wazuh SIEM](#3-wazuh-siem)
4. [Threat Intelligence Feed](#4-threat-intelligence-feed)
5. [Honeypot Network](#5-honeypot-network)
6. [Zeek NTA](#6-zeek-nta)
7. [Bảng Tổng hợp So sánh](#bảng-tổng-hợp)
8. [Đối chiếu Dự án Thật](#đối-chiếu-dự-án-thật)

---

## 1. SURICATA IDS

### Suricata là gì?
Suricata là engine phát hiện mối đe dọa mã nguồn mở do OISF (Open Information Security Foundation) phát triển từ 2009. Khác với việc phân tích thống kê flow như AI đang làm, Suricata đọc nội dung thực sự bên trong gói tin (Deep Packet Inspection) và đối chiếu với hàng chục nghìn "dấu vân tay" của các cuộc tấn công đã biết (signature/rule). Nói đơn giản: AI trong dự án giống một bác sĩ nhìn triệu chứng bên ngoài (sốt, ho → có thể bệnh), còn Suricata giống xét nghiệm máu (tìm đúng virus cụ thể).

### Mức độ phổ biến (2026)
Suricata là IDS mã nguồn mở phổ biến nhất thế giới hiện nay, vượt qua Snort (đối thủ lâu năm). Phiên bản ổn định Suricata 8.0.3 phát hành tháng 1/2026 với bản vá bảo mật quan trọng. Hầu hết SOC mã nguồn mở đều dùng Suricata làm tầng detection chính bên cạnh SIEM.

### Đánh giá hiệu quả thực tế
- Suricata hỗ trợ multi-threading (đa luồng) native → xử lý tốc độ cao hơn Snort đáng kể trên phần cứng hiện đại
- Deep Packet Inspection đến tầng ứng dụng (Layer 7), hiểu native các protocol HTTP, DNS, TLS, SMB
- Bộ luật ET Open (Emerging Threats) cập nhật hàng ngày, miễn phí, bao phủ hàng chục nghìn signature
- Tuy nhiên, nghiên cứu 2026 chỉ ra rằng khả năng phát hiện covert channel (ICMP/DNS tunneling) vẫn còn hạn chế ở chế độ signature-only → cần kết hợp với Zeek (Cấu trúc 6) để bổ sung

### Tính thực tế với dự án AI-SOC
**Độ khó cấu hình: 5/10**

| Bước | Công việc | Thời gian |
|------|----------|-----------|
| 1 | Cài Suricata trên Ubuntu SOC | 30 phút (`sudo apt install suricata`) |
| 2 | Cấu hình lắng nghe trên ens34 (SPAN) — cùng interface CICFlowMeter | 15 phút (sửa `/etc/suricata/suricata.yaml`) |
| 3 | Cài ET Open ruleset | 10 phút (`suricata-update`) |
| 4 | Cấu hình output `eve.json` | 10 phút |
| 5 | Viết Filebeat config mới đọc `eve.json` → Logstash → ES | 30 phút |
| 6 | Tạo Kibana dashboard cho Suricata alerts | 1-2 giờ |
| **Tổng** | | **~3-4 giờ** |

**Điểm mạnh cụ thể cho dự án:**
- Tận dụng 100% hạ tầng SPAN + ELK hiện có, không cần thêm VM
- Bổ sung detection cho SQL Injection, XSS, Command Injection mà AI hoàn toàn không phát hiện được
- Rule tuning tự động với `suricata-update` giảm false positive
- Chạy song song CICFlowMeter trên cùng interface ens34 — hai hệ thống detection độc lập

**Hạn chế cần biết:**
- Với tốc độ traffic thấp trong lab (chỉ 1 attacker, 1 target), Suricata sẽ không phát huy hết sức mạnh multi-thread
- Chỉ phát hiện tấn công ĐÃ CÓ signature → zero-day attack vẫn cần AI
- Cần tinh chỉnh rule để giảm false positive ban đầu (khoảng 1-2 ngày đầu sẽ "ồn")

---

## 2. MULTI-CLASS AI MODEL

### Đây là gì?
Mở rộng mô hình AI hiện tại từ binary classification (Benign vs DDoS) sang multi-class classification (phân loại 5-10 loại tấn công khác nhau). Giữ nguyên kiến trúc CNN-BiLSTM-Transformer đã chứng minh hiệu quả, chỉ thay đổi output head và retrain trên dataset đa dạng hơn.

### Nghiên cứu liên quan (2025-2026)
Đây là hướng nghiên cứu CỰC KỲ NÓNG trong academic. Các kết quả benchmark gần đây:

| Nghiên cứu | Kiến trúc | Dataset | Accuracy (Multi-class) |
|------------|-----------|---------|----------------------|
| PMC 2025 | CNN-BiLSTM-Transformer (tương tự dự án!) | CIC-IDS2017 | **99.80%** |
| MDPI 2024 | Transformer-CNN Hybrid | CIC-IDS2017 | **99.13%** |
| Res-TranBiLSTM 2024 | Residual-Transformer-BiLSTM | CIC-IDS2017 | **99.15%** |
| Nature 2025 | BiLSTM-CNN Hybrid | CIC-IDS2017 | **98.7%** |

Điểm đặc biệt: kiến trúc CNN-BiLSTM-Transformer trong dự án gần như **trùng khớp** với các nghiên cứu đạt 99.80% accuracy. Điều này có nghĩa là việc mở rộng sang multi-class có cơ sở khoa học rất vững chắc.

### Tính thực tế với dự án AI-SOC
**Độ khó cấu hình: 3/10** (thấp nhất trong 6 cấu trúc)

| Bước | Công việc | Thời gian |
|------|----------|-----------|
| 1 | Tải dataset CIC-IDS2017 (bổ sung CIC-IDS2018 nếu cần) | 30 phút |
| 2 | Sửa output head: `nn.Linear(hidden//2, 1)` → `nn.Linear(hidden//2, N_CLASSES)` | 10 phút |
| 3 | Sửa loss function: FocalLoss binary → CrossEntropyLoss | 15 phút |
| 4 | Sửa inference logic: sigmoid → softmax + argmax | 15 phút |
| 5 | Retrain trên Kaggle GPU T4 (giữ nguyên hyperparameters) | 2-4 giờ train |
| 6 | Cập nhật `live_soc_alert.py` để hiển thị loại tấn công cụ thể | 1 giờ |
| **Tổng** | | **~4-6 giờ** (phần lớn là train time) |

**Điểm mạnh cụ thể cho dự án:**
- Tận dụng 100% code model hiện có — chỉ thay 3 dòng code (output layer, loss, inference)
- Không thay đổi gì trong pipeline ELK — cùng 14 features, cùng CICFlowMeter
- Có thể chạy ensemble: Model cũ (DDoS specialist) + Model mới (Multi-class generalist) → độ chính xác cao hơn
- Dataset CIC-IDS2017 miễn phí, cùng nguồn Canadian Institute for Cybersecurity như CIC-DDoS2019 đang dùng
- Accuracy kỳ vọng: 99%+ dựa trên benchmark

**Hạn chế cần biết:**
- CIC-IDS2017 đã 9 năm tuổi — các loại tấn công mới hơn (Log4Shell, supply chain) không có trong dataset
- Multi-class sẽ gặp class imbalance nghiêm trọng → cần Borderline SMOTE hoặc class weighting
- Test trong lab (traffic tự tạo) khác với traffic thật — cần kiểm soát false positive cẩn thận
- 14 features hiện tại đủ cho DDoS nhưng có thể chưa tối ưu cho các loại tấn công khác (PortScan cần port diversity, WebAttack cần payload features)

---

## 3. WAZUH SIEM

### Wazuh là gì?
Wazuh là platform bảo mật mã nguồn mở kết hợp SIEM (Security Information and Event Management) và XDR (Extended Detection and Response). Wazuh cài "agent" nhỏ gọn lên từng máy cần giám sát, agent này liên tục thu thập log hệ thống (auth.log, syslog, apache log), theo dõi thay đổi file (File Integrity Monitoring), giám sát process, rồi gửi về Wazuh Manager trung tâm để phân tích và tương quan. Nói đơn giản: nếu CICFlowMeter + AI là "camera an ninh ngoài đường" (giám sát xe cộ qua lại), thì Wazuh là "camera bên trong nhà" (giám sát ai vào phòng nào, mở tủ nào, sửa đổi gì).

### Mức độ phổ biến (2026)
Wazuh là SIEM mã nguồn mở phổ biến nhất hiện nay với 30,000+ GitHub stars. Được sử dụng bởi hàng nghìn tổ chức từ startup đến doanh nghiệp lớn. Wazuh thường được đặt cạnh Splunk (thương mại, giá hàng chục nghìn USD/năm) trong các so sánh SIEM.

### Case study triển khai thật

| Ngành | Quy mô | Kết quả |
|-------|--------|---------|
| **Tài chính** | Hàng nghìn endpoint, nhiều chi nhánh | Đạt compliance PCI-DSS, cải thiện thời gian phản ứng sự cố 20% |
| **Y tế** | Bệnh viện, cần tuân thủ HIPAA | Phát hiện tức thì thay đổi trái phép hồ sơ bệnh nhân qua FIM |
| **Cloud/Startup** | AWS workloads | Tích hợp CloudTrail + GuardDuty, phát hiện API call trái phép |
| **Học thuật (Master's Project)** | SOC giả lập cho sàn chứng khoán London | Kết hợp Wazuh + MISP + TheHive thành SOC hoàn chỉnh |

Nghiên cứu MITRE ATT&CK 2025: Wazuh có khả năng phát hiện hành vi tấn công qua 4 chiến thuật MITRE: Collection, C2, Exfiltration, và Impact. Tuy nhiên, mức độ phát hiện chi tiết khác nhau tùy kỹ thuật tấn công và hệ điều hành.

### Tính thực tế với dự án AI-SOC
**Độ khó cấu hình: 6/10**

| Bước | Công việc | Thời gian |
|------|----------|-----------|
| 1 | Cài Wazuh Manager (Docker hoặc VM riêng) trên SOC Station | 1-2 giờ |
| 2 | Cài Wazuh Agent trên Web Server (Zone 2) | 15 phút |
| 3 | Cài Wazuh Agent trên Kali + Ubuntu User (Zone 1) | 30 phút |
| 4 | Cấu hình FIM (File Integrity Monitoring) cho Web Server | 30 phút |
| 5 | Cấu hình log collection (auth.log, apache access.log) | 30 phút |
| 6 | Kết nối Wazuh output → Elasticsearch hiện có | 1 giờ |
| 7 | Tạo custom correlation rules | 2-4 giờ |
| 8 | Tạo Kibana dashboard hoặc dùng Wazuh dashboard sẵn | 1-2 giờ |
| **Tổng** | | **~7-10 giờ** |

**Điểm mạnh cụ thể cho dự án:**
- Bổ sung "mắt thứ hai" ở tầng endpoint — detection dimension hoàn toàn mới mà network monitoring không thể thay thế
- 1,800+ built-in detection rules sẵn có, mapping với MITRE ATT&CK framework
- File Integrity Monitoring phát hiện web defacement (thay đổi index.html) — rất phù hợp với demo tấn công vào Web Server
- Tích hợp native với Elasticsearch — Wazuh thực sự được thiết kế để dùng chung ES
- Correlation engine: kết hợp AI DDoS alert + Wazuh SSH brute force alert = đánh giá mức độ nghiêm trọng

**Hạn chế cần biết:**
- Tốn RAM đáng kể: Wazuh Manager cần tối thiểu 2GB RAM, mỗi Agent ~50-100MB → máy SOC Station cần đủ tài nguyên
- Với quy mô lab nhỏ (3-4 máy ảo), Wazuh có thể "quá mạnh" — nhiều features sẽ không dùng tới
- Cần thời gian tune rules để tránh alert flood từ các hoạt động bình thường
- Docker Compose ELK hiện tại cần điều chỉnh để Wazuh ghi vào cùng ES cluster

---

## 4. THREAT INTELLIGENCE FEED

### Đây là gì?
Threat Intelligence (Tình báo mối đe dọa) là cơ sở dữ liệu cập nhật liên tục về các IP, domain, hash file đã được cộng đồng bảo mật quốc tế xác nhận là độc hại. Tích hợp Threat Intel vào pipeline nghĩa là mỗi flow mạng đi qua Logstash sẽ được "kiểm tra lý lịch" — IP nguồn có bị report không, có nằm trong danh sách C2 server không, đến từ quốc gia nào. Nói đơn giản: AI hiện tại giống cảnh sát tuần tra nhìn hành vi (đi nhanh = nghi ngờ), Threat Intel giống kiểm tra CMND đối chiếu danh sách truy nã.

### Mức độ phổ biến (2026)
Đây là thành phần TIÊU CHUẨN trong mọi SOC hiện đại. AlienVault OTX (nay thuộc AT&T/LevelBlue) có cộng đồng 100,000+ thành viên ở 140 quốc gia, đóng góp 19 triệu+ threat indicator mỗi ngày. Elastic Stack (ELK) có tích hợp native sẵn với OTX — chỉ cần bật module Filebeat Threat Intel.

### Tính thực tế với dự án AI-SOC
**Độ khó cấu hình: 2/10** (dễ nhất)

| Bước | Công việc | Thời gian |
|------|----------|-----------|
| 1 | Đăng ký API key AbuseIPDB (miễn phí) | 5 phút |
| 2 | Đăng ký AlienVault OTX (miễn phí) | 5 phút |
| 3 | Viết cron job tải blacklist IP → file YAML | 30 phút |
| 4 | Thêm Logstash filter `translate` để tra cứu IP | 30 phút |
| 5 | Thêm GeoIP filter trong Logstash | 15 phút |
| 6 | Tạo Kibana visualization cho threat score + geo map | 1 giờ |
| **Tổng** | | **~2-3 giờ** |

Cách khác (nhanh hơn): Elastic cung cấp sẵn Filebeat module `threatintel` tích hợp OTX → chỉ cần bật module và cấu hình API key.

**Điểm mạnh cụ thể cho dự án:**
- Chi phí bằng 0, cấu hình đơn giản nhất trong 6 cấu trúc
- Enrichment data giúp Kibana dashboard đẹp hơn nhiều: geo map, threat score bar, country breakdown
- Bổ sung "intelligence dimension" — một chiều detection hoàn toàn mới
- Tích hợp thẳng vào Logstash pipeline hiện có, không cần thêm VM hay service mới
- Kết hợp với AI: nếu AI confidence = 0.6 (không chắc chắn) nhưng IP có threat_score = 90/100 → có thể nâng alert lên HIGH

**Hạn chế cần biết:**
- Trong môi trường lab (IP private 192.168.x.x, 10.0.0.x), các IP này KHÔNG CÓ trong bất kỳ blacklist nào → Threat Intel sẽ không có tác dụng thực tế khi demo
- Cần giải pháp: tạo mock blacklist chứa IP Kali (192.168.1.20) để demo, hoặc dùng IP public trong traffic giả lập
- AbuseIPDB giới hạn 1,000 check/ngày ở plan miễn phí → đủ cho lab, không đủ cho production lớn
- Blacklist có độ trễ: IP mới bị exploit có thể chưa vào blacklist → zero-day vẫn lọt

---

## 5. HONEYPOT NETWORK

### Honeypot là gì?
Honeypot là hệ thống giả mạo được cố tình đặt ra để dụ kẻ tấn công. Nó giả lập các dịch vụ mạng (SSH server, web server, database) nhưng không chứa dữ liệu thật. Logic detection cực kỳ đơn giản nhưng mạnh: BẤT KỲ ai kết nối vào honeypot đều là kẻ tấn công hoặc scanner — vì người dùng hợp pháp không có lý do nào để truy cập vào một dịch vụ mà họ không biết tồn tại. Nói đơn giản: đây giống như đặt một cái ví giả trên đường — ai nhặt đều có ý xấu.

### Mức độ phổ biến (2026)
Deception technology đang là xu hướng nổi bật trong cybersecurity. T-Pot (do Deutsche Telekom phát triển) là platform honeypot all-in-one phổ biến nhất, tích hợp 20+ honeypot (Cowrie, Dionaea, Conpot, Honeytrap...) với ELK dashboard sẵn.

### Hiệu quả thực tế (nghiên cứu 2025)
- Tổ chức dùng honeypot giảm 60% thời gian attacker lẩn trốn trong hệ thống (dwell time)
- Một nghiên cứu thực tế: Cowrie honeypot thu được 12,224 SSH connection attempts, 2,008 lần login thành công, tỉ lệ fail:success = 4.6:1 — dữ liệu rất có giá trị
- Real-time threat feed từ honeypot tích hợp SIEM giảm 60% thời gian phản ứng sự cố

### Tính thực tế với dự án AI-SOC
**Độ khó cấu hình: 4/10**

| Bước | Công việc | Thời gian |
|------|----------|-----------|
| 1 | Tạo VM mới trong Zone 2 (DMZ), IP 10.0.0.20 | 30 phút |
| 2 | Cài Cowrie (SSH honeypot) — đơn giản nhất | 30 phút (`pip install cowrie`) |
| 3 | HOẶC cài T-Pot (all-in-one) — Docker-based | 1-2 giờ |
| 4 | Cấu hình pfSense NAT: forward port 22,443,3306 → honeypot | 15 phút |
| 5 | Cấu hình Filebeat đọc Cowrie logs → Logstash → ES | 30 phút |
| 6 | Tạo Kibana dashboard cho honeypot alerts | 1 giờ |
| **Tổng (Cowrie)** | | **~3 giờ** |
| **Tổng (T-Pot)** | | **~4-5 giờ** |

**Điểm mạnh cụ thể cho dự án:**
- Zero false positive — detection tuyệt đối, không cần AI phán xét
- Thu thập dữ liệu tấn công thật (commands, tools, credentials) để enrichment cho AI training
- Demo rất ấn tượng: chạy `ssh root@10.0.0.20` từ Kali → honeypot ghi lại mọi lệnh → Kibana hiển thị real-time
- Mở rộng attack surface giả lập: thay vì chỉ port 80, giờ có thêm SSH, HTTPS, MySQL
- Cowrie ghi lại session replay — có thể xem lại chính xác attacker đã làm gì

**Hạn chế cần biết:**
- Cần thêm 1 VM mới → tăng tải RAM cho VMware (Cowrie nhẹ ~256MB, T-Pot cần 4-8GB RAM)
- Honeypot chỉ phát hiện attacker "đi lạc" vào bẫy — attacker nhắm đúng Web Server thật thì honeypot không giúp được
- Attacker có kinh nghiệm có thể nhận ra honeypot (Cowrie có một số fingerprint đã biết)
- Trong lab, cần "kịch bản tấn công" mới để attacker scan và tìm thấy honeypot (không chỉ hping3 DDoS)

---

## 6. ZEEK NTA (NETWORK TRAFFIC ANALYSIS)

### Zeek là gì?
Zeek (tên cũ: Bro) là framework phân tích lưu lượng mạng mã nguồn mở được phát triển từ 1995 tại UC Berkeley. Khác với CICFlowMeter (chỉ xuất thống kê flow), Zeek phân tích CHI TIẾT từng protocol: mọi HTTP request đi qua mạng, mọi DNS query, mọi TLS handshake đều được ghi lại dưới dạng log có cấu trúc. Nói đơn giản: CICFlowMeter giống đếm xe qua trạm (bao nhiêu xe, tốc độ trung bình, kích thước xe), Zeek giống đọc biển số, kiểm tra hàng hóa, và ghi lại lộ trình của từng xe.

### Mức độ phổ biến (2026)
Zeek là "tiêu chuẩn vàng" (de-facto standard) cho network monitoring trong cộng đồng bảo mật. Corelight (công ty thương mại đứng sau Zeek) phục vụ Fortune 500. Zeek được dùng ở CERN, các cơ quan chính phủ Mỹ, và hầu hết SOC enterprise. Gần đây, Zeek mở rộng sang Kubernetes monitoring (2025).

### So sánh trực tiếp: Zeek vs CICFlowMeter (đang dùng)

Nghiên cứu so sánh feature extraction tools (2025):

| Tiêu chí | CICFlowMeter | Zeek |
|----------|-------------|------|
| **Output** | 80+ flow statistics | Hàng trăm protocol fields (conn, dns, http, ssl, files...) |
| **Tốc độ xử lý** | Nhanh hơn (40k flows trong 29 giây) | Chậm hơn (cùng data: 2 phút 50 giây) |
| **Phù hợp cho** | ML/AI input (số liệu thống kê) | SOC analysis (chi tiết protocol, session replay) |
| **DNS analysis** | Không có | Chi tiết: query, response, TTL, type |
| **HTTP analysis** | Không có | Chi tiết: URI, user-agent, status code, referrer |
| **TLS analysis** | Không có | JA3/JA3S fingerprint, certificate info |
| **File extraction** | Không có | Trích xuất file truyền qua mạng |
| **Real-time** | Tốt | Tốt cho offline pcap, nặng hơn cho live |

Kết luận: CICFlowMeter và Zeek BỔ SUNG cho nhau, không thay thế. CICFlowMeter tối ưu cho AI input, Zeek tối ưu cho protocol intelligence.

### Tính thực tế với dự án AI-SOC
**Độ khó cấu hình: 7/10** (cao nhất)

| Bước | Công việc | Thời gian |
|------|----------|-----------|
| 1 | Cài Zeek trên Ubuntu SOC | 1 giờ (compile from source hoặc package) |
| 2 | Cấu hình Zeek lắng nghe trên ens34 (SPAN) | 30 phút |
| 3 | Viết Zeek scripts tùy chỉnh (DNS entropy, beaconing) | 2-4 giờ |
| 4 | Cấu hình Filebeat đọc Zeek logs (conn.log, dns.log, http.log...) | 1 giờ |
| 5 | Viết Logstash pipeline mới cho Zeek format | 1-2 giờ |
| 6 | Tạo Kibana dashboard cho protocol analysis | 2-3 giờ |
| 7 | Tích hợp Zeek features vào AI model (tùy chọn nâng cao) | 4-8 giờ |
| **Tổng (cơ bản)** | | **~8-12 giờ** |
| **Tổng (nâng cao + AI)** | | **~16-20 giờ** |

**Điểm mạnh cụ thể cho dự án:**
- Phát hiện DNS tunneling, C2 beaconing — loại tấn công "ẩn" mà cả CICFlowMeter và Suricata đều khó bắt
- JA3 TLS fingerprint: nhận dạng malware qua cách nó thực hiện TLS handshake
- Log chi tiết từng HTTP request: phát hiện web attack, data exfiltration
- Trích xuất file từ network: phát hiện malware download
- Kết hợp với AI: thêm features mới (DNS entropy, HTTP anomaly score) → model chính xác hơn

**Hạn chế cần biết:**
- Nặng nhất về tài nguyên: Zeek + CICFlowMeter + Suricata chạy song song trên cùng ens34 có thể quá tải máy SOC
- Zeek scripts sử dụng ngôn ngữ riêng (Zeek scripting language) → learning curve cao
- Tốc độ xử lý live traffic chậm hơn CICFlowMeter ~6 lần → có thể gây trễ ở tải cao
- Trong lab với traffic đơn giản (HTTP port 80, DDoS), Zeek sẽ không phát huy được nhiều (vì chưa có DNS/TLS/SMB traffic phức tạp)
- Cần mở rộng kịch bản tấn công (DNS tunneling, HTTPS C2) mới thấy giá trị thực sự của Zeek

---

## BẢNG TỔNG HỢP

| # | Cấu trúc | Độ khó | Thời gian | RAM cần thêm | Phổ biến 2026 | Hiệu quả Detection | Phù hợp dự án |
|---|----------|--------|-----------|-------------|--------------|--------------------|----|
| 1 | Suricata IDS | 5/10 | 3-4 giờ | ~500MB | Rất cao | Cao (signature-based) | Rất phù hợp |
| 2 | Multi-class AI | 3/10 | 4-6 giờ | 0 (dùng GPU Kaggle) | Rất cao (academic) | Rất cao (99%+ benchmark) | Phù hợp nhất |
| 3 | Wazuh SIEM | 6/10 | 7-10 giờ | 2-4GB | Rất cao | Cao (endpoint + correlation) | Phù hợp |
| 4 | Threat Intel | 2/10 | 2-3 giờ | 0 | Tiêu chuẩn | Trung bình (hạn chế trong lab) | Phù hợp (cần mock data) |
| 5 | Honeypot | 4/10 | 3-5 giờ | 256MB-4GB | Đang tăng | Cao (zero false positive) | Phù hợp |
| 6 | Zeek NTA | 7/10 | 8-20 giờ | 1-2GB | Tiêu chuẩn enterprise | Rất cao (protocol-level) | Hơi nặng cho lab |

### Xếp hạng theo tỉ lệ Hiệu quả / Công sức

1. **Multi-class AI** — Hiệu quả cực cao, công sức thấp, tận dụng 100% code hiện có
2. **Threat Intelligence** — Công sức thấp nhất, enrichment có giá trị, nhưng hạn chế trong lab
3. **Honeypot** — Công sức vừa phải, zero false positive, demo ấn tượng
4. **Suricata IDS** — Công sức vừa phải, bao phủ attack vector mới hoàn toàn
5. **Wazuh SIEM** — Công sức cao, nhưng mở rộng detection dimension quan trọng (endpoint)
6. **Zeek NTA** — Công sức cao nhất, hiệu quả nhất khi có traffic phức tạp, hơi overkill cho lab đơn giản

---

## ĐỐI CHIẾU VỚI CÁC DỰ ÁN THẬT

### Dự án 1: SOC Lab cho Tổ chức Tài chính (Master's Project 2025)
**Nguồn:** Medium — Building an Effective SOC with Open-Source SIEM Tools  
**Stack:** Wazuh + MISP (Threat Intel) + TheHive (Case Management) + Cortex (Analysis)  
**So sánh với dự án AI-SOC:**

| Thành phần | Dự án tài chính | Dự án AI-SOC hiện tại | Sau khi thêm 6 cấu trúc |
|-----------|----------------|----------------------|------------------------|
| Network IDS | Không có | Không có | Suricata |
| AI Detection | Không có | CNN-BiLSTM-Transformer (DDoS) | Multi-class AI |
| SIEM | Wazuh | Không có | Wazuh |
| Threat Intel | MISP | Không có | AbuseIPDB + OTX |
| NTA | Không có | CICFlowMeter | CICFlowMeter + Zeek |
| Honeypot | Không có | Không có | Cowrie/T-Pot |

→ Dự án AI-SOC có ưu thế lớn nhờ **AI detection** — thành phần mà hầu hết SOC lab khác thiếu.

### Dự án 2: Suricata + Splunk SOC (2026)
**Nguồn:** Medium — From Alerts to Evidence: Deploying Suricata Network IDS + Splunk  
**Stack:** Suricata IDS + Splunk SIEM  
**So sánh:** Dự án này dùng Splunk (thương mại, hàng chục nghìn USD/năm), trong khi AI-SOC dùng ELK Stack (miễn phí) + AI model tự train. AI-SOC có lợi thế về chi phí và khả năng phát hiện anomaly.

### Dự án 3: Azure Cloud SOC với Honeypot (2025)
**Nguồn:** ArXiv — A Practical Honeypot-Based Threat Intelligence Framework  
**Stack:** Cowrie Honeypot + Azure NSG + Logic Apps  
**So sánh:** Dự án cloud-based dùng honeypot để feed threat intelligence vào firewall tự động. AI-SOC có thể học hỏi cách dùng honeypot data để enrichment AI model — honeypot cung cấp labeled data (100% malicious) cho retraining.

### Dự án 4: IoT IDS với CNN-BiLSTM-Transformer (2025)
**Nguồn:** MDPI/PMC — Research on Intrusion Detection Method Based on Transformer and CNN-BiLSTM  
**Stack:** CNN-BiLSTM-Transformer (gần trùng khớp dự án AI-SOC!) + CIC-IDS2017  
**So sánh:** Kiến trúc model gần như giống dự án AI-SOC, đạt 99.80% accuracy trên multi-class. Đây là bằng chứng trực tiếp rằng việc mở rộng model sang multi-class rất khả thi.

---

## KẾT LUẬN VÀ KHUYẾN NGHỊ

### Nếu chỉ chọn 1 cấu trúc để thêm:
→ **Multi-class AI Model** — ít công sức nhất, tận dụng tối đa code hiện có, cơ sở khoa học vững chắc (99.80% accuracy benchmark), và nâng giá trị detection từ "1 loại tấn công" lên "7+ loại tấn công".

### Nếu chọn 3 cấu trúc (khuyến nghị cho bản V4.0):
→ **Multi-class AI** + **Suricata IDS** + **Honeypot**
- Multi-class AI: mở rộng anomaly detection
- Suricata: bổ sung signature-based detection (hai phương pháp bổ trợ nhau)
- Honeypot: zero false positive + thu thập dữ liệu train AI + demo ấn tượng

### Nếu triển khai đầy đủ cả 6 (bản V5.0 — SOC hoàn chỉnh):
→ Cần máy SOC Station mạnh hơn (16GB+ RAM, 4+ CPU cores) và mở rộng kịch bản tấn công đa dạng (không chỉ DDoS). Đây sẽ là một SOC lab ngang tầm enterprise nhưng với chi phí $0 (toàn bộ mã nguồn mở).

---

## NGUỒN THAM KHẢO

- Suricata IDS: https://suricata.io | Bản ổn định 8.0.3 (01/2026)
- Wazuh SIEM: https://wazuh.com | 30,000+ GitHub stars
- Zeek NTA: https://zeek.org | De-facto standard cho network monitoring
- AlienVault OTX: https://otx.alienvault.com | 100,000+ thành viên
- T-Pot Honeypot: https://github.com/telekom-security/tpotce | Deutsche Telekom
- CIC-IDS2017: https://www.unb.ca/cic/datasets/ids-2017.html | Canadian Institute for Cybersecurity
- CNN-BiLSTM-Transformer IDS (2025): https://pmc.ncbi.nlm.nih.gov/articles/PMC12074129/
- Wazuh MITRE ATT&CK evaluation (2025): https://www.sciencedirect.com/science/article/abs/pii/S0167404825003918
- Zeek vs CICFlowMeter comparison (2025): https://arxiv.org/pdf/2501.13004

---

*Tài liệu đánh giá dựa trên nghiên cứu học thuật, case study triển khai thực tế, và benchmark công nghiệp 2025-2026.*
