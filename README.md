# AI-SOC Integration - Hệ thống phát hiện tấn công DDoS bằng AI

> Đồ án tích hợp AI vào Security Operations Center (SOC) để phát hiện và cảnh báo tấn công DDoS theo thời gian thực.

---

## Tổng quan dự án

Dự án xây dựng hệ thống SOC tích hợp AI với khả năng:
- Phát hiện tấn công DDoS bằng mô hình hybrid (CNN + LSTM + Attention)
- Cảnh báo real-time qua ELK Stack (Elasticsearch, Logstash, Kibana)
- Mô phỏng môi trường mạng thực tế trên VMware

## Kiến trúc hệ thống

```
┌─────────────┐     ┌──────────────┐     ┌─────────────────┐
│ Kali Linux  │────▶│  pfSense     │────▶│  Ubuntu Server  │
│ (Attacker)  │     │  (Firewall)  │     │  (Target)       │
└─────────────┘     └──────────────┘     └────────┬────────┘
                                                   │
                                          ┌────────▼────────┐
                                          │  Ubuntu SOC     │
                                          │  Station        │
                                          │  ┌────────────┐ │
                                          │  │ ELK Stack  │ │
                                          │  │ AI Model   │ │
                                          │  └────────────┘ │
                                          └─────────────────┘
```

## Cấu trúc Repository

```
AI-SOC-Integration/
│
├── README.md                    # File này
├── .gitignore                   # Danh sách file không track
│
├── docs/                        # Tài liệu dự án
│   ├── TaiLieu_KyThuat_NoiBo_AI_SOC_V3.docx
│   ├── TaiLieuTraCuu.pdf
│   ├── Tailieu_MD.txt
│   ├── GoiY_CauTruc_AnNinhMang.md
│   └── DanhGia_ThucTe_6CauTruc.md
│
├── images/                      # Hình ảnh minh họa
│   └── Anh_AI_TrucQuan.png
│
├── model/                       # Mô hình AI và code huấn luyện
│   ├── ddos_hybrid_v2.py        # Code huấn luyện model hybrid
│   ├── detect_ddos.py           # Script phát hiện DDoS
│   ├── live_soc_alert.py        # Cảnh báo real-time
│   ├── pump_traffic.py          # Tạo traffic giả lập
│   ├── model_hybrid_v2_best.pth # Model đã huấn luyện
│   └── scaler_hybrid_v2.pkl     # Scaler cho tiền xử lý
│
├── data/                        # Dữ liệu (mẫu nhỏ)
│   └── sample_traffic.csv       # Mẫu dữ liệu demo (< 1MB)
│
├── config/                      # Cấu hình hệ thống
│   ├── docker-compose.yml       # Docker cho ELK Stack
│   └── logstash.conf            # Pipeline Logstash
│
├── lab/                         # Cấu hình lab VMware (chỉ config)
│   ├── README.md                # Hướng dẫn dựng lab
│   ├── Kali_Attacker.vmx
│   ├── pfSense_Firewall.vmx
│   ├── Ubuntu_sever.vmx
│   └── Ubuntu_SOC_Station.vmx
│
└── logs/                        # Log phân tích (mẫu)
    └── clean_log_sample.md      # Trích đoạn log demo
```

## Yêu cầu hệ thống

### Phần mềm
- Python 3.8+
- Docker & Docker Compose
- VMware Workstation Pro (cho lab)

### Thư viện Python
```bash
pip install torch pandas scikit-learn elasticsearch
```

### Phần cứng (cho lab đầy đủ)
- RAM: >= 16GB
- CPU: >= 4 cores
- Disk: >= 100GB

## Hướng dẫn cài đặt

### 1. Clone repository
```bash
git clone https://github.com/YOUR_USERNAME/AI-SOC-Integration.git
cd AI-SOC-Integration
```

### 2. Khởi chạy ELK Stack
```bash
cd config
docker-compose up -d
```

### 3. Chạy model phát hiện DDoS
```bash
cd model
python live_soc_alert.py
```

### 4. Dựng lab VMware
Xem hướng dẫn chi tiết tại [lab/README.md](lab/README.md)

## Mô hình AI

| Thông số | Giá trị |
|----------|---------|
| Kiến trúc | CNN + BiLSTM + Attention |
| Input | Network traffic features |
| Output | Normal / DDoS Attack |
| Framework | PyTorch |

## Kết quả

*(Thêm kết quả accuracy, confusion matrix, screenshot Kibana dashboard ở đây)*

## Tác giả

- **Tên**: *MrB_Himono*
- **Email**: *himono792@gmail.com*
- **Trường**: *Học Viện Công Nghệ Bưu Chính Viễn Thông*

## License

Dự án này được phân phối dưới giấy phép MIT. Xem file [LICENSE](LICENSE) để biết thêm chi tiết.
