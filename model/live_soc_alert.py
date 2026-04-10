import time
import math
import torch
import torch.nn as nn
import joblib
import pandas as pd
import numpy as np
from elasticsearch import Elasticsearch
import warnings
warnings.filterwarnings('ignore')

# ==============================================================================
# BẢN THIẾT KẾ NÃO BỘ AI (ĐÃ ĐƯỢC ĐỒNG BỘ VỚI PHIÊN BẢN V5 ZERO-DAY)
# ==============================================================================
class PositionalEncoding(nn.Module):
    def __init__(self, d, max_len=512):
        super().__init__()
        pe  = torch.zeros(max_len, d)
        pos = torch.arange(max_len).unsqueeze(1).float()
        div = torch.exp(torch.arange(0,d,2).float() * (-math.log(10000.)/d))
        pe[:, 0::2] = torch.sin(pos * div)
        n_cos = pe[:, 1::2].shape[1]
        pe[:, 1::2] = torch.cos(pos * div)[:, :n_cos]
        self.register_buffer("pe", pe)

    def forward(self, x): return x + self.pe[:x.size(1)]

class HybridZeroDayDetectorV3(nn.Module):
    def __init__(self, F, S, hidden=64, heads=4, t_layers=2, dropout=0.3):
        super().__init__()
        self.F, self.S = F, S
        self.cnn_proj = nn.Conv1d(F, hidden, 1)
        self.cnn = nn.Sequential(
            nn.Conv1d(F, hidden, 3, padding=1), nn.BatchNorm1d(hidden), nn.GELU(),
            nn.Dropout(dropout*0.5),
            nn.Conv1d(hidden, hidden, 3, padding=1), nn.BatchNorm1d(hidden), nn.GELU()
        )
        self.cnn_drop = nn.Dropout(dropout*0.5)
        self.bilstm = nn.LSTM(hidden, hidden//2, num_layers=2, batch_first=True, bidirectional=True, dropout=dropout)
        self.lstm_norm = nn.LayerNorm(hidden)
        self.lstm_drop = nn.Dropout(dropout)
        
        self.pos_enc = PositionalEncoding(hidden, max_len=S+10)
        enc_layer = nn.TransformerEncoderLayer(d_model=hidden, nhead=heads, dim_feedforward=hidden*4, dropout=dropout, batch_first=True, activation="gelu")
        self.transformer = nn.TransformerEncoder(enc_layer, t_layers)
        self.pre_head_norm = nn.LayerNorm(hidden*2)
        
        self.head = nn.Sequential(
            nn.Linear(hidden*2, hidden), nn.GELU(), nn.Dropout(dropout),
            nn.Linear(hidden, hidden//2), nn.GELU(), nn.Dropout(dropout*0.5),
            nn.Linear(hidden//2, 1)
        )
        
        # Khối Decoder phát hiện Zero-Day (Chính là phần gây ra lỗi thiếu key lúc trước)
        self.decoder = nn.Sequential(
            nn.Linear(hidden*2, hidden*4), nn.LayerNorm(hidden*4), nn.GELU(), nn.Dropout(dropout*0.5),
            nn.Linear(hidden*4, hidden*8), nn.LayerNorm(hidden*8), nn.GELU(), nn.Dropout(dropout*0.5),
            nn.Linear(hidden*8, F*S)
        )

    def encode(self, x):
        xT = x.transpose(1,2)
        h  = self.cnn(xT) + self.cnn_proj(xT)
        h  = self.cnn_drop(h).transpose(1,2)
        h, _ = self.bilstm(h)
        h  = self.lstm_drop(self.lstm_norm(h))
        h  = self.transformer(self.pos_enc(h))
        z  = torch.cat([h.mean(1), h.max(1).values], -1)
        return self.pre_head_norm(z)

    def forward(self, x):
        z = self.encode(x)
        # Trả về 2 giá trị: Phân loại (Known Attack) và Tái tạo (Zero-Day Anomaly)
        return self.head(z), self.decoder(z).view(-1, self.S, self.F)

# ==============================================================================
# KHỞI TẠO MÔI TRƯỜNG VÀ KẾT NỐI
# ==============================================================================
print("🚀 ĐANG KHỞI ĐỘNG HỆ THỐNG GIÁM SÁT THỜI GIAN THỰC (LIVE SOC AI V5.0) 🚀")
es = Elasticsearch(["http://localhost:9200"])

while True:
    if not es.indices.exists(index="raw-network-logs"):
        print("🔍 Đang chờ dữ liệu mạng từ RADAR... (Nhà kho chưa được tạo)")
        time.sleep(5)
    else:
        print("✔️ Đã kết nối thành công với nhà kho Elasticsearch!")
        break

scaler = joblib.load('scaler_hybrid_v2.pkl')

# Khởi tạo mô hình đúng class V5 mới
model = HybridZeroDayDetectorV3(F=14, S=16, hidden=64, heads=4, t_layers=2, dropout=0.3)

# CHÚ Ý: Load đúng file model mà bạn đã tải lên
model.load_state_dict(torch.load('model_hybrid_v2_best.pth', map_location=torch.device('cpu')))
model.eval()

es_features = [
    "dst_port", "flow_duration", "tot_fwd_pkts", "tot_bwd_pkts", "flow_byts_s", 
    "flow_pkts_s", "fwd_iat_mean", "pkt_len_mean", "syn_flag_cnt", "ack_flag_cnt", 
    "init_fwd_win_byts", "active_mean", "idle_mean", "bwd_pkt_len_std"
]
log_indices = [0, 1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13]

THRESHOLD_PROB = 0.50
THRESHOLD_RE = 0.50 # Ngưỡng lỗi tái tạo (Reconstruction Error) để bắt Zero-Day

print("✔️ AI V5.0 Zero-Day đã nạp xong! Đang giám sát luồng mạng (Cập nhật mỗi 2 giây)...")
print("-" * 75)

# ==============================================================================
# VÒNG LẶP VÔ HẠN: LIÊN TỤC HÚT VÀ QUÉT DỮ LIỆU
# ==============================================================================
try:
    while True:
        # 1. Lấy 16 gói tin mới nhất từ kho
        query = {
            "_source": es_features,
            "query": {"match_all": {}},
            "sort": [{"@timestamp": {"order": "desc"}}],
            "size": 16
        }
        res = es.search(index="raw-network-logs", body=query)
        hits = res['hits']['hits']
        
        if len(hits) == 16:
            # 2. Xử lý dữ liệu
            df = pd.DataFrame([hit['_source'] for hit in hits]).iloc[::-1]
            X_raw = df[es_features].fillna(0.0).values.astype(np.float32)
            X_raw[:, log_indices] = np.log1p(np.abs(X_raw[:, log_indices]))
            X_scaled = scaler.transform(X_raw)
            
            # 3. Đưa vào Tensor [1, 16, 14]
            X_tensor = torch.tensor(X_scaled, dtype=torch.float32).unsqueeze(0)
            
            # 4. Suy luận AI V5 (Nhận 2 giá trị trả về)
            with torch.no_grad():
                logit, x_hat = model(X_tensor)
                prob = torch.sigmoid(logit).item()
                # Tính toán lỗi bất thường (MSE) cho khối Zero-Day
                re_error = torch.nn.functional.mse_loss(x_hat, X_tensor).item()
            
            # 5. Cảnh báo trực quan Hybrid
            current_time = time.strftime("%H:%M:%S")
            if prob > THRESHOLD_PROB or re_error > THRESHOLD_RE:
                alert_type = "KNOWN ATTACK" if prob > THRESHOLD_PROB else "ZERO-DAY ANOMALY"
                print(f"[{current_time}] 🚨 PHÁT HIỆN TẤN CÔNG ({alert_type})! | Tỷ lệ: {prob*100:.1f}% | Lỗi RE: {re_error:.3f}")
            else:
                print(f"[{current_time}] 🟢 Mạng an toàn. | Tỷ lệ: {prob*100:.1f}% | Lỗi RE: {re_error:.3f}")
        else:
            print("Đang đợi thu thập đủ 16 luồng mạng để AI bắt đầu phân tích...")

        time.sleep(2)

except KeyboardInterrupt:
    print("\n🛑 Đã tắt hệ thống giám sát Live SOC AI.")
