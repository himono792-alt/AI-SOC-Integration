import time
import math
import torch
import torch.nn as nn
import joblib
import pandas as pd
import numpy as np
from elasticsearch import Elasticsearch, helpers

# ==============================================================================
# PHẦN 1: BẢN THIẾT KẾ NÃO BỘ AI (BÊ NGUYÊN TỪ FILE GỐC ĐỂ ĐẢM BẢO TOÀN VẸN)
# ==============================================================================
class PositionalEncoding(nn.Module):
    def __init__(self, d, max_len=512):
        super().__init__()
        pe  = torch.zeros(max_len, d)
        pos = torch.arange(0, max_len).unsqueeze(1).float()
        div = torch.exp(torch.arange(0, d, 2).float() * (-math.log(10000.0) / d))
        pe[:, 0::2] = torch.sin(pos * div)
        pe[:, 1::2] = torch.cos(pos * div)[:, :d//2]
        self.register_buffer('pe', pe)

    def forward(self, x):
        return x + self.pe[:x.size(1)]

class HybridDDoSDetector(nn.Module):
    def __init__(self, F, S, hidden=64, heads=4, t_layers=2, dropout=0.3):
        super().__init__()
        # Block 1: CNN với Residual
        self.cnn_proj = nn.Conv1d(F, hidden, kernel_size=1)
        self.cnn = nn.Sequential(
            nn.Conv1d(F, hidden, kernel_size=3, padding=1),
            nn.BatchNorm1d(hidden),
            nn.GELU(),
            nn.Dropout(dropout * 0.5),
            nn.Conv1d(hidden, hidden, kernel_size=3, padding=1),
            nn.BatchNorm1d(hidden),
            nn.GELU(),
        )
        self.cnn_drop = nn.Dropout(dropout * 0.5)

        # Block 2: BiLSTM
        self.bilstm = nn.LSTM(
            input_size=hidden, hidden_size=hidden // 2,
            num_layers=2, batch_first=True, bidirectional=True, dropout=dropout
        )
        self.lstm_norm = nn.LayerNorm(hidden)
        self.lstm_drop = nn.Dropout(dropout)

        # Block 3: Transformer
        self.pos_enc = PositionalEncoding(hidden, max_len=S + 10)
        enc_layer = nn.TransformerEncoderLayer(
            d_model=hidden, nhead=heads, dim_feedforward=hidden * 4,
            dropout=dropout, batch_first=True, activation='gelu', norm_first=True
        )
        self.transformer = nn.TransformerEncoder(enc_layer, t_layers)

        # Block 4: Aggregation + Head
        self.pre_head_norm = nn.LayerNorm(hidden * 2)
        self.head = nn.Sequential(
            nn.Linear(hidden * 2, hidden), nn.GELU(), nn.Dropout(dropout),
            nn.Linear(hidden, hidden // 2), nn.GELU(), nn.Dropout(dropout * 0.5),
            nn.Linear(hidden // 2, 1)
        )

    def forward(self, x):
        xT = x.transpose(1, 2)
        h  = self.cnn(xT) + self.cnn_proj(xT)
        h  = self.cnn_drop(h).transpose(1, 2)
        h, _ = self.bilstm(h)
        h     = self.lstm_drop(self.lstm_norm(h))
        h = self.pos_enc(h)
        h = self.transformer(h)
        h_agg = torch.cat([h.mean(dim=1), h.max(dim=1).values], dim=-1)
        h_agg = self.pre_head_norm(h_agg)
        return self.head(h_agg)


# ==============================================================================
# PHẦN 2: THỰC THI QUÉT MÃ ĐỘC TỪ ELASTICSEARCH
# ==============================================================================
print("🚀 KHỞI ĐỘNG HỆ THỐNG SOC AI (CNN-BiLSTM-Transformer) 🚀")
start_total_time = time.time()

print("\n[1/5] Đang hút dữ liệu từ Elasticsearch (Sắp xếp theo thời gian)...")
es = Elasticsearch(["http://localhost:9200"])
es_features = [
    "dst_port", "flow_duration", "tot_fwd_pkts", "tot_bwd_pkts", "flow_byts_s", 
    "flow_pkts_s", "fwd_iat_mean", "pkt_len_mean", "syn_flag_cnt", "ack_flag_cnt", 
    "init_fwd_win_byts", "active_mean", "idle_mean", "bwd_pkt_len_std"
]
log_indices = [0, 1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13]

query = {"_source": es_features, "query": {"match_all": {}}, "sort": [{"@timestamp": {"order": "asc"}}]}
scan_result = helpers.scan(client=es, query=query, index="raw-network-logs", scroll="3m")
df = pd.DataFrame([hit['_source'] for hit in scan_result])
df = df[es_features].fillna(0.0).astype(np.float32)
print(f"✔️ Đã lấy {df.shape[0]:,} luồng mạng.")

print("\n[2/5] Đang xử lý Log Transform và Scaler...")
X_raw = df.values.astype(np.float32)
X_raw[:, log_indices] = np.log1p(np.abs(X_raw[:, log_indices]))
scaler = joblib.load('scaler_hybrid_v2.pkl')
X_scaled = scaler.transform(X_raw)

print("\n[3/5] Đang gom luồng mạng thành Time Windows (SEQ=16) cho BiLSTM...")
SEQ = 16
def make_windows_inference(data, s):
    n, f = data.shape
    if n < s: return np.empty((0, s, f), np.float32)
    return np.lib.stride_tricks.as_strided(
        data, shape=(n - s + 1, s, f), strides=(data.strides[0], data.strides[0], data.strides[1])
    ).copy().astype(np.float32)

X_tensor = torch.tensor(make_windows_inference(X_scaled, SEQ), dtype=torch.float32)
print(f"✔️ Kích thước ma trận Tensor đầu vào: {X_tensor.shape}")

print("\n[4/5] Đang nạp Model HybridDDoSDetector và tiến hành quét...")
model = HybridDDoSDetector(F=14, S=SEQ, hidden=64, heads=4, t_layers=2, dropout=0.3)
model.load_state_dict(torch.load('model_hybrid_v2_best.pth', map_location=torch.device('cpu')))
model.eval()

THRESHOLD = 0.50
all_predictions = []
scan_start_time = time.time()
with torch.no_grad():
    for i in range(0, len(X_tensor), 5000):
        logits = model(X_tensor[i:i+5000])
        probs = torch.sigmoid(logits).squeeze()
        if probs.dim() == 0: probs = probs.unsqueeze(0)
        all_predictions.extend((probs > THRESHOLD).int().numpy())

scan_end_time = time.time()
print(f"✔️ Quét hoàn tất trong {scan_end_time - scan_start_time:.2f} giây!")

print("\n[5/5] Tổng hợp kết quả an ninh mạng...")
all_predictions = np.array(all_predictions)
total_windows = len(all_predictions)

print("\n==================================================")
print("🛡️  BÁO CÁO KẾT QUẢ TỪ TRUNG TÂM SOC AI  🛡️")
print("==================================================")
print(f"Tốc độ phân tích : {int(total_windows / (scan_end_time - scan_start_time)):,} windows / giây")
print(f"Số lượng cửa sổ  : {total_windows:,} (Mỗi cửa sổ = 16 luồng)")
print("--------------------------------------------------")
print(f"🟢 Chuỗi An toàn (Normal) : {np.sum(all_predictions == 0):,}")
print(f"🔴 Chuỗi Tấn công (DDoS)  : {np.sum(all_predictions == 1):,}")
print("==================================================")
print(f"⏱️ Tổng thời gian: {time.time() - start_total_time:.2f} giây.")
