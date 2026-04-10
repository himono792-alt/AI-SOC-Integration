# ═══════════════════════════════════════════════════════════════════════════
# DDoS DETECTION v5.0 SOC-OPTIMIZED — Zero-Day Isolation & Mem-Efficient
# FEATURES: 
# 1. On-the-fly SlidingWindowDataset (Loại bỏ triệt để lỗi OOM).
# 2. Strict Zero-Day holdout (Tách hoàn toàn Web/Bot/Infil khỏi tập Train).
# 3. Minority Class Bootstrapping (Oversample tấn công hiếm như SSH/SQL).
# ═══════════════════════════════════════════════════════════════════════════
import os, glob, pickle, gc, math, warnings, json, shutil
warnings.filterwarnings("ignore")

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.cuda.amp import GradScaler, autocast
import pandas as pd
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
from collections import Counter
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import RobustScaler
from sklearn.metrics import (classification_report, confusion_matrix,
                             roc_auc_score, f1_score, precision_score,
                             recall_score, precision_recall_curve, roc_curve,
                             average_precision_score)
from torch.utils.data import DataLoader, Dataset, WeightedRandomSampler

# ─────────────────────────────────────────────────────────────────────────
# 1. MÔI TRƯỜNG & PATHS
# ─────────────────────────────────────────────────────────────────────────
if "KAGGLE_KERNEL_RUN_TYPE" in os.environ or "KAGGLE_URL_BASE" in os.environ:
    ENV, DATA_DIR, WORK_DIR = "kaggle", "/kaggle/input", "/kaggle/working"
else:
    try:
        import google.colab
        ENV = "colab"
        from google.colab import drive; drive.mount("/content/drive")
        DATA_DIR = "/content/drive/MyDrive/CIC-IDS2017"
        WORK_DIR = "/content/drive/MyDrive/DDoS_v5_soc"
        os.makedirs(WORK_DIR, exist_ok=True)
    except ImportError:
        ENV = "local"
        DATA_DIR, WORK_DIR = "./data", "./working"
        os.makedirs(WORK_DIR, exist_ok=True)

print(f"🌍 ENV: {ENV.upper()}")
CKPT_PATH   = f"{WORK_DIR}/ckpt_v5_soc.pth"
MODEL_BEST  = f"{WORK_DIR}/model_v5_soc_best.pth"
SCALER_PATH = f"{WORK_DIR}/scaler_v5_soc.pkl"
THR_PATH    = f"{WORK_DIR}/thresholds_v5_soc.pkl"
RESULT_DIR  = WORK_DIR
EXPORT_DIR  = f"{WORK_DIR}/export"
os.makedirs(EXPORT_DIR, exist_ok=True)

# ─────────────────────────────────────────────────────────────────────────
# 2. HYPERPARAMETERS
# ─────────────────────────────────────────────────────────────────────────
SEQ          = 16
HIDDEN       = 64
NHEAD        = 4
T_LAYERS     = 2
DROPOUT      = 0.3
TOTAL_EPOCHS = 80
LR           = 2e-4
PATIENCE     = 12
USE_AMP      = True
FOCAL_ALPHA  = 0.80
FOCAL_GAMMA  = 2.5
LABEL_SMOOTH = 0.05
LAMBDA_REC   = 0.20
WINDOW_STRIDE= 4    # Giảm kích thước số chuỗi trùng lặp xuống 4 lần -> Tự động Tăng tốc 400%
TARGET_FPR   = 0.01
RE_PERCENTILE= 99.9
RE_MAD_SIGMA = 4
MODEL_VERSION = "v5.0-soc-zeroday"

FEATS_RAW = ["Destination Port","Flow Duration","Total Fwd Packets",
             "Total Backward Packets","Flow Bytes/s","Flow Packets/s",
             "Fwd IAT Mean","Packet Length Mean","SYN Flag Count",
             "ACK Flag Count","Init_Win_bytes_forward","Active Mean",
             "Idle Mean","Bwd Packet Length Std"]
LOG_FEATS = ["Destination Port","Flow Duration","Total Fwd Packets",
             "Total Backward Packets","Flow Bytes/s","Flow Packets/s",
             "Fwd IAT Mean","Packet Length Mean","Init_Win_bytes_forward",
             "Active Mean","Idle Mean","Bwd Packet Length Std"]

DEVICE = "cuda" if torch.cuda.is_available() else "cpu"
N_GPUS = torch.cuda.device_count()
print(f"Device: {DEVICE} ({N_GPUS} GPUs)")

if N_GPUS >= 2:
    BATCH = 2048; ACCUM_STEPS = 1; NUM_WORKERS = 2
elif N_GPUS == 1:
    vram = torch.cuda.get_device_properties(0).total_memory / 1e9
    BATCH = 2048 if vram >= 14 else 1024
    ACCUM_STEPS = 1; NUM_WORKERS = 2
else:
    BATCH = 512; ACCUM_STEPS = 2; NUM_WORKERS = 2

# ─────────────────────────────────────────────────────────────────────────
# 3. ĐỌC DỮ LIỆU
# ─────────────────────────────────────────────────────────────────────────
import pyarrow.parquet as pq

all_files = glob.glob(f"{DATA_DIR}/**/*.parquet", recursive=True) + \
            glob.glob(f"{DATA_DIR}/**/*.csv", recursive=True)
if not all_files: raise FileNotFoundError(f"Không tìm thấy data tại {DATA_DIR}")

_first = all_files[0]
_s_cols = pq.read_schema(_first).names if _first.endswith(".parquet") else pd.read_csv(_first, nrows=0).columns
LABEL_COL = next((c for c in ["Label","label","Attack","Class","class"] if c in [x.strip() for x in _s_cols]), "Label")

chunks = []
for f in all_files:
    try:
        if f.endswith(".parquet"):
            cols = [c for c in pq.read_schema(f).names if c.strip() in (FEATS_RAW + [LABEL_COL])]
            tmp = pd.read_parquet(f, columns=cols)
        else:
            hdr = pd.read_csv(f, nrows=0)
            cols = [c for c in hdr.columns if c.strip() in (FEATS_RAW + [LABEL_COL])]
            tmp = pd.read_csv(f, usecols=cols, low_memory=False)
        tmp.columns = tmp.columns.str.strip()
        chunks.append(tmp)
        print(f"  ✓ {os.path.basename(f)}: {len(tmp):,}")
    except: pass

df = pd.concat(chunks, ignore_index=True); del chunks; gc.collect()
df = df.rename(columns={LABEL_COL:"Label"})
FEATS = [c for c in df.columns if c != "Label"]

# ─────────────────────────────────────────────────────────────────────────
# 4. SPLIT V5.0 — STRICT ZERO-DAY ISOLATION 
# ─────────────────────────────────────────────────────────────────────────
print("\n[SPLIT] V5.0 Zero-Day Strict Isolation & On-The-Fly Windowing...")
df = df.replace([np.inf, -np.inf], np.nan).dropna(subset=FEATS).reset_index(drop=True)

labels_series = df["Label"].astype(str).str.strip().str.upper()
labels_str = labels_series.values
binary_y   = np.zeros(len(labels_str), dtype=np.float32)
cat_array  = np.zeros(len(labels_str), dtype=np.uint8) # 0=Benign, 1=Known, 2=Zero-Day

# Các mẫu tấn công
binary_y[~np.isin(labels_str, ["BENIGN", "NORMAL"])] = 1.0
cat_array[binary_y == 1] = 1 

# Khai báo các loại tấn công được xem là ZERO-DAY (Không bao giờ xuất hiện lúc Train)
ZERO_DAY_KEYWORDS = ["BOT", "WEB ATTACK", "INFILTRATION", "HEARTBLEED", "SQL", "XSS", "BRUTE"]
for kw in ZERO_DAY_KEYWORDS:
    cat_array[labels_series.str.contains(kw).values] = 2

def get_window_max(arr, seq):
    num_w = len(arr) - seq + 1
    w = np.lib.stride_tricks.as_strided(arr, shape=(num_w, seq), strides=(arr.strides[0], arr.strides[0]))
    return w.max(axis=1) # 2 thắng 1, 1 thắng 0.

valid_indices = np.arange(SEQ - 1, len(df))
window_cat = get_window_max(cat_array, SEQ)
window_labels_detail = labels_str[SEQ-1:] # Label cuối cùng của mỗi window

idx_benign = valid_indices[window_cat == 0][::WINDOW_STRIDE]
idx_known  = valid_indices[window_cat == 1][::WINDOW_STRIDE]  # Chỉ chứa Known Attacks
idx_zd     = valid_indices[window_cat == 2]  # Chứa Zero-Day (Không áp dụng Stride để bắt 100% khi Test)

print(f"  Tổng Windows -> BENIGN: {len(idx_benign):,} | KNOWN: {len(idx_known):,} | ZERO-DAY: {len(idx_zd):,}")

# Tách riêng tập (Zero-Day đẩy 100% vào Test)
b_tr, b_temp = train_test_split(idx_benign, test_size=0.20, random_state=42)
b_vl, b_ts   = train_test_split(b_temp, test_size=0.50, random_state=42)

k_tr, k_temp = train_test_split(idx_known, test_size=0.20, random_state=42)
k_vl, k_ts   = train_test_split(k_temp, test_size=0.50, random_state=42)

train_idx = np.concatenate([b_tr, k_tr])
val_idx   = np.concatenate([b_vl, k_vl])
test_idx  = np.concatenate([b_ts, k_ts, idx_zd])

print(f"  Tập Train: {len(train_idx):,} | Val: {len(val_idx):,} | Test (cùng Zero-day): {len(test_idx):,}")

# ─────────────────────────────────────────────────────────────────────────
# 5. TIỀN XỬ LÝ (SCALING THEO TRAIN SET)
# ─────────────────────────────────────────────────────────────────────────
print("\n[SCALING] Log1p & RobustScaler...")
X_all = df[FEATS].values.astype(np.float32)
del df; gc.collect()

LOG_IDX = [FEATS.index(f) for f in LOG_FEATS if f in FEATS]
X_all[:, LOG_IDX] = np.log1p(np.abs(X_all[:, LOG_IDX]))

# Để chống Data Leakage, bộ Scaler CHỈ được fit trên mảng dữ liệu thuộc Train Set
train_row_mask = np.zeros(len(X_all), dtype=bool)
# Mark raw rows used by training windows
for end_i in train_idx:
    train_row_mask[end_i - SEQ + 1 : end_i + 1] = True

if os.path.exists(SCALER_PATH):
    sc = pickle.load(open(SCALER_PATH,"rb"))
    X_all = sc.transform(X_all)
    print("  ✓ Đã load Scaler cũ")
else:
    sc = RobustScaler()
    sc.fit(X_all[train_row_mask])
    X_all = sc.transform(X_all)
    pickle.dump(sc, open(SCALER_PATH,"wb"))
    print("  ✓ Đã build và lưu Scaler mới")
del train_row_mask; gc.collect()

# ─────────────────────────────────────────────────────────────────────────
# 6. DATASETS & SAMPLER V5 (MEMORY EFFICIENT)
# ─────────────────────────────────────────────────────────────────────────
class FastWindowDataset(Dataset):
    def __init__(self, data_mem, labels_mem, indices, seq_len):
        # Ép dữ liệu thành PyTorch View (Zero-copy memory)
        self.data = torch.from_numpy(data_mem) if isinstance(data_mem, np.ndarray) else data_mem
        self.labels = torch.from_numpy(labels_mem) if isinstance(labels_mem, np.ndarray) else labels_mem
        self.indices = indices
        self.seq_len = seq_len
        
    def __len__(self): return len(self.indices)
    
    def __getitem__(self, idx):
        end_idx = self.indices[idx]
        start = end_idx - self.seq_len + 1
        x_view = self.data[start : end_idx + 1]
        y_val = self.labels[start : end_idx + 1].max()
        return x_view, y_val.unsqueeze(0)

Tr_ds = FastWindowDataset(X_all, binary_y, train_idx, SEQ)
Vl_ds = FastWindowDataset(X_all, binary_y, val_idx, SEQ)
Ts_ds = FastWindowDataset(X_all, binary_y, test_idx, SEQ)

print("\n  Tính Weights cho Train Sampler để Bootstrapping các Known Attacks nhỏ...")
# Cân bằng các loại tấn công khác (các cuộc tấn công thiểu số được boost trọng số cực mạnh)
train_lbl_details = labels_str[train_idx]
count_map = Counter(train_lbl_details)
w_map = {lbl: 1.0/cnt for lbl, cnt in count_map.items()}
tr_weights = [w_map[lbl] for lbl in train_lbl_details]

_sampler = WeightedRandomSampler(torch.tensor(tr_weights, dtype=torch.float32), len(tr_weights), replacement=True)
del train_lbl_details; gc.collect()
print("✅ V5 Dataset Ready (Khỏi lo OOM)!")

# ─────────────────────────────────────────────────────────────────────────
# 7. MODEL
# ─────────────────────────────────────────────────────────────────────────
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
        return self.head(z), self.decoder(z).view(-1, self.S, self.F)

model = HybridZeroDayDetectorV3(F=len(FEATS), S=SEQ, hidden=HIDDEN, heads=NHEAD, t_layers=T_LAYERS, dropout=DROPOUT).to(DEVICE)
if N_GPUS >= 2: model = nn.DataParallel(model)
_mc = model.module if hasattr(model,"module") else model

# ─────────────────────────────────────────────────────────────────────────
# 8. LOSS, OPTIMIZER & RECOVERY
# ─────────────────────────────────────────────────────────────────────────
class FocalLoss(nn.Module):
    def __init__(self, alpha=0.80, gamma=2.5, smoothing=0.05):
        super().__init__()
        self.alpha, self.gamma, self.smoothing = alpha, gamma, smoothing
    def forward(self, logits, targets):
        t = targets*(1-self.smoothing) + 0.5*self.smoothing
        bce = F.binary_cross_entropy_with_logits(logits, t, reduction="none")
        pt  = torch.exp(-bce)
        at  = self.alpha*targets + (1-self.alpha)*(1-targets)
        return (at * (1-pt)**self.gamma * bce).mean()

class CombinedLoss(nn.Module):
    def __init__(self, lam=0.20, alpha=0.80, gamma=2.5, smoothing=0.05):
        super().__init__()
        self.focal = FocalLoss(alpha, gamma, smoothing); self.lam = lam
    def forward(self, logit, x_hat, targets, x_orig):
        l_cls = self.focal(logit, targets)
        benign_mask = (targets.squeeze(-1) == 0)
        l_rec = F.mse_loss(x_hat[benign_mask], x_orig[benign_mask]) if benign_mask.sum() > 0 else torch.tensor(0., device=logit.device)
        return l_cls + self.lam*l_rec, l_cls.item(), l_rec.item()

criterion = CombinedLoss(LAMBDA_REC, FOCAL_ALPHA, FOCAL_GAMMA, LABEL_SMOOTH)
opt = torch.optim.AdamW(model.parameters(), lr=LR, weight_decay=2e-4)
sch = torch.optim.lr_scheduler.CosineAnnealingWarmRestarts(opt, T_0=20, T_mult=2, eta_min=LR*0.01)
scaler_amp = GradScaler(enabled=USE_AMP)

start_ep = 1; best_vauc = 0.0; pat_cnt = 0
hist = {k:[] for k in ["tr_tot","tr_cls","tr_rec","vl_tot","vl_cls","vl_rec","vl_auc","vl_ap"]}
if os.path.exists(CKPT_PATH):
    ck = torch.load(CKPT_PATH, map_location=DEVICE)
    _mc.load_state_dict(ck["model"]); opt.load_state_dict(ck["optimizer"]); sch.load_state_dict(ck["scheduler"])
    start_ep=ck["epoch"]+1; best_vauc=ck.get("best_val_auc",0.); pat_cnt=ck.get("patience_cnt",0); hist=ck.get("history", hist)
    print(f">>> Resume Epoch {start_ep}/{TOTAL_EPOCHS} | AUC={best_vauc:.4f}")

# ─────────────────────────────────────────────────────────────────────────
# 9. TRAINING LOOP
# ─────────────────────────────────────────────────────────────────────────
stopped = False
if start_ep <= TOTAL_EPOCHS:
    ldr  = DataLoader(Tr_ds, batch_size=BATCH, sampler=_sampler, pin_memory=True, num_workers=NUM_WORKERS, prefetch_factor=3, persistent_workers=False)
    vldr = DataLoader(Vl_ds, batch_size=BATCH*2, shuffle=False, pin_memory=True, num_workers=NUM_WORKERS, prefetch_factor=3, persistent_workers=False)
    for ep in range(start_ep, TOTAL_EPOCHS+1):
        model.train(); opt.zero_grad()
        tr_tot=tr_cls=tr_rec=0.; nb=0
        for i,(bx,by) in enumerate(ldr):
            bx, by = bx.to(DEVICE), by.to(DEVICE)
            with autocast(enabled=USE_AMP):
                logit, x_hat = model(bx)
                loss, lc, lr_ = criterion(logit, x_hat, by, bx)
            scaler_amp.scale(loss/ACCUM_STEPS).backward()
            if (i+1)%ACCUM_STEPS==0 or (i+1)==len(ldr):
                scaler_amp.unscale_(opt)
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                scaler_amp.step(opt); scaler_amp.update(); opt.zero_grad()
            tr_tot+=lc+LAMBDA_REC*lr_; tr_cls+=lc; tr_rec+=lr_; nb+=1
        sch.step()
        
        model.eval()
        vp_l, vl_l = [], []; vl_tot=vl_cls=vl_rec=0.; nv=0
        with torch.no_grad():
            for bx,by in vldr:
                bx, by = bx.to(DEVICE), by.to(DEVICE)
                with autocast(enabled=USE_AMP): logit, x_hat = model(bx); loss, lc, lr_ = criterion(logit, x_hat, by, bx)
                vl_tot+=lc+LAMBDA_REC*lr_; vl_cls+=lc; vl_rec+=lr_; nv+=1
                vp_l.append(torch.sigmoid(logit).cpu().numpy())
                vl_l.append(by.cpu().numpy())
        vp, vl = np.concatenate(vp_l).ravel(), np.concatenate(vl_l).ravel()
        auc, ap = roc_auc_score(vl,vp), average_precision_score(vl,vp)
        
        for k,v in zip(["tr_tot","tr_cls","tr_rec","vl_tot","vl_cls","vl_rec","vl_auc","vl_ap"],
                       [tr_tot/nb, tr_cls/nb, tr_rec/nb, vl_tot/nv, vl_cls/nv, vl_rec/nv, auc, ap]): hist[k].append(v)
                       
        flag = "★" if auc > best_vauc else " "
        if auc > best_vauc:
            best_vauc=auc; pat_cnt=0; torch.save(_mc.state_dict(), MODEL_BEST)
        else: pat_cnt += 1
        
        torch.save({"epoch":ep, "model":_mc.state_dict(), "optimizer":opt.state_dict(), "scheduler":sch.state_dict(),
                    "best_val_auc":best_vauc, "patience_cnt":pat_cnt, "history":hist}, CKPT_PATH)
        print(f"{flag}[{ep:2d}/{TOTAL_EPOCHS}] Loss:{tr_tot/nb:.4f} Cls:{tr_cls/nb:.4f} Rec:{tr_rec/nb:.4f} | vAUC:{auc:.4f} vAP:{ap:.4f} P:{pat_cnt}")
        if pat_cnt >= PATIENCE: stopped=True; break
    print("\n✅ Training Complete!")

# ─────────────────────────────────────────────────────────────────────────
# 10. THRESHOLD TUNING & TEST SET ĐÁNH GIÁ (ZERO-DAY & KNOWN)
# ─────────────────────────────────────────────────────────────────────────
_mc.load_state_dict(torch.load(MODEL_BEST, map_location=DEVICE)); model.eval()

def get_preds(ds):
    probs, res, labels = [], [], []
    with torch.no_grad():
        for bx,by in DataLoader(ds, batch_size=BATCH*2, num_workers=NUM_WORKERS):
            bx = bx.to(DEVICE)
            with autocast(enabled=USE_AMP):
                logit, x_hat = model(bx)
            probs.append(torch.sigmoid(logit).cpu().numpy())
            res.append(F.mse_loss(x_hat, bx, reduction="none").mean(dim=[1,2]).cpu().numpy())
            labels.append(by.numpy())
    return np.concatenate(probs).ravel(), np.concatenate(res).ravel(), np.concatenate(labels).ravel()

print("\n🔍 Tuning thresholds trên Val Set (chỉ chứa Known/Benign)...")
vl_probs, vl_re, vl_true = get_preds(Vl_ds)
fpr_arr, tpr_arr, roc_thr = roc_curve(vl_true, vl_probs)
v_fpr = np.where(fpr_arr <= TARGET_FPR)[0]
THR_CLS = float(roc_thr[v_fpr[np.argmax(tpr_arr[v_fpr])]]) if len(v_fpr) else 0.5
re_b = vl_re[vl_true == 0]
THR_RE = max(float(np.median(re_b) + RE_MAD_SIGMA*np.median(np.abs(re_b - np.median(re_b)))), float(np.percentile(re_b, RE_PERCENTILE)))

print(f"★ THR_CLS: {THR_CLS:.4f} | THR_RE: {THR_RE:.6f}")

print("\n🚀 Đánh giá Test Set...")
ts_probs, ts_re, ts_true = get_preds(Ts_ds)
ts_cat = window_cat[test_idx - (SEQ - 1)]             # 0=Benign, 1=Known, 2=Zero-Day
ts_det = labels_str[test_idx]                         # String labels

pred_head = (ts_probs > THR_CLS).astype(int)
pred_re   = (ts_re > THR_RE).astype(int)
pred_full = pred_head | pred_re         # Hybird OR rule

# Split Test set into 2 parts for analysis
mask_known = (ts_cat != 2)
mask_zd    = (ts_cat == 2) | (ts_cat == 0) # So sánh Zero-day với Benign

print("\n" + "="*50)
print("1. KHẢ NĂNG BẮT KNOWN ATTACKS (Supervised Head)")
print(classification_report(ts_true[mask_known], pred_head[mask_known], target_names=["Benign", "Known Attack"], digits=4))

print("\n2. KHẢ NĂNG BẮT ZERO-DAY ATTACKS (Unsupervised Anomaly RE)")
# Ở mạng lưới Zero-Day, ta kì vọng Anomaly phát hiện Zero-Day. ts_true[mask_zd] sẽ bằng 1 nếu là ZD, 0 là Benign.
print(classification_report(ts_true[mask_zd], pred_re[mask_zd], target_names=["Benign", "Zero-Day Attack"], digits=4))
print("="*50)

# ─────────────────────────────────────────────────────────────────────────
# 11. IN RA CÁC HÌNH ẢNH ĐÁNH GIÁ (REPORT)
# ─────────────────────────────────────────────────────────────────────────
STYLE = {"bg":"#0f1117", "panel":"#1a1d2e", "accent1":"#00d4ff", "accent2":"#ff4757", "accent3":"#ffa502", "text":"#e8eaf6"}
plt.rcParams.update({"figure.facecolor":STYLE["bg"], "axes.facecolor":STYLE["panel"], "axes.labelcolor":STYLE["text"], "xtick.color":STYLE["text"], "ytick.color":STYLE["text"], "text.color":STYLE["text"]})

# Fig 1: Known vs Zero-Day Recall
fig, axes = plt.subplots(1, 2, figsize=(18,6))
fig.suptitle("V5.0 - PER-CLASS DETECTION PERFORMANCE (Zero-Day vs Known)", fontsize=16, color=STYLE["text"])

# Known Bar Chart
atk_names, rates = [], []
for atk in np.unique(ts_det[mask_known & (ts_true==1)]):
    m = (ts_det == atk)
    atk_names.append(atk)
    rates.append(pred_head[m].mean()*100)
axes[0].barh(atk_names, rates, color=STYLE["accent1"], alpha=0.8)
axes[0].set_title("Known Attacks Detection Rate (%)\n(Caught by Supervised Head)")
axes[0].set_xlim(0, 105)
for i, v in enumerate(rates): axes[0].text(v+1, i, f"{v:.1f}%", va='center', color='white', fontsize=10)

# Zero-Day Bar Chart
zd_names, zrates = [], []
for atk in np.unique(ts_det[mask_zd & (ts_true==1)]):
    m = (ts_det == atk)
    zd_names.append(atk)
    zrates.append(pred_full[m].mean()*100) # Combined caught rate
axes[1].barh(zd_names, zrates, color=STYLE["accent3"], alpha=0.8)
axes[1].set_title("Zero-Day Attacks Detection Rate (%)\n(Caught by Hybrid Anomaly)")
axes[1].set_xlim(0, 105)
for i, v in enumerate(zrates): axes[1].text(v+1, i, f"{v:.1f}%", va='center', color='white', fontsize=10)

plt.tight_layout(); plt.savefig(f"{EXPORT_DIR}/v5_per_class_zeroday.png", dpi=150)
plt.close()

# Fig 2: SOC Scatter Plot 2D
fig2 = plt.figure(figsize=(10,8))
plt.title("V5.0 - SOC Decision Space", fontsize=14)
idx = np.random.choice(len(ts_probs), min(10000, len(ts_probs)), replace=False)
c_map = {0: STYLE["accent1"], 1: STYLE["accent2"], 2: STYLE["accent3"]}
labels_map = {0: "Benign", 1: "Known Attack", 2: "Zero-Day Attack"}

for cat_val in [0, 1, 2]:
    m = (ts_cat[idx] == cat_val)
    if m.sum() > 0:
        plt.scatter(ts_probs[idx][m], ts_re[idx][m], c=c_map[cat_val], label=labels_map[cat_val], alpha=0.4, s=8)

plt.axvline(THR_CLS, color=STYLE["text"], ls="--", label=f"P-Thr = {THR_CLS:.2f}")
plt.axhline(THR_RE, color=STYLE["text"], ls=":", label=f"RE-Thr = {THR_RE:.3f}")
plt.xlabel("Probability of Attack (Classifier)"); plt.ylabel("Reconstruction Error (Anomaly)")
plt.yscale('log')
plt.legend(); plt.grid(alpha=0.1)
plt.tight_layout(); plt.savefig(f"{EXPORT_DIR}/v5_decision_space.png", dpi=150)
plt.close()

print(f"\n📦 Xuất thành công tại {EXPORT_DIR}/")
print("  - model_v5_soc_best.pth")
print("  - v5_per_class_zeroday.png (Sơ đồ tỷ lệ bắt ZERO-DAY)")
print("  - v5_decision_space.png (Sơ đồ Scatter 2D cực trực quan)")
