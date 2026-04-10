import time
import pandas as pd
import os

# --- BẠN HÃY SỬA TÊN FILE CSV GỐC CỦA BẠN VÀO ĐÂY ---
SOURCE_CSV = '/home/soc/elk_lab/data_lab.csv' # Ví dụ: file CSV 27MB của bạn
LIVE_CSV = '/home/soc/elk_lab/live_traffic.csv'

print("🚀 KHỞI ĐỘNG MÁY BƠM DỮ LIỆU LIVE...")
if not os.path.exists(SOURCE_CSV):
    print(f"❌ LỖI: Không tìm thấy file {SOURCE_CSV}. Hãy sửa lại tên file trong code!")
    exit()

df = pd.read_csv(SOURCE_CSV)
print(f"📦 Đã nạp thành công {len(df):,} luồng mạng. Bắt đầu truyền tải...")

# Xóa file live cũ và tạo file mới chỉ có tiêu đề (Header)
df.head(0).to_csv(LIVE_CSV, index=False)

# Bơm từng dòng dữ liệu (0.5 giây / 1 luồng)
try:
    for i in range(len(df)):
        df.iloc[[i]].to_csv(LIVE_CSV, mode='a', header=False, index=False)
        if i % 10 == 0:
            print(f"💧 Đã bơm {i} luồng mạng vào hệ thống...")
        time.sleep(0.5) 
except KeyboardInterrupt:
    print("\n🛑 Đã tắt máy bơm dữ liệu.")
