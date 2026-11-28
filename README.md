# AI Anti-Scam Shield — Hệ miễn dịch chống lừa đảo tự tiến hóa

> **Dự án dự thi MoMo Tech Contest 2026**
> **Đội thi:** Lùm Xùm Bùm
> **Link sản phẩm trực tuyến 24/7:** https://ai-antiscam-shield.onrender.com
> **Kho mã nguồn GitHub:** https://github.com/hoangtugiabang/antiscam-shield
> **Tài khoản dùng thử:** Không yêu cầu đăng nhập — truy cập trực tiếp và dùng ngay kèm 3 nút **1-Click Demo** ở đầu trang.
> **Triết lý thiết kế:** *Human-Centered & AI-Powered* — Không làm giao diện Chatbot phức tạp; thiết kế dạng **Bảng Quét & Cấp Cứu 1 Chạm (Scanner & Action Dashboard)** để người đang hoảng loạn chỉ mất 3 giây tìm đúng nút xử lý.

---

## 1. Giới thiệu bài toán & 3 Lõi giải pháp

Các nạn nhân của lừa đảo trực tuyến tại Việt Nam thường rơi vào hai trạng thái nguy hiểm: **bị thao túng tâm lý ép hành động gấp** (đoạn chat giả danh công an, ngân hàng, người thân cấp cứu) và **hoảng loạn không biết làm gì trong "5 phút vàng" sau khi lỡ chuyển tiền**.

**AI Anti-Scam Shield** giải quyết bài toán bằng 3 lõi công nghệ:

1. **Lõi 1 — Phát hiện đa phương thức (`POST /api/analyze`):**
   - Đọc đồng thời **văn bản** (Zalo/SMS/URL/STK), **hình ảnh** (ảnh chụp tin nhắn, biên lai chuyển khoản giả) và **mã QR** giải mã trực tiếp trên server.
   - Trả về **Điểm rủi ro (0–100)** theo 3 cấp độ màu rõ ràng (**Xanh / Vàng / Đỏ**), **3 "Cờ đỏ"** chỉ thẳng chi tiết bất thường, tự động kích hoạt **Đồng hồ đếm ngược 15 giây chặn hoảng loạn** khi rủi ro cao (`>= 70`) và **Cảnh báo xác minh người thật** riêng cho kịch bản cấp cứu cá nhân.
2. **Lõi 2 — Giải pháp & Cấp cứu 5 phút vàng (`POST /api/generate-doc`):**
   - **Nếu chưa chuyển tiền:** Gợi ý câu trả lời mẫu thoát hội thoại và 2 bước xác minh chính chủ.
   - **Nếu đã lỡ chuyển tiền / lộ OTP / bấm link:** Cung cấp **Checklist tương tác 5 bước** bảo vệ tài khoản và **tự động bóc tách dữ liệu từ bằng chứng** để soạn ngay **Đơn trình báo Công an** hoặc **Yêu cầu tra soát Ngân hàng** chuẩn hành chính Việt Nam (sao chép hoặc tải file `.txt`).
3. **Lõi 3 — Vòng lặp AI Tự tiến hóa & Bảo vệ riêng tư (`POST /api/learn`):**
   - Tự động ẩn danh toàn bộ thông tin cá nhân nhạy cảm (PII Redaction: `[ĐÃ ẨN TÊN]`, `[ĐÃ ẨN SĐT]`, `[ĐÃ ẨN STK]`, `[ĐÃ ẨN CCCD]`), rút trích bản chất thủ đoạn mới và lưu vào Kho Tri Thức Cloud (`Supabase`) để bảo vệ người dùng tiếp theo ngay lập tức.
   - Tích hợp **Báo cáo AI bỏ sót (False Negative Feedback):** Khi kết quả ở mức Xanh (`< 40`) nhưng người dùng phát hiện đây là chiêu trò tinh vi mới, cho phép mô tả nhanh lý do để AI học ngay mà vẫn ẩn danh PII đầy đủ.

---

## 2. Kiến trúc kỹ thuật & Cấu trúc thư mục

- **Backend:** Python 3.12 + FastAPI + Uvicorn (phục vụ API và giao diện trên cùng 1 cổng, không lỗi CORS).
- **Frontend:** 1 file duy nhất `index.html` (HTML5 + Tailwind CSS CDN + Vanilla JavaScript + Lucide Icons CDN), responsive mượt trên cả máy tính và điện thoại.
- **AI Core:** Google Gemini API qua SDK `google-genai` (model mặc định `gemini-3.5-flash-lite`, tự động fallback sang `gemini-3.1-flash-lite` khi quá tải, ép trả về JSON có cấu trúc, timeout cứng 25 giây).
- **Xử lý ảnh & QR trên Windows:** `Pillow` (thu nhỏ cạnh dài tối đa `1024px`, nén JPEG) + `opencv-python-headless` (`cv2.QRCodeDetector()`, không dùng `pyzbar` tránh lỗi thiếu DLL trên Windows).
- **Database:** Supabase (PostgreSQL) kèm cơ chế **Fallback tự động** về `knowledge_base.json` cục bộ khi chưa cấu hình Supabase.

```text
antiscam-shield/
├── demo_assets/            # 3 ảnh mẫu cho nút 1-Click Demo (demo_chat.png, demo_bill.png, demo_urgent.png)
├── app.py                  # Backend FastAPI (API endpoints, xử lý ảnh/QR, gọi Gemini & Supabase, serve index.html)
├── index.html              # Toàn bộ giao diện Frontend (4 khối Tab 1 + Kho Tri Thức Tab 2)
├── knowledge_base.json     # 10 thủ đoạn lừa đảo nền tảng tại Việt Nam (seed & fallback cục bộ)
├── schema.sql              # Câu lệnh SQL tạo bảng scam_cases + nạp 10 dữ liệu mẫu cho Supabase
├── requirements.txt        # Danh sách thư viện Python
├── run_local.bat           # File bấm đúp chạy nhanh ứng dụng trên Windows
├── .env                    # Khóa bí mật cục bộ (đã được .gitignore chặn, không đẩy lên Git)
├── .env.example            # Mẫu các biến môi trường bắt buộc
├── .gitignore              # Chặn .env, .venv/, __pycache__/, *.pyc
└── README.md               # Tài liệu kỹ thuật dự án
```

---

## 3. Hướng dẫn cài đặt & chạy trên Windows

### Bước 1: Tạo môi trường ảo và cài thư viện
Mở PowerShell tại thư mục dự án và chạy:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
```

### Bước 2: Cấu hình biến môi trường (`.env`)
Sao chép `.env.example` thành `.env` (nếu chưa có) và điền khóa API của bạn:

```env
GEMINI_API_KEY=dien_khoa_google_gemini_api_cua_ban_vao_day
GEMINI_MODEL=gemini-3.5-flash-lite
SUPABASE_URL=
SUPABASE_KEY=
PORT=8000
```

> **Lưu ý:** Bắt buộc điền `GEMINI_API_KEY` (lấy tại Google AI Studio) để chạy các tính năng phân tích AI, soạn đơn và tự học. `SUPABASE_URL` và `SUPABASE_KEY` có thể để trống khi test nhanh — hệ thống sẽ tự động chạy ở chế độ `local_json` dùng file `knowledge_base.json`.

### Bước 3: Khởi động ứng dụng
- **Cách 1 (Khuyên dùng cho Windows):** Bấm đúp chuột vào file **`run_local.bat`**.
- **Cách 2 (Dùng PowerShell):**
  ```powershell
  .\.venv\Scripts\activate
  uvicorn app:app --reload --port 8000
  ```
- Mở trình duyệt truy cập **`http://localhost:8000`** và trải nghiệm ngay với 3 nút **1-Click Demo** ở đầu trang.

---

## 4. Hướng dẫn cấu hình Supabase (Cloud Database)

1. Tạo một Project miễn phí tại [Supabase](https://supabase.com).
2. Vào mục **SQL Editor** $\rightarrow$ **New query**.
3. Copy toàn bộ nội dung file `schema.sql` dán vào khung soạn thảo và bấm **Run** để tạo bảng `scam_cases` cùng 10 thủ đoạn nền tảng.
4. Vào **Project Settings** $\rightarrow$ **API**, lấy **Project URL** điền vào `SUPABASE_URL` và lấy key (`anon` hoặc `service_role` cho backend) điền vào `SUPABASE_KEY` trong `.env`.
5. Khởi động lại server; nhãn góc trên bên phải sẽ tự động chuyển từ `Local JSON Fallback` sang `Supabase Cloud`.

---

## 5. Hướng dẫn thay ảnh mẫu trong `demo_assets/`

Trong thư mục `demo_assets/` đã có sẵn 3 ảnh tiếng Việt minh họa chuẩn:
- `demo_assets/demo_chat.png` — Dùng cho nút *Tin nhắn giả danh lừa đảo*
- `demo_assets/demo_bill.png` — Dùng cho nút *Biên lai giả / Mã QR lạ* (có nhúng mã QR thật để OpenCV giải mã)
- `demo_assets/demo_urgent.png` — Dùng cho nút *Tin nhắn người thân cấp cứu*

Nếu đội muốn dùng ảnh chụp màn hình tự thiết kế riêng, chỉ cần **ghi đè đúng 3 tên file trên** (định dạng PNG) vào thư mục `demo_assets/` mà không cần sửa code.

---

## 6. Triển khai chạy online 24/7 (Render / AWS App Runner)

1. Đưa mã nguồn lên GitHub (file `.gitignore` đã tự động loại trừ `.env` và `.venv/`).
2. Trên **Render** (Web Service):
   - **Runtime:** Python 3 (khuyến nghị đặt `PYTHON_VERSION=3.12.10` nếu cần chỉ định phiên bản).
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `uvicorn app:app --host 0.0.0.0 --port $PORT`
   - **Environment Variables:** Thêm đầy đủ `GEMINI_API_KEY`, `GEMINI_MODEL=gemini-3.5-flash-lite`, `SUPABASE_URL`, `SUPABASE_KEY`.
3. **Giữ server thức 24/7 (chống ngủ đông Render Free Tier):** Tạo monitor miễn phí trên **UptimeRobot** (chu kỳ 5 phút/lần) trỏ tới endpoint:
   `https://<ten-mien-cua-ban>/api/health`
   Endpoint trả về HTTP `200` với JSON `{"status": "ok", "db_mode": "..."}`.

---

## 7. Khai báo công nghệ, tài sản có sẵn, thư viện mã nguồn mở & công cụ AI

### Tài sản có sẵn (Pre-existing Assets)
- **Bộ dữ liệu 10 thủ đoạn lừa đảo nền tảng tại Việt Nam (`knowledge_base.json` & `schema.sql`):** Dữ liệu tổng hợp do đội biên soạn dựa trên các kịch bản lừa đảo trực tuyến phổ biến (giả danh Công an/VNeID, tuyển CTV, giả người thân cấp cứu, fake bill, mã QR độc hại, giả ngân hàng, giả shipper, đầu tư crypto, lừa đảo tình cảm, giả điện lực/thuế).
- **3 ảnh minh họa 1-Click Demo (`demo_assets/demo_chat.png`, `demo_bill.png`, `demo_urgent.png`):** Tài sản đồ họa do đội tự tạo sinh bằng Python (`Pillow` + `OpenCV QRCodeEncoder`) phục vụ kiểm thử trực quan; không sử dụng ảnh chụp thật của cá nhân hay tài sản có bản quyền bên thứ ba.
- **Bộ chữ & Biểu tượng giao diện:** Phông chữ `Be Vietnam Pro` (Google Fonts — giấy phép mở SIL Open Font License 1.1) và bộ biểu tượng `Lucide Icons` (giấy phép ISC).
- **Cam kết bản quyền:** Dự án không sử dụng mã nguồn sao chép hay tài sản thương mại vi phạm bản quyền.

### Thư viện mã nguồn mở (Open-Source Libraries)
| Thành phần | Mục đích sử dụng | Giấy phép |
| :--- | :--- | :--- |
| **FastAPI** | Khung web backend hiệu năng cao & API REST | MIT License |
| **Uvicorn** | ASGI web server chạy ứng dụng Python | BSD License |
| **Pydantic** | Kiểm tra và chuẩn hóa dữ liệu đầu vào/ra | MIT License |
| **python-multipart** | Hỗ trợ upload file ảnh qua biểu mẫu FastAPI | Apache-2.0 |
| **python-dotenv** | Đọc cấu hình biến môi trường từ `.env` | BSD-3-Clause |
| **Pillow (PIL)** | Chuẩn hóa hướng EXIF, thu nhỏ và nén ảnh | HPND License |
| **OpenCV (`opencv-python-headless`)** | Giải mã QR Code tương thích Windows | Apache-2.0 |
| **supabase-py** | Kết nối và lưu trữ PostgreSQL trên Supabase | MIT License |
| **google-genai** | SDK chính thức kết nối Google Gemini API | Apache-2.0 |
| **Tailwind CSS (CDN)** | Hệ thống CSS tiện ích xây dựng giao diện | MIT License |
| **Lucide Icons (CDN)** | Bộ biểu tượng vector nhẹ cho giao diện | ISC License |
| **Be Vietnam Pro (Google Fonts)** | Phông chữ tiếng Việt chuẩn Fintech | SIL OFL 1.1 |

### Công cụ & Mô hình AI đã sử dụng
- **Google Gemini API (`gemini-3.5-flash-lite` & `gemini-3.1-flash-lite`):** Phân tích đa phương thức văn bản & hình ảnh, đối chiếu Kho Tri Thức, soạn thảo văn bản hành chính và ẩn danh PII rút trích thủ đoạn mới.
- **Trợ lý lập trình AI Antigravity:** Hỗ trợ thiết kế kiến trúc, viết mã nguồn, rà soát bảo mật và kiểm thử theo đặc tả của đội thi.

---

*Sản phẩm của Đội **Lùm Xùm Bùm** — MoMo Tech Contest 2026.*
