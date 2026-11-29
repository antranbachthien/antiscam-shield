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

1. **Lõi 1 — Hybrid Risk Engine (`POST /api/analyze`):**
   - **Tầng kiểm chứng kỹ thuật xác định (Deterministic Pre-Checks):** Tự động phân tích URL/tên miền (bắt link `.apk`, IP trần, Punycode, giả mạo thương hiệu ngân hàng/ví/VNeID, link rút gọn, đuôi rủi ro, tuổi tên miền qua **RDAP**), soi metadata phần mềm chỉnh sửa ảnh (**EXIF**) & độ lệch nén JPEG (**ELA**), giải mã QR bằng **OpenCV** và đối chiếu dấu vân tay **SHA-256** thực thể nghi vấn.
   - **Tầng phân tích đa phương thức AI + Giải trình minh bạch:** Phát hiện ảnh mờ/ảnh ghép chữ nhỏ 2 lớp (OpenCV + Gemini Vision), kết hợp **Điểm Kỹ thuật + Điểm Ngữ nghĩa AI** thành **Điểm rủi ro lai (0–100)** kèm khung giải trình chi tiết, **3 Cờ đỏ**, **Đồng hồ đếm ngược 15 giây chặn hoảng loạn** và cảnh báo riêng cho kịch bản cấp cứu cá nhân.
2. **Lõi 2 — Giải pháp Cấp cứu 5 phút vàng & Mô phỏng Nhúng Ví MoMo (`POST /api/generate-doc` + Tab Mô phỏng SDK):**
   - **Nếu chưa chuyển tiền:** Gợi ý câu trả lời mẫu thoát hội thoại và 2 bước xác minh chính chủ.
   - **Nếu đã lỡ chuyển tiền / lộ OTP / bấm link:** Cung cấp **Checklist tương tác 5 bước** bảo vệ tài khoản và **tự động bóc tách dữ liệu từ bằng chứng** để soạn ngay **Đơn trình báo Công an** hoặc **Yêu cầu tra soát Ngân hàng** chuẩn hành chính Việt Nam (sao chép, tải `.txt` hoặc In / Lưu PDF khổ A4).
   - **Tab Mô phỏng Nhúng Ví (`Mô phỏng Nhúng Ví SDK`):** Giả lập luồng chuyển tiền trực tiếp trong ví điện tử MoMo gọi thật API `/api/analyze` để chặn tạm 15 giây giao dịch rủi ro cao, trong khi cho phép giao dịch sạch đi qua liền mạch kèm bảng Telemetry API & JSON thời gian thực.
3. **Lõi 3 — Hệ miễn dịch Tự tiến hóa Chống đầu độc & Bảo vệ Riêng tư (`POST /api/learn`):**
   - **Bảo vệ dữ liệu cá nhân (Privacy by Design):** Tự động ẩn danh PII (`[ĐÃ ẨN TÊN]`, `[ĐÃ ẨN SĐT]`, `[ĐÃ ẨN STK]`, `[ĐÃ ẨN CCCD]`) và chỉ lưu **mã băm một chiều SHA-256** của STK/SĐT/Tên miền nghi vấn vào `scam_entity_hashes` (tuyệt đối không lưu dữ liệu thô).
   - **Chống đầu độc Kho Tri Thức (Anti-Poisoning):** Giới hạn tần suất IP (Rate Limit), chặn mẫu *Prompt Injection*, tự động phát hiện và gộp báo cáo trùng lặp (`report_count += 1`), đồng thời tách biệt hàng đợi `pending_review` (*Chờ kiểm chứng*) với bộ mẫu `verified` (*Đã kiểm chứng*).

---

## 2. Kiến trúc kỹ thuật & Cấu trúc thư mục

- **Backend:** Python 3.12 + FastAPI + Uvicorn (phục vụ API và giao diện trên cùng 1 cổng, không lỗi CORS).
- **Frontend:** 1 file duy nhất `index.html` (HTML5 + Tailwind CSS CDN + Vanilla JavaScript + Lucide Icons CDN), gồm 3 Tab (*Kiểm tra & Cấp cứu*, *Mô phỏng Nhúng Ví*, *Kho Tri Thức AI*), nút **A+ Chữ lớn** và nút **Chụp ảnh trực tiếp** trên điện thoại (`capture="environment"`).
- **AI Core:** Google Gemini API qua SDK `google-genai` (model mặc định `gemini-3.5-flash-lite`, tự động fallback sang `gemini-3.1-flash-lite` khi lỗi HTTP, JSON lỗi hoặc phản hồi rỗng, timeout cứng 30 giây).
- **Xử lý ảnh, Forensics & QR trên Windows:** `Pillow` (đọc metadata EXIF trước khi xoay/nén, phân tích ELA cho ảnh JPEG, thu nhỏ cạnh dài tối đa `1280px`, nén JPEG) + `opencv-python-headless` (`cv2.QRCodeDetector()` & phương sai Laplacian đánh giá độ nét).
- **Database:** Supabase (PostgreSQL với 2 bảng `scam_cases` và `scam_entity_hashes`) kèm cơ chế **Fallback tự động** về `knowledge_base.json` và `entity_hashes.json` cục bộ khi chưa cấu hình Supabase.

```text
antiscam-shield/
├── demo_assets/            # 3 ảnh mẫu cho nút 1-Click Demo (demo_chat.png, demo_bill.png, demo_urgent.png)
├── app.py                  # Backend FastAPI (Hybrid Risk Engine, Anti-Poisoning, SHA-256 Hash Lookup, Gemini & Supabase)
├── index.html              # Giao diện 3 Tab (Quét & Cấp cứu, Mô phỏng Nhúng Ví SDK, Kho Tri Thức AI)
├── knowledge_base.json     # 10 thủ đoạn nền tảng chuẩn tại Việt Nam (kèm status & report_count)
├── entity_hashes.json      # Dữ liệu fallback cục bộ cho 3 mã băm SHA-256 mẫu (không chứa PII thô)
├── schema.sql              # Câu lệnh SQL tạo bảng scam_cases & scam_entity_hashes + seed dữ liệu cho Supabase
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
3. **Giữ server thức 24/7 (chống ngủ đông Render Free Tier):**
   - Tạo monitor miễn phí loại **HTTP(s)** trên [UptimeRobot](https://uptimerobot.com) trỏ tới: `https://ai-antiscam-shield.onrender.com/api/health`
   - Đặt **Monitoring Interval = `5 minutes`**. Endpoint trả về HTTP `200` với JSON `{"status": "ok", "db_mode": "supabase"}` giúp instance Render không bị ngủ đông sau 15 phút không truy cập.

---

## 7. Khai báo công nghệ, tài sản có sẵn, thư viện mã nguồn mở & công cụ AI

### Tài sản có sẵn (Pre-existing Assets)
- **Bộ dữ liệu 10 thủ đoạn nền tảng & 3 mã băm SHA-256 mẫu (`knowledge_base.json`, `entity_hashes.json` & `schema.sql`):** Dữ liệu tổng hợp do đội biên soạn dựa trên các kịch bản lừa đảo trực tuyến phổ biến (giả danh Công an/VNeID, tuyển CTV, giả người thân cấp cứu, fake bill, mã QR độc hại, giả ngân hàng, giả shipper, đầu tư crypto, lừa đảo tình cảm, giả điện lực/thuế) kèm 3 dấu vân tay băm SHA-256 mẫu không chứa PII thật phục vụ mô phỏng đối chiếu cộng đồng.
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
