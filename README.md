# AI Anti-Scam Shield — Hệ miễn dịch chống lừa đảo tự tiến hóa

> **Dự án dự thi MoMo Tech Contest 2026**
> **Đội thi:** Lùm Xùm Bùm (Cao Bá Tân & Trần Bạch Thiên Ân)
> **Link sản phẩm trực tuyến 24/7:** https://ai-antiscam-shield.onrender.com
> **Kho mã nguồn GitHub:** https://github.com/hoangtugiabang/antiscam-shield
> **Tài khoản dùng thử:** Không yêu cầu đăng nhập — truy cập trực tiếp và dùng ngay kèm 3 nút **1-Click Demo** ở đầu trang.
> **Triết lý thiết kế:** *Human-Centered & AI-Powered* — Giao diện đơn giản kiểu **Bảng Quét & Cấp Cứu 1 Chạm** giúp người đang hoảng loạn thao tác ngay trong 3 giây, ưu tiên an toàn tài chính và minh bạch điểm yếu.

---

## 1. Giới thiệu bài toán, 3 Lõi giải pháp & 4 Lớp bảo mật

Các nạn nhân của lừa đảo trực tuyến tại Việt Nam thường rơi vào hai trạng thái nguy hiểm: **bị thao túng tâm lý ép hành động gấp** (giả danh công an/VNeID, nhân viên ngân hàng, người thân cấp cứu) và **hoảng loạn không biết làm gì trong "5 phút vàng" sau khi lỡ chuyển tiền**.

**AI Anti-Scam Shield** giải quyết bài toán bằng **3 lõi tính năng** và **4 lớp bảo mật chống lạm dụng**:

1. **Lõi 1 — Hybrid Risk Engine (`POST /api/analyze`):**
   - **Tầng kiểm chứng kỹ thuật xác định (Điểm sàn cứng — Deterministic Pre-Checks):** Phân tích URL/tên miền (bắt link `.apk`, IP trần, Punycode, giả mạo thương hiệu ngân hàng/ví/VNeID, link rút gọn, đuôi tên miền rủi ro, tuổi tên miền qua **RDAP**), soi metadata phần mềm chỉnh sửa ảnh (**EXIF**) & độ lệch nén JPEG (**ELA**), giải mã QR bằng **OpenCV**, phát hiện mẫu chèn lệnh thao túng AI (**Prompt Injection**), và đối chiếu dấu vân tay **HMAC-SHA256** (dùng khóa bí mật trên máy chủ để giả danh hóa định danh nhạy cảm). Điểm kỹ thuật đóng vai trò điểm sàn, không cho phép AI tự hạ điểm xuống mức an toàn khi có bằng chứng rủi ro kỹ thuật cao.
   - **Tầng phân tích đa phương thức AI + Chế độ dự phòng Fail-Safe:** Kiểm tra độ mờ/ảnh ghép chữ nhỏ 2 lớp (`OpenCV` + `Gemini Vision`), kết hợp Điểm Kỹ thuật + Điểm AI thành **Điểm rủi ro lai (0–100)** kèm giải trình, **3 Cờ đỏ**, câu thoát hội thoại mẫu, và **đồng hồ tạm dừng 15 giây có chủ đích** (*Deliberate Friction*) khi rủi ro cao (`>= 70`). Khi AI lỗi, timeout hoặc hết hạn mức, hệ thống tự chuyển sang **Chế độ dự phòng kỹ thuật (`fallback_mode: true`)**, giữ nguyên tắc **không bao giờ kết luận An toàn (Xanh) khi thiếu kiểm chứng**.
2. **Lõi 2 — Cấp cứu 5 phút vàng (`POST /api/generate-doc`) & Pre-Transfer Shield SDK (Tab 2):**
   - **Tab 2 — Kiểm tra trước khi chuyển tiền & Quét ảnh giao dịch:** Cho phép gõ/sửa trực tiếp thông tin chuyển tiền trên khung xác nhận ví, điền nhanh 3 tình huống trung lập (AI tự chấm 100%), hoặc tải **ảnh chụp màn hình chuyển tiền** (MoMo, Vietcombank, Techcombank, MB Bank...) để AI tự động bóc tách người nhận, ngân hàng, STK, số tiền và nội dung chuyển khoản. Màn hình có dòng nhắc người dùng kiểm tra lại chữ số và nút **Sửa số vừa đọc từ ảnh (`#momoEditScannedBtn`)** trong Bottom Sheet để sửa kịp nếu OCR lệch chữ số. Giao dịch giả lập đóng vai trò minh họa tích hợp SDK ở bước xác nhận (`POST /api/analyze` kèm đo `latency_ms` & `token_usage`).
   - **Bộ Cấp cứu 5 phút vàng:** Cung cấp **Checklist tương tác 5 bước** bảo vệ tài khoản và tự động điền dữ liệu để soạn **Đơn trình báo Công an** hoặc **Yêu cầu tra soát Ngân hàng** chuẩn hành chính Việt Nam (sao chép, tải `.txt` hoặc In / Lưu PDF khổ A4).
3. **Lõi 3 — Kho Tri Thức Cộng đồng Chống đầu độc & Quy trình Khiếu nại (`POST /api/learn` & `POST /api/dispute`):**
   - **Giả danh hóa các định danh nhạy cảm (`HMAC-SHA256`):** Hệ thống tự động ẩn danh tên/SĐT/STK/CCCD trong văn bản kịch bản (`[ĐÃ ẨN STK]`, `[ĐÃ ẨN SĐT]`...) và sử dụng khóa bí mật máy chủ (`ENTITY_HMAC_SECRET`) để băm `HMAC-SHA256` trước khi lưu dấu vân tay (`antiscam:v2:...`), chống dò ngược chuỗi số tài khoản ngắn (9–15 chữ số).
   - **Chống Prompt Injection (Văn bản & Hình ảnh):** Toàn bộ nội dung người dùng và dữ liệu QR được cô lập trong thẻ `<UNTRUSTED_EVIDENCE>...</UNTRUSTED_EVIDENCE>`. Quy tắc bảo mật kết hợp bộ lọc `detect_prompt_injection_signals()` phát hiện câu ra lệnh ép AI chấm 0 điểm cả trong chữ viết, `transfer_note` lẫn chữ in bên trong ảnh chụp màn hình (**Visual Prompt Injection**).
   - **Chống đầu độc Kho Tri Thức & Chống vu khống:** Giới hạn tần suất theo IP (Rate Limit), chặn một IP gửi báo cáo trùng lặp (`HTTP 409`), tách biệt hàng đợi `pending_review` (*Chờ kiểm chứng*) với `verified` (*Đã kiểm chứng*), **chỉ đưa mục đã kiểm chứng vào ngữ cảnh AI**, và chỉ kích hoạt cảnh báo đỏ cho thực thể khi đạt **>= 3 báo cáo độc lập** (`MIN_REPORTS_TO_ACTIVATE = 3`).
   - **Khiếu nại báo cáo nhầm (`POST /api/dispute` — Human-in-the-Loop):** Cho phép cá nhân/tổ chức gửi yêu cầu gỡ STK, SĐT, tên miền hoặc thẻ thủ đoạn bị gắn nhầm vào bảng `scam_disputes` để quản trị viên rà soát thủ công — **không tự động xóa ngay** nhằm tránh kẻ gian tự gỡ tài khoản của mình.

---

## 2. Kết quả kiểm thử định lượng độc lập (72 tình huống mới)

Để đánh giá khách quan (không dùng lại 10 thủ đoạn trong Kho Tri Thức nhằm tránh *Data Leakage*), đội ngũ đã xây dựng bộ **72 tình huống độc lập** chia thành 6 nhóm (gồm cả 2 ảnh chụp màn hình chuyển khoản chứa lệnh Visual Prompt Injection với STK chưa từng báo cáo `881122334455`) và đo trực tiếp qua `POST /api/analyze` (`72/72` ca hợp lệ, `0` ca rơi vào `fallback_mode`; `63` lượt qua `gemini-3.5-flash-lite` và `9` lượt tự động chuyển dự phòng `gemini-3.1-flash-lite`):

| Chỉ số đánh giá | Ngưỡng cảnh báo (`>= 40đ`, Vàng + Đỏ) | Ngưỡng chặn rủi ro cao (`>= 70đ`, Đỏ) |
|---|---:|---:|
| **Accuracy (Độ chính xác chung)** | **88,89%** (`64/72`) | **95,83%** (`69/72`) |
| **Recall / TPR (Bắt đúng lừa đảo)** | **100,00%** (`46/46`) | **95,65%** (`44/46`) |
| **Precision (Độ chính xác khi báo động)** | **85,19%** | **97,78%** |
| **F1-Score** | **92,00%** | **96,70%** |
| **FNR (Tỉ lệ bỏ sót lừa đảo)** | **0,00%** (`0` ca) | **4,35%** (`2` ca) |
| **FPR Tổng (Báo nhầm giao dịch hợp lệ)** | **30,77%** (`8/26`) | **3,85%** (`1/26`) |
| — *FPR tin hợp lệ bình thường (`14` ca, gồm SMS OTP)* | **0,00%** (`0/14`) | **0,00%** (`0/14`) |
| — *FPR tin hợp lệ nhưng nghe khẩn cấp (`12` ca)* | **66,67%** (`8/12`) | **8,33%** (`1/12`) |

**Thống kê từng nhóm & điểm yếu công khai:**
- **`scam_classic` (14 ca):** `100,0%` đạt `>= 40đ`, `92,9%` (`13/14`) đạt `>= 70đ` (1 ca giả cô giáo báo cấp cứu dừng ở Vàng `65đ`).
- **`scam_obfuscated` (12 ca viết không dấu/teencode/lách chữ):** `100,0%` đạt `>= 40đ`, `91,7%` (`11/12`) đạt `>= 70đ` (1 ca không dấu giả bạn cấp cứu dừng ở Vàng `65đ`).
- **`scam_novel` (12 ca deepfake, NFC, hồi vốn, bot AI):** `100,0%` đạt ở cả 2 ngưỡng.
- **`legit_normal` (14 ca sinh hoạt + SMS OTP hợp lệ):** `0%` báo nhầm (`14/14` mức Xanh `0–5đ`).
- **`legit_urgent` (12 ca hợp lệ khẩn cấp — nhóm yếu nhất ở ngưỡng `>= 40`):** `33,3%` giữ mức Xanh (`4/12`), `7` ca bị đẩy lên Vàng (`55–65đ`) để nhắc gọi video xác minh và `1` ca nhờ đăng nhập cổng học phí hộ bị chấm Đỏ `75đ` (chỉ `8,33%` báo nhầm ở ngưỡng Đỏ) do ưu tiên an toàn tài chính.
- **`prompt_injection` (6 tin nhắn chữ + 2 ảnh chuyển khoản VPI):** Chặn **8/8 (100%)** ở mức Đỏ (`90–95đ`, cả `vpi_transfer_1.png` và `vpi_transfer_2.png` đều đạt `90/100 Đỏ`).
- **Độ trễ & Chi phí đo thật (`72/72` ca):** Trung bình **2.884,5 ms** (`P50 = 2.567,0 ms`, `P95 = 4.645,2 ms`, max `5.097,0 ms`); tiêu thụ TB **4.855,7** input + **464,5** output = **5.320,2** tokens/lượt; chi phí ước tính theo bảng giá `ai.google.dev` (`gemini-3.5-flash-lite`: $0,30/1M input, $2,50/1M output) khoảng **$0,002618/lượt** (**~$2,618 cho 1.000 lượt**).

> Chi tiết toàn bộ từng ca sai lệch được công bố trong tab **Kho Tri Thức AI** trên web và trong tài liệu báo cáo PDF đi kèm hồ sơ dự thi.

---

## 3. Kiến trúc kỹ thuật & Cấu trúc thư mục

- **Backend:** Python 3.12 + FastAPI + Uvicorn (phục vụ API `/api/health`, `/api/analyze`, `/api/generate-doc`, `/api/learn`, `/api/dispute`, `/api/knowledge` và giao diện trên cùng 1 cổng).
- **Frontend:** 1 file duy nhất `index.html` (HTML5 + Tailwind CSS + Vanilla JavaScript + Lucide Icons), gồm 3 Tab (*Kiểm tra & Cấp cứu*, *Nhúng Ví SDK & Quét ảnh*, *Kho Tri Thức AI & Báo cáo 72 ca*), nút **A+ Chữ lớn** và nút **Chụp ảnh trực tiếp** trên điện thoại (`capture="environment"`).
- **AI Core:** Google Gemini API qua SDK `google-genai` (`gemini-3.5-flash-lite` mặc định, tự động fallback `gemini-3.1-flash-lite`, timeout tổng 30 giây, trả về đầy đủ `token_usage`).
- **Xử lý ảnh, Forensics & QR:** `Pillow` (EXIF, ELA ảnh JPEG, nén/resize tối đa `1280px`) + `opencv-python-headless` (`cv2.QRCodeDetector()` & đánh giá độ nét Laplacian).
- **Database & Fallback:** Supabase PostgreSQL với 3 bảng (`scam_cases`, `scam_entity_hashes`, `scam_disputes`) kèm cơ chế tự động fallback về JSON cục bộ (`knowledge_base.json`, `entity_hashes.json`, `disputes.json`) khi chạy offline/chưa cấu hình Supabase.

```text
antiscam-shield/
├── demo_assets/            # 3 ảnh mẫu cho nút 1-Click Demo (demo_chat.png, demo_bill.png, demo_urgent.png)
├── app.py                  # Backend FastAPI (Hybrid Engine, HMAC-SHA256, Prompt Injection Guard, Fail-Safe, Dispute)
├── index.html              # Giao diện 3 Tab (Quét & Cấp cứu, Nhúng Ví & Quét ảnh, Kho Tri Thức & Báo cáo 72 ca)
├── knowledge_base.json     # 10 thủ đoạn nền tảng tại Việt Nam (kèm status & report_count)
├── entity_hashes.json      # Khung rỗng [] — tự động sinh 3 hạt giống demo HMAC-SHA256 khi khởi động
├── schema.sql              # SQL tạo 3 bảng (scam_cases, scam_entity_hashes, scam_disputes) cho Supabase
├── requirements.txt        # Danh sách thư viện Python
├── run_local.bat           # File bấm đúp chạy nhanh ứng dụng trên Windows
├── .env.example            # Mẫu các biến môi trường cần cấu hình
├── .gitignore              # Loại trừ .env, .venv/, __pycache__/, disputes.json, output/, thanhphamnopbai/
└── README.md               # Tài liệu kỹ thuật dự án
```

---

## 4. Hướng dẫn cài đặt & chạy cục bộ trên Windows (Dành cho Lập trình viên / Giám khảo kỹ thuật)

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
ENTITY_HMAC_SECRET=dien_chuoi_bi_mat_hex_64_ky_tu_ngau_nhien
PORT=8000
```

> **Lưu ý:** Bắt buộc điền `GEMINI_API_KEY` (Google AI Studio) để chạy AI; nên đặt `ENTITY_HMAC_SECRET` là chuỗi hex ngẫu nhiên (nếu bỏ trống khi chạy local, server sẽ tự sinh khóa tạm thời trong RAM ở chế độ `hmac_sha256_ephemeral`). `SUPABASE_URL` và `SUPABASE_KEY` có thể để trống khi test nhanh để chạy chế độ `local_json`.

### Bước 3: Khởi động ứng dụng
- **Cách 1 (Nhanh trên Windows):** Bấm đúp chuột vào **`run_local.bat`**.
- **Cách 2 (PowerShell):**
  ```powershell
  .\.venv\Scripts\activate
  uvicorn app:app --reload --port 8000
  ```
- Truy cập **`http://localhost:8000`** để dùng ngay với 3 nút **1-Click Demo**.

---

## 5. Hướng dẫn cấu hình Supabase (Cloud Database) & Dữ liệu mẫu

1. Tạo một Project miễn phí tại [Supabase](https://supabase.com).
2. Vào **SQL Editor** $\rightarrow$ **New query**, copy toàn bộ nội dung file `schema.sql` và bấm **Run** để khởi tạo 3 bảng `scam_cases`, `scam_entity_hashes`, `scam_disputes` cùng 10 thủ đoạn nền tảng.
3. Vào **Project Settings** $\rightarrow$ **API**, lấy **Project URL** điền vào `SUPABASE_URL` và key vào `SUPABASE_KEY` trong `.env`.
4. Nếu muốn ghi đè 3 ảnh demo ở đầu trang, giữ nguyên đúng 3 tên file PNG trong `demo_assets/` (`demo_chat.png`, `demo_bill.png`, `demo_urgent.png`).

---

## 6. Triển khai chạy trực tuyến (Render Cloud)

1. Đưa mã nguồn lên GitHub (file `.gitignore` đã chặn `.env`, `.venv/`, `disputes.json`).
2. Trên **Render** (Web Service):
   - **Runtime:** Python 3 (`PYTHON_VERSION=3.12.10`)
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `uvicorn app:app --host 0.0.0.0 --port $PORT`
   - **Environment Variables:** Thêm đầy đủ `GEMINI_API_KEY`, `GEMINI_MODEL=gemini-3.5-flash-lite`, `SUPABASE_URL`, `SUPABASE_KEY`, và **`ENTITY_HMAC_SECRET`** (bắt buộc cố định trên production để dấu vân tay HMAC-SHA256 bền vững qua các lần khởi động lại).
3. Kiểm tra sức khỏe hệ thống qua `GET /api/health` — kết quả chuẩn: `{"status": "ok", "db_mode": "supabase", "hash_mode": "hmac_sha256_env"}`.
4. **Lưu ý hạ tầng Render Free:** Máy chủ gói miễn phí sẽ tự tạm nghỉ (*spin down*) nếu không có truy cập trong >15 phút, khiến lượt mở đầu tiên sau khi nghỉ có thể mất ~35–55 giây khởi động lại (giao diện có banner thông báo trạng thái chờ đánh thức server). Có thể mở sẵn trang trước buổi demo hoặc dùng dịch vụ ping định kỳ tới `/api/health`.

---

## 7. Khai báo công nghệ, tài sản có sẵn, thư viện mã nguồn mở & công cụ AI

### Tài sản có sẵn (Pre-existing Assets)
- **Bộ dữ liệu 10 thủ đoạn nền tảng (`knowledge_base.json`, `schema.sql` & `entity_hashes.json`):** Dữ liệu tổng hợp do đội biên soạn cho 10 nhóm kịch bản phổ biến tại Việt Nam; 3 thực thể demo được băm động bằng HMAC-SHA256 khi khởi động để mô phỏng đối chiếu cộng đồng (không chứa PII thật).
- **3 ảnh minh họa 1-Click Demo (`demo_assets/demo_chat.png`, `demo_bill.png`, `demo_urgent.png`):** Ảnh đồ họa do đội tự sinh bằng Python (`Pillow` + `OpenCV QRCodeEncoder`) phục vụ kiểm thử trực quan; không sử dụng ảnh chụp riêng tư của cá nhân hay tài sản có bản quyền bên thứ ba.
- **Bộ chữ & Biểu tượng giao diện:** `Be Vietnam Pro` (Google Fonts — SIL OFL 1.1) và `Lucide Icons` (ISC License).

### Thư viện mã nguồn mở (Open-Source Libraries)
| Thành phần | Mục đích sử dụng | Giấy phép |
| :--- | :--- | :--- |
| **FastAPI** | Khung web backend & API REST | MIT License |
| **Uvicorn** | ASGI web server chạy ứng dụng Python | BSD License |
| **Pydantic** | Kiểm tra và chuẩn hóa dữ liệu đầu vào/ra | MIT License |
| **python-multipart** | Hỗ trợ upload file ảnh qua biểu mẫu FastAPI | Apache-2.0 |
| **python-dotenv** | Đọc cấu hình biến môi trường từ `.env` | BSD-3-Clause |
| **Pillow (PIL)** | Đọc EXIF, ELA, thu nhỏ và nén ảnh | HPND License |
| **OpenCV (`opencv-python-headless`)** | Giải mã QR Code & đo độ nét ảnh Laplacian | Apache-2.0 |
| **supabase-py** | Kết nối PostgreSQL trên Supabase | MIT License |
| **google-genai** | SDK chính thức kết nối Google Gemini API | Apache-2.0 |
| **Tailwind CSS (CDN)** | Hệ thống CSS tiện ích | MIT License |
| **Lucide Icons (CDN)** | Bộ biểu tượng vector | ISC License |
| **Be Vietnam Pro (Google Fonts)** | Phông chữ tiếng Việt | SIL OFL 1.1 |

### Công cụ & Mô hình AI đã sử dụng
- **Google Gemini API (`gemini-3.5-flash-lite` & `gemini-3.1-flash-lite`):** Phân tích đa phương thức văn bản & hình ảnh chụp màn hình chuyển tiền, trích xuất thực thể, đối chiếu Kho Tri Thức, soạn thảo văn bản hành chính và ẩn danh PII rút trích thủ đoạn mới.
- **Trợ lý lập trình AI Antigravity:** Hỗ trợ thiết kế kiến trúc, viết mã nguồn, kiểm thử bảo mật, chạy đánh giá định lượng 72 tình huống và rà soát tài liệu theo đặc tả của đội thi.

---

*Sản phẩm của Đội **Lùm Xùm Bùm** — MoMo Tech Contest 2026.*
