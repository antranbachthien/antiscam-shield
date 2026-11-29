-- ============================================================================
-- SCHEMA & DỮ LIỆU KHỞI TẠO CHO SUPABASE (POSTGRESQL)
-- Dự án: AI Anti-Scam Shield (Đội Lùm Xùm Bùm - MoMo Tech Contest 2026)
-- Hướng dẫn: Copy toàn bộ nội dung file này dán vào Supabase SQL Editor và bấm Run.
-- ============================================================================

-- 1. Tạo bảng lưu trữ Kho Tri Thức thủ đoạn lừa đảo
CREATE TABLE IF NOT EXISTS public.scam_cases (
    id BIGSERIAL PRIMARY KEY,
    title TEXT NOT NULL,
    category TEXT NOT NULL CHECK (category IN ('Giả danh', 'Tuyển dụng', 'Fake Bill & QR', 'Khác')),
    psychological_trap TEXT NOT NULL,
    red_flags JSONB NOT NULL DEFAULT '[]'::jsonb,
    prevention TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'Nền tảng' CHECK (source IN ('Nền tảng', 'Mới học')),
    status TEXT NOT NULL DEFAULT 'verified' CHECK (status IN ('verified', 'pending_review')),
    report_count INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Bổ sung cột an toàn nếu bảng scam_cases đã tồn tại từ phiên bản trước
ALTER TABLE public.scam_cases ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'verified';
ALTER TABLE public.scam_cases ADD COLUMN IF NOT EXISTS report_count INTEGER NOT NULL DEFAULT 1;

-- 2. Tắt RLS và cấp quyền cho role anon/authenticated để Backend FastAPI đọc/ghi thuận tiện trong phạm vi dự thi
-- (Lưu ý: Không lưu dữ liệu nhạy cảm PII vào bảng này nhờ cơ chế tự ẩn danh ở /api/learn)
ALTER TABLE public.scam_cases DISABLE ROW LEVEL SECURITY;
GRANT USAGE ON SCHEMA public TO anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.scam_cases TO anon, authenticated;
GRANT USAGE, SELECT ON SEQUENCE public.scam_cases_id_seq TO anon, authenticated;

-- 2b. Bảng lưu mã băm giả danh hóa HMAC-SHA256 của STK / SĐT / Tên miền nghi vấn (KHÔNG lưu dữ liệu thô PII)
-- Lưu ý: 3 thực thể mẫu cho Demo được ứng dụng tự động khởi tạo bằng ENTITY_HMAC_SECRET của máy chủ.
CREATE TABLE IF NOT EXISTS public.scam_entity_hashes (
    entity_hash TEXT PRIMARY KEY,
    entity_type TEXT NOT NULL CHECK (entity_type IN ('account', 'phone', 'domain')),
    masked_preview TEXT NOT NULL,
    report_count INTEGER NOT NULL DEFAULT 1,
    last_category TEXT NOT NULL DEFAULT 'Khác',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.scam_entity_hashes DISABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.scam_entity_hashes TO anon, authenticated;

-- 2c. Bảng tiếp nhận khiếu nại báo cáo nhầm / yêu cầu gỡ
CREATE TABLE IF NOT EXISTS public.scam_disputes (
    id BIGSERIAL PRIMARY KEY,
    dispute_code TEXT NOT NULL,
    target_type TEXT NOT NULL CHECK (target_type IN ('scam_case', 'entity_value')),
    case_id BIGINT NULL,
    entity_type TEXT NULL CHECK (entity_type IN ('account', 'phone', 'domain')),
    entity_hash TEXT NULL,
    masked_preview TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL,
    contact_note TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending_verification',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.scam_disputes DISABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.scam_disputes TO anon, authenticated;
GRANT USAGE, SELECT ON SEQUENCE public.scam_disputes_id_seq TO anon, authenticated;

-- 3. Nạp sẵn 10 thủ đoạn lừa đảo phổ biến tại Việt Nam (chỉ nạp khi bảng đang trống)
INSERT INTO public.scam_cases (title, category, psychological_trap, red_flags, prevention, source, created_at)
SELECT * FROM (
    VALUES
    (
        'Giả danh công an yêu cầu cài app VNeID giả',
        'Giả danh',
        'Đánh vào nỗi sợ vi phạm pháp luật và ép xử lý khẩn cấp qua điện thoại',
        '["Gọi video mặc quân phục từ số điện thoại cá nhân hoặc tài khoản Zalo lạ", "Gửi file APK hoặc đường link lạ ngoài CH Play/App Store để ''cập nhật định danh''", "Đe dọa giữ bí mật tuyệt đối, không được nói với gia đình hay ngân hàng"]'::jsonb,
        'Công an không làm việc và không yêu cầu cài ứng dụng qua điện thoại/Zalo. Cúp máy ngay và liên hệ trực tiếp Công an phường/xã nơi cư trú.',
        'Nền tảng',
        '2026-11-01T08:00:00Z'::timestamptz
    ),
    (
        'Tuyển cộng tác viên việc nhẹ lương cao, làm nhiệm vụ',
        'Tuyển dụng',
        'Dụ bằng lợi nhuận nhỏ ban đầu (tham lam nhẹ) rồi gài nạp tiền chuộc vốn (sunk cost)',
        '["Hứa hẹn thu nhập 500k–2 triệu/ngày chỉ bằng việc bấm like, tăng tương tác đơn hàng", "Cho rút tiền lãi nhỏ 1–2 lần đầu để tạo lòng tin tuyệt đối", "Sau đó yêu cầu nạp số tiền lớn hơn để ''làm nhiệm vụ VIP'' hoặc ''mở khóa hệ thống''"]'::jsonb,
        'Không chuyển tiền đặt cọc hay nạp tiền để nhận hoa hồng việc làm online. Dừng ngay lập tức khi bị đòi nạp thêm tiền để rút vốn.',
        'Nền tảng',
        '2026-11-01T08:01:00Z'::timestamptz
    ),
    (
        'Giả người thân hoặc bác sĩ báo cấp cứu cần chuyển tiền gấp',
        'Giả danh',
        'Lợi dụng tình cảm gia đình và sự hoảng loạn mất bình tĩnh để ép chuyển tiền ngay',
        '["Nhắn tin từ số lạ hoặc tài khoản mạng xã hội bị hack báo tin tai nạn, nhập viện", "Từ chối nghe cuộc gọi video rõ mặt hoặc viện cớ ''đang trong phòng cấp cứu, sóng yếu''", "Thúc giục chuyển tiền vào số tài khoản cá nhân mang tên người lạ"]'::jsonb,
        'Giữ bình tĩnh trong 15 giây, gọi điện trực tiếp vào số điện thoại quen của người thân hoặc gọi video xác nhận mặt trước khi chuyển tiền.',
        'Nền tảng',
        '2026-11-01T08:02:00Z'::timestamptz
    ),
    (
        'Biên lai chuyển khoản giả (Fake Bill) để lừa giao hàng hoặc mượn tiền',
        'Fake Bill & QR',
        'Tạo bằng chứng giả trực quan khiến nạn nhân chủ quan không kiểm tra số dư thật',
        '["Ảnh chụp biên lai bị mờ nhòe, lệch phông chữ, sai định dạng giờ hoặc dấu phẩy số tiền", "Viện cớ ''lệnh chuyển liên ngân hàng bị treo'' hoặc ''cuối tuần tiền về chậm''", "Thúc giục giao hàng ngay hoặc chuyển hoàn lại phần tiền ''gửi nhầm dư''"]'::jsonb,
        'Chỉ tin thông báo biến động số dư trực tiếp trong ứng dụng ngân hàng/ví điện tử của chính mình. Tuyệt đối không giao hàng hay hoàn tiền chỉ dựa trên ảnh chụp bill.',
        'Nền tảng',
        '2026-11-01T08:03:00Z'::timestamptz
    ),
    (
        'Mã QR độc hại dẫn link giả mạo hoặc chiếm quyền thiết bị',
        'Fake Bill & QR',
        'Lợi dụng thói quen quét QR nhanh gọn để đánh tráo liên kết thanh toán hoặc trang đăng nhập giả',
        '["Mã QR dán đè lên mã gốc tại quầy thanh toán hoặc gửi kèm lời mời nhận quà trúng thưởng", "Sau khi quét không mở màn hình chuyển khoản mà dẫn sang trang web tên miền lạ", "Trang web yêu cầu nhập mật khẩu ngân hàng, mã OTP hoặc tải tệp cài đặt"]'::jsonb,
        'Luôn kiểm tra kỹ tên miền URL hiển thị sau khi quét QR. Không nhập mật khẩu hay mã OTP trên bất kỳ trang web lạ nào mở ra từ mã QR.',
        'Nền tảng',
        '2026-11-01T08:04:00Z'::timestamptz
    ),
    (
        'Giả danh nhân viên ngân hàng báo khóa tài khoản hoặc nâng hạn mức',
        'Giả danh',
        'Gây lo sợ mất quyền sử dụng tiền hoặc đánh vào nhu cầu mở thẻ tín dụng, tăng hạn mức nhanh',
        '["Gọi điện báo tài khoản sắp bị khóa, dính nợ xấu hoặc cần hủy phí thường niên", "Gửi đường link giống tên ngân hàng (thêm ký tự lạ) yêu cầu xác thực thông tin", "Hỏi đọc mã OTP, số CVV mặt sau thẻ hoặc yêu cầu chuyển tiền ''kiểm tra tài khoản''"]'::jsonb,
        'Ngân hàng không bao giờ hỏi mật khẩu, mã OTP hay số CVV. Tự mở app ngân hàng chính thức hoặc gọi số tổng đài in ở mặt sau thẻ để kiểm tra.',
        'Nền tảng',
        '2026-11-01T08:05:00Z'::timestamptz
    ),
    (
        'Giả danh shipper giao hàng thu phí hoặc báo chuyển nhầm tài khoản',
        'Giả danh',
        'Lợi dụng thói quen mua sắm online bận rộn để lừa bấm link hủy đơn hoặc hoàn tiền',
        '["Gọi báo có đơn hàng vài chục nghìn đồng dù bạn không nhớ rõ, giục chuyển khoản trước", "Sau khi bạn chuyển tiền thì báo ''gửi nhầm số tài khoản đăng ký hội viên shipper'' bị trừ phí hàng tháng", "Gửi link lạ hướng dẫn ''hủy gói cước tự động'' rồi chiếm đoạt tài khoản"]'::jsonb,
        'Kiểm tra lại đơn hàng trên ứng dụng thương mại điện tử trước khi thanh toán. Không bấm vào link hủy dịch vụ do người lạ gửi qua tin nhắn.',
        'Nền tảng',
        '2026-11-01T08:06:00Z'::timestamptz
    ),
    (
        'Đầu tư chứng khoán, tiền ảo (Crypto) cam kết lợi nhuận cao bất thường',
        'Khác',
        'Kích thích lòng tham và hiệu ứng đám đông (FOMO) trong các hội nhóm kín ''thầy đọc lệnh''',
        '["Nhóm Telegram/Zalo toàn tài khoản khoe lãi khủng, tung hô ''chuyên gia tài chính''", "Mời tải app sàn giao dịch riêng không rõ giấy phép, giao diện giống sàn lớn", "Lãi hiển thị trên app tăng rất nhanh nhưng khi rút tiền bị đòi đóng ''thuế thu nhập'' hoặc ''phí xác minh''"]'::jsonb,
        'Không có kênh đầu tư hợp pháp nào cam kết lợi nhuận cố định siêu cao và không rủi ro. Không nạp thêm tiền đóng ''phí/thuế'' để rút vốn từ sàn lạ.',
        'Nền tảng',
        '2026-11-01T08:07:00Z'::timestamptz
    ),
    (
        'Lừa đảo tình cảm kết hợp dụ đầu tư (Pig Butchering)',
        'Khác',
        'Nuôi dưỡng tình cảm thân mật trong thời gian dài để xóa bỏ cảnh giác rồi dẫn dụ tài chính',
        '["Người lạ ngoại hình đẹp, thành đạt chủ động làm quen qua mạng xã hội và quan tâm dồn dập", "Luôn tìm lý do né tránh gặp mặt trực tiếp ngoài đời", "Sau vài tuần thân thiết bắt đầu rủ tham gia đầu tư, kinh doanh online hoặc nhờ chuyển hộ tiền"]'::jsonb,
        'Tuyệt đối tách bạch tình cảm mạng với tiền bạc. Không đầu tư theo lời khuyên hoặc gửi tiền cho người chỉ quen qua không gian mạng.',
        'Nền tảng',
        '2026-11-01T08:08:00Z'::timestamptz
    ),
    (
        'Giả danh nhân viên điện lực, nước hoặc cơ quan thuế dọa cắt dịch vụ',
        'Giả danh',
        'Tạo áp lực thời gian gấp (cắt điện/nước trong 2 giờ, phạt thuế) khiến nạn nhân vội làm theo',
        '["Thông báo nợ tiền điện hoặc sai thông tin thuế và dọa cắt dịch vụ ngay trong ngày", "Yêu cầu kết bạn Zalo với ''bộ phận kỹ thuật'' để gửi hóa đơn hoặc hướng dẫn thanh toán", "Gửi link cài đặt app giả mạo EVN hoặc Tổng cục Thuế để chiếm quyền điều khiển điện thoại"]'::jsonb,
        'Kiểm tra hóa đơn điện, nước qua app chính thức (EVNHANOI, EVNSPC, MoMo, app ngân hàng). Không cài app từ link người lạ gửi qua Zalo/SMS.',
        'Nền tảng',
        '2026-11-01T08:09:00Z'::timestamptz
    )
) AS seed_data(title, category, psychological_trap, red_flags, prevention, source, created_at)
WHERE NOT EXISTS (SELECT 1 FROM public.scam_cases LIMIT 1);
