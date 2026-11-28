"""
Backend FastAPI cho ứng dụng AI Anti-Scam Shield (MoMo Tech Contest 2026).
Đội Lùm Xùm Bùm — Gồm 5 nhóm API:
- GET / & /demo_assets: Phục vụ Frontend và ảnh mẫu
- GET /api/health: Kiểm tra trạng thái server & chế độ CSDL
- GET /api/knowledge: Lấy Kho Tri Thức (Supabase + Fallback JSON)
- POST /api/analyze: Nén ảnh Pillow, giải mã QR OpenCV, phân tích rủi ro bằng Gemini
- POST /api/generate-doc: Soạn Đơn trình báo Công an / Yêu cầu tra soát Ngân hàng
- POST /api/learn: Ẩn danh PII và lưu thủ đoạn mới vào Kho Tri Thức
"""

import asyncio
import io
import json
import logging
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import cv2
import numpy as np
import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from google import genai
from google.genai import errors as genai_errors
from google.genai import types as genai_types
from PIL import Image, ImageOps
from pydantic import BaseModel, Field
from supabase import Client, create_client

# Nạp các biến môi trường từ file .env
load_dotenv()

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("antiscam_shield")

BASE_DIR = Path(__file__).resolve().parent
INDEX_FILE = BASE_DIR / "index.html"
KNOWLEDGE_FILE = BASE_DIR / "knowledge_base.json"
DEMO_ASSETS_DIR = BASE_DIR / "demo_assets"
DEMO_ASSETS_DIR.mkdir(parents=True, exist_ok=True)

SUPABASE_URL = os.getenv("SUPABASE_URL", "").strip()
SUPABASE_KEY = os.getenv("SUPABASE_KEY", "").strip()

MAX_IMAGE_BYTES = 10 * 1024 * 1024  # 10MB
MAX_IMAGE_SIDE = 1280
MIN_IMAGE_DIM = 120
BLUR_LAPLACIAN_THRESHOLD = 12.0
GEMINI_TIMEOUT_SEC = 30.0
GEMINI_TIMEOUT_MS = 30000

ALLOWED_IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp"}
ALLOWED_CONTENT_TYPES = {"image/jpeg", "image/jpg", "image/png", "image/webp"}
ALLOWED_DEMOS = {
    "demo_chat": "demo_chat.png",
    "demo_bill": "demo_bill.png",
    "demo_urgent": "demo_urgent.png",
}
VALID_CATEGORIES = ("Giả danh", "Tuyển dụng", "Fake Bill & QR", "Khác")

_local_file_lock = threading.Lock()


def init_supabase_client() -> Client | None:
    """Khởi tạo kết nối Supabase nếu đã cấu hình đủ URL và KEY trong .env."""
    if not SUPABASE_URL or not SUPABASE_KEY:
        logger.info("Chưa cấu hình SUPABASE_URL/SUPABASE_KEY -> Dùng fallback knowledge_base.json.")
        return None
    try:
        client = create_client(SUPABASE_URL, SUPABASE_KEY)
        logger.info("Đã khởi tạo kết nối Supabase thành công.")
        return client
    except Exception as exc:
        logger.warning("Không thể kết nối Supabase (%s) -> Chuyển sang fallback JSON cục bộ.", exc)
        return None


supabase_client: Client | None = init_supabase_client()

app = FastAPI(
    title="AI Anti-Scam Shield",
    description="Hệ miễn dịch chống lừa đảo tự tiến hóa — Đội Lùm Xùm Bùm (MoMo Tech Contest 2026)",
    version="1.0.0",
)

# Phục vụ thư mục ảnh mẫu trên cùng 1 cổng để tránh lỗi CORS
app.mount("/demo_assets", StaticFiles(directory=str(DEMO_ASSETS_DIR)), name="demo_assets")


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Bắt mọi lỗi không lường trước để không bao giờ lộ stack trace ra giao diện."""
    logger.exception("Lỗi hệ thống tại %s: %s", request.url.path, exc)
    return JSONResponse(
        status_code=500,
        content={"detail": "Hệ thống gặp sự cố tạm thời, vui lòng thử lại sau vài giây."},
    )


# ==============================================================================
# CÁC MODEL PYDANTIC CHO REQUEST JSON
# ==============================================================================
class GenerateDocRequest(BaseModel):
    doc_type: Literal["police_report", "bank_dispute"]
    evidence_text: str = Field(default="")
    extracted_text: str = Field(default="")
    extracted_entities: dict[str, Any] | None = Field(default=None)
    analysis_summary: str = Field(default="")


class LearnRequest(BaseModel):
    evidence_text: str = Field(default="")
    extracted_text: str = Field(default="")
    extracted_entities: dict[str, Any] | None = Field(default=None)
    analysis_result: dict[str, Any] = Field(default_factory=dict)
    is_missed_report: bool = Field(default=False)
    user_reason: str = Field(default="")


# ==============================================================================
# QUẢN LÝ KHO TRI THỨC (SUPABASE + FALLBACK JSON)
# ==============================================================================
def load_local_knowledge() -> list[dict[str, Any]]:
    """Đọc danh sách thủ đoạn từ file knowledge_base.json và sắp xếp mới nhất lên đầu."""
    with _local_file_lock:
        if not KNOWLEDGE_FILE.exists():
            return []
        try:
            with KNOWLEDGE_FILE.open("r", encoding="utf-8") as file:
                data = json.load(file)
            if not isinstance(data, list):
                return []
            return sorted(data, key=lambda item: str(item.get("created_at", "")), reverse=True)
        except Exception as exc:
            logger.error("Lỗi đọc file knowledge_base.json: %s", exc)
            return []


def fetch_knowledge_items() -> tuple[list[dict[str, Any]], str]:
    """
    Lấy Kho Tri Thức từ Supabase; nếu chưa cấu hình hoặc lỗi mạng thì fallback về JSON cục bộ.
    Trả về (danh_sách_thủ_đoạn, chế_độ_csdl).
    """
    if supabase_client is not None:
        try:
            response = (
                supabase_client.table("scam_cases")
                .select("*")
                .order("created_at", desc=True)
                .execute()
            )
            items = response.data or []
            return items, "supabase"
        except Exception as exc:
            logger.warning("Truy vấn Supabase thất bại (%s) -> Fallback sang knowledge_base.json.", exc)

    return load_local_knowledge(), "local_json"


def save_local_knowledge_case(payload: dict[str, Any]) -> dict[str, Any]:
    """Lưu thêm 1 thủ đoạn mới vào knowledge_base.json mà không làm mất dữ liệu gốc."""
    with _local_file_lock:
        items: list[dict[str, Any]] = []
        if KNOWLEDGE_FILE.exists():
            try:
                with KNOWLEDGE_FILE.open("r", encoding="utf-8") as file:
                    loaded = json.load(file)
                if isinstance(loaded, list):
                    items = loaded
            except Exception as exc:
                logger.warning("Không đọc được knowledge_base.json cũ (%s), tạo danh sách mới.", exc)

        numeric_ids = [
            int(item["id"])
            for item in items
            if isinstance(item, dict) and str(item.get("id", "")).isdigit()
        ]
        next_id = max(numeric_ids, default=0) + 1
        new_item = {
            "id": next_id,
            "title": payload["title"],
            "category": payload["category"],
            "psychological_trap": payload["psychological_trap"],
            "red_flags": payload["red_flags"],
            "prevention": payload["prevention"],
            "source": "Mới học",
            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        items.append(new_item)

        with KNOWLEDGE_FILE.open("w", encoding="utf-8") as file:
            json.dump(items, file, ensure_ascii=False, indent=2)

        return new_item


def save_knowledge_case(payload: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Ưu tiên lưu thủ đoạn mới lên Supabase, tự fallback sang knowledge_base.json nếu lỗi."""
    db_payload = {
        "title": payload["title"],
        "category": payload["category"],
        "psychological_trap": payload["psychological_trap"],
        "red_flags": payload["red_flags"],
        "prevention": payload["prevention"],
        "source": "Mới học",
    }
    if supabase_client is not None:
        try:
            response = supabase_client.table("scam_cases").insert(db_payload).execute()
            if response.data and isinstance(response.data, list):
                return response.data[0], "supabase"
        except Exception as exc:
            logger.warning("Ghi Supabase thất bại (%s) -> Fallback lưu sang knowledge_base.json.", exc)

    saved_local = save_local_knowledge_case(db_payload)
    return saved_local, "local_json"


# ==============================================================================
# XỬ LÝ ẢNH (PILLOW) & GIẢI MÃ QR (OPENCV - TƯƠNG THÍCH WINDOWS)
# ==============================================================================
def decode_qr_from_pil(rgb_image: Image.Image) -> str | None:
    """
    Giải mã QR trực tiếp từ ảnh RGB trong bộ nhớ bằng cv2.QRCodeDetector()
    (tránh lỗi đường dẫn Unicode trên Windows và không dùng pyzbar).
    """
    try:
        bgr = np.array(rgb_image)[:, :, ::-1].copy()
        detector = cv2.QRCodeDetector()

        data, _, _ = detector.detectAndDecode(bgr)
        if data and data.strip():
            return data.strip()

        ok, decoded_info, _, _ = detector.detectAndDecodeMulti(bgr)
        if ok and decoded_info:
            non_empty = [item.strip() for item in decoded_info if item and item.strip()]
            if non_empty:
                return " | ".join(non_empty)

        # Thử lại trên ảnh xám cân bằng ngưỡng Otsu cho mã QR chụp mờ/chụp màn hình
        gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
        _, thresh = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
        data_thresh, _, _ = detector.detectAndDecode(thresh)
        if data_thresh and data_thresh.strip():
            return data_thresh.strip()
    except Exception as exc:
        logger.warning("OpenCV QRCodeDetector không giải mã được QR: %s", exc)

    return None


def assess_image_sharpness(rgb_image: Image.Image) -> dict[str, Any]:
    """
    Đánh giá độ nét và bố cục của ảnh bằng độ phân giải tối thiểu, tỷ lệ khung hình
    và phương sai Laplacian (OpenCV). Tránh báo nhầm ảnh nét nhưng chặn nhanh ảnh quá mờ nhòe / vỡ nét.
    """
    width, height = rgb_image.size
    aspect_ratio = max(width, height) / max(1, min(width, height))
    is_wide_collage = aspect_ratio >= 2.2 and min(width, height) < 520

    if min(width, height) < MIN_IMAGE_DIM:
        return {
            "is_too_blurry": True,
            "blur_score": 0.0,
            "is_wide_collage": is_wide_collage,
            "note": (
                "Độ phân giải ảnh quá thấp (ảnh quá nhỏ) nên AI không thể đọc rõ nội dung chi tiết. "
                "Vui lòng gửi lại ảnh rõ nét hơn."
            ),
        }

    try:
        gray = cv2.cvtColor(np.array(rgb_image), cv2.COLOR_RGB2GRAY)
        scale = min(1.0, float(MAX_IMAGE_SIDE) / float(max(width, height)))
        if scale < 1.0:
            gray = cv2.resize(gray, (max(1, int(width * scale)), max(1, int(height * scale))))
        lap_var = float(cv2.Laplacian(gray, cv2.CV_64F).var())
    except Exception as exc:
        logger.warning("Không đo được độ nét ảnh (%s) -> bỏ qua kiểm tra OpenCV.", exc)
        return {"is_too_blurry": False, "blur_score": None, "is_wide_collage": False, "note": None}

    if lap_var < BLUR_LAPLACIAN_THRESHOLD:
        return {
            "is_too_blurry": True,
            "blur_score": round(lap_var, 2),
            "is_wide_collage": is_wide_collage,
            "note": (
                "Hình ảnh tải lên quá mờ nhòe, không đủ độ nét để AI đọc chữ, số tài khoản hoặc chi tiết biên lai. "
                "Vui lòng chụp/gửi lại ảnh rõ nét hơn."
            ),
        }

    return {
        "is_too_blurry": False,
        "blur_score": round(lap_var, 2),
        "is_wide_collage": is_wide_collage,
        "note": None,
    }


def validate_and_process_image(
    raw_bytes: bytes,
    filename: str | None = None,
    content_type: str | None = None,
) -> tuple[bytes, str | None, dict[str, Any]]:
    """
    Kiểm tra định dạng & dung lượng ảnh (<= 10MB, JPG/PNG/WEBP),
    đo độ nét + quét QR trước khi nén, rồi thu nhỏ cạnh dài nhất <= 1024px và nén JPEG.
    """
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Tệp hình ảnh bị rỗng. Vui lòng chọn lại ảnh hợp lệ.")

    if len(raw_bytes) > MAX_IMAGE_BYTES:
        raise HTTPException(
            status_code=400,
            detail="Ảnh tải lên vượt quá giới hạn 10MB. Vui lòng chọn ảnh có dung lượng nhỏ hơn.",
        )

    if filename:
        ext = Path(filename).suffix.lower()
        if ext and ext not in ALLOWED_IMAGE_EXTENSIONS:
            raise HTTPException(
                status_code=400,
                detail="Định dạng ảnh không hợp lệ. Hệ thống chỉ chấp nhận ảnh JPG, PNG hoặc WEBP.",
            )

    if content_type:
        ct = content_type.split(";")[0].strip().lower()
        if ct and ct not in ALLOWED_CONTENT_TYPES and ct != "application/octet-stream":
            raise HTTPException(
                status_code=400,
                detail="Định dạng ảnh không hợp lệ. Hệ thống chỉ chấp nhận ảnh JPG, PNG hoặc WEBP.",
            )

    try:
        img = Image.open(io.BytesIO(raw_bytes))
        img.load()
    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail="Không thể đọc tệp hình ảnh. Vui lòng kiểm tra lại định dạng JPG, PNG hoặc WEBP.",
        ) from exc

    if img.format not in {"JPEG", "PNG", "WEBP"}:
        raise HTTPException(
            status_code=400,
            detail="Định dạng ảnh không được hỗ trợ. Vui lòng dùng ảnh JPG, PNG hoặc WEBP.",
        )

    # Chuẩn hóa hướng xoay EXIF và chuyển sang RGB nền trắng nếu có kênh trong suốt
    img = ImageOps.exif_transpose(img)
    if img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info):
        rgba = img.convert("RGBA")
        background = Image.new("RGB", rgba.size, (255, 255, 255))
        background.paste(rgba, mask=rgba.split()[3])
        rgb_img = background
    else:
        rgb_img = img.convert("RGB")

    # Đo độ nét và quét mã QR trên ảnh gốc trước khi nén/thu nhỏ
    quality_info = assess_image_sharpness(rgb_img)
    qr_content = decode_qr_from_pil(rgb_img)

    # Thu nhỏ ảnh cạnh dài nhất tối đa 1280px để giữ độ nét chữ cho ảnh chụp màn hình & tối ưu tốc độ
    if max(rgb_img.size) > MAX_IMAGE_SIDE:
        rgb_img.thumbnail((MAX_IMAGE_SIDE, MAX_IMAGE_SIDE), Image.Resampling.LANCZOS)

    output_buffer = io.BytesIO()
    rgb_img.save(output_buffer, format="JPEG", quality=85, optimize=True)
    return output_buffer.getvalue(), qr_content, quality_info


# ==============================================================================
# TƯƠNG TÁC GOOGLE GEMINI API (SDK MỚI google-genai, ÉP JSON, TIMEOUT 25S)
# ==============================================================================
def clean_and_parse_json(raw_text: str) -> dict[str, Any]:
    """Làm sạch markdown code fence (nếu có) và parse chuỗi JSON từ Gemini."""
    if not raw_text or not raw_text.strip():
        raise ValueError("Phản hồi từ AI rỗng.")

    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"\s*```$", "", cleaned)
        cleaned = cleaned.strip()

    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        parsed = json.loads(cleaned[start : end + 1])
        if isinstance(parsed, dict):
            return parsed

    raise ValueError("Không thể phân tích JSON hợp lệ từ phản hồi AI.")


FALLBACK_GEMINI_MODELS = ("gemini-3.5-flash-lite", "gemini-3.1-flash-lite")
GEMINI_ATTEMPT_TIMEOUT_MS = 12000

GEMINI_SAFETY_SETTINGS = [
    genai_types.SafetySetting(
        category=genai_types.HarmCategory.HARM_CATEGORY_HARASSMENT,
        threshold=genai_types.HarmBlockThreshold.BLOCK_NONE,
    ),
    genai_types.SafetySetting(
        category=genai_types.HarmCategory.HARM_CATEGORY_HATE_SPEECH,
        threshold=genai_types.HarmBlockThreshold.BLOCK_NONE,
    ),
    genai_types.SafetySetting(
        category=genai_types.HarmCategory.HARM_CATEGORY_SEXUALLY_EXPLICIT,
        threshold=genai_types.HarmBlockThreshold.BLOCK_NONE,
    ),
    genai_types.SafetySetting(
        category=genai_types.HarmCategory.HARM_CATEGORY_DANGEROUS_CONTENT,
        threshold=genai_types.HarmBlockThreshold.BLOCK_NONE,
    ),
    genai_types.SafetySetting(
        category=genai_types.HarmCategory.HARM_CATEGORY_CIVIC_INTEGRITY,
        threshold=genai_types.HarmBlockThreshold.BLOCK_NONE,
    ),
]


class GeminiEmptyResponseError(Exception):
    """Lỗi xảy ra khi toàn bộ model Gemini dự phòng đều trả về phản hồi rỗng hoặc không đọc được."""


def _extract_gemini_text(response: Any) -> tuple[str, str]:
    """
    Trích xuất text an toàn từ phản hồi Gemini, đồng thời thu thập thông tin chẩn đoán
    (block_reason, finish_reason) để ghi log và fallback khi phản hồi bị rỗng/bị lọc.
    """
    text = ""
    try:
        raw = getattr(response, "text", None)
        if isinstance(raw, str):
            text = raw.strip()
    except Exception:
        text = ""

    candidates = getattr(response, "candidates", None) or []
    if not text and candidates:
        parts_text: list[str] = []
        for cand in candidates:
            content = getattr(cand, "content", None)
            parts = getattr(content, "parts", None) or []
            for part in parts:
                if getattr(part, "thought", False):
                    continue
                part_text = getattr(part, "text", None)
                if isinstance(part_text, str) and part_text.strip():
                    parts_text.append(part_text.strip())
            if parts_text:
                break
        text = "\n".join(parts_text).strip()

    diag_parts: list[str] = []
    prompt_feedback = getattr(response, "prompt_feedback", None)
    block_reason = getattr(prompt_feedback, "block_reason", None)
    if block_reason:
        diag_parts.append(f"block_reason={block_reason}")
    if candidates:
        finish_reason = getattr(candidates[0], "finish_reason", None)
        if finish_reason:
            diag_parts.append(f"finish_reason={finish_reason}")
    elif not block_reason:
        diag_parts.append("no_candidates")

    return text, ", ".join(diag_parts)


async def call_gemini_json(
    prompt_parts: list[Any],
    system_instruction: str,
    temperature: float = 0.2,
    raise_on_empty: bool = False,
) -> dict[str, Any]:
    """
    Gọi Google Gemini API với timeout tổng 30 giây, cấu hình safety phù hợp cho nội dung
    chống lừa đảo và tự động fallback cả khi model lỗi HTTP, trả rỗng hoặc JSON lỗi.
    """
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    configured_model = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip() or "gemini-3.5-flash-lite"
    candidate_models = list(dict.fromkeys([configured_model, *FALLBACK_GEMINI_MODELS]))
    attempt_plan: list[tuple[str, bool]] = [(m, True) for m in candidate_models] + [
        (candidate_models[-1], False)
    ]

    if not api_key:
        raise HTTPException(
            status_code=503,
            detail="Chưa cấu hình GEMINI_API_KEY trong file .env. Vui lòng thêm khóa API và khởi động lại server.",
        )

    def _invoke_sync() -> dict[str, Any]:
        client = genai.Client(
            api_key=api_key,
            http_options=genai_types.HttpOptions(
                timeout=GEMINI_ATTEMPT_TIMEOUT_MS,
                retry_options=genai_types.HttpRetryOptions(attempts=1),
            ),
        )
        failed_api_models: set[str] = set()
        last_diag = ""

        for attempt_idx, (model_name, use_json_mime) in enumerate(attempt_plan):
            if model_name in failed_api_models:
                continue

            config_kwargs: dict[str, Any] = {
                "system_instruction": system_instruction,
                "temperature": temperature,
                "max_output_tokens": 2048,
                "safety_settings": GEMINI_SAFETY_SETTINGS,
            }
            if use_json_mime:
                config_kwargs["response_mime_type"] = "application/json"
            config = genai_types.GenerateContentConfig(**config_kwargs)

            try:
                response = client.models.generate_content(
                    model=model_name,
                    contents=prompt_parts,
                    config=config,
                )
            except genai_errors.APIError as exc:
                failed_api_models.add(model_name)
                is_retryable_status = exc.code in (404, 429, 500, 502, 503, 504)
                has_other_model = any(
                    m != model_name and m not in failed_api_models
                    for m, _ in attempt_plan[attempt_idx + 1 :]
                )
                if is_retryable_status and has_other_model:
                    logger.warning(
                        "Model %s lỗi HTTP %s -> Tự động chuyển sang phương án dự phòng.",
                        model_name,
                        exc.code,
                    )
                    continue
                raise

            raw_text, diag = _extract_gemini_text(response)
            if diag:
                last_diag = diag

            if not raw_text:
                logger.warning(
                    "Model %s (json_mode=%s) trả về phản hồi rỗng (%s) -> Thử phương án dự phòng.",
                    model_name,
                    use_json_mime,
                    diag or "empty",
                )
                continue

            try:
                return clean_and_parse_json(raw_text)
            except (ValueError, json.JSONDecodeError) as parse_exc:
                logger.warning(
                    "Model %s (json_mode=%s) trả về JSON lỗi (%s) -> Thử phương án dự phòng.",
                    model_name,
                    use_json_mime,
                    parse_exc,
                )
                last_diag = str(parse_exc)
                continue

        raise GeminiEmptyResponseError(last_diag or "Phản hồi từ AI rỗng.")

    try:
        return await asyncio.wait_for(asyncio.to_thread(_invoke_sync), timeout=GEMINI_TIMEOUT_SEC)
    except asyncio.TimeoutError as exc:
        logger.warning("Gemini API timeout sau %.0fs.", GEMINI_TIMEOUT_SEC)
        raise HTTPException(
            status_code=504,
            detail=f"Hệ thống AI đang phản hồi chậm quá {int(GEMINI_TIMEOUT_SEC)} giây, vui lòng thử lại sau vài giây.",
        ) from exc
    except GeminiEmptyResponseError as exc:
        if raise_on_empty:
            raise
        logger.error("Tất cả model Gemini đều trả về phản hồi rỗng/không hợp lệ: %s", exc)
        raise HTTPException(
            status_code=502,
            detail="Hệ thống AI đang bận, vui lòng thử lại sau vài giây.",
        ) from exc
    except genai_errors.APIError as exc:
        logger.warning("Gemini APIError (code=%s): %s", exc.code, exc.message)
        if exc.code == 429:
            raise HTTPException(
                status_code=429,
                detail="Hệ thống AI đang bận do quá tải yêu cầu, vui lòng thử lại sau vài giây.",
            ) from exc
        if exc.code in (401, 403):
            raise HTTPException(
                status_code=401,
                detail="Khóa GEMINI_API_KEY không hợp lệ hoặc chưa được cấp quyền. Vui lòng kiểm tra lại file .env.",
            ) from exc
        raise HTTPException(
            status_code=502,
            detail="Hệ thống AI đang bận, vui lòng thử lại sau vài giây.",
        ) from exc
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("Lỗi khi gọi hoặc parse JSON từ Gemini: %s", exc)
        raise HTTPException(
            status_code=502,
            detail="Hệ thống AI đang bận, vui lòng thử lại sau vài giây.",
        ) from exc


# ==============================================================================
# CÁC HÀM CHUẨN HÓA DỮ LIỆU & BẢO VỆ PII
# ==============================================================================
def build_knowledge_context(items: list[dict[str, Any]]) -> str:
    """Tạo đoạn ngữ cảnh Kho Tri Thức gọn nhẹ để nhúng vào Prompt phân tích của Gemini."""
    if not items:
        return "Hiện Kho Tri Thức chưa có thủ đoạn mẫu nào."
    lines: list[str] = []
    for idx, item in enumerate(items, start=1):
        flags = item.get("red_flags") or []
        flags_str = "; ".join(str(f) for f in flags[:3])
        lines.append(
            f"{idx}. [{item.get('source', 'Nền tảng')} | {item.get('category', 'Khác')}] "
            f"{item.get('title', '')} — Bẫy tâm lý: {item.get('psychological_trap', '')} "
            f"— Dấu hiệu: {flags_str}"
        )
    return "\n".join(lines)


def normalize_analysis_result(
    raw: dict[str, Any],
    user_text: str,
    qr_from_opencv: str | None,
    has_image: bool = False,
    local_quality_note: str | None = None,
    blur_score: float | None = None,
) -> dict[str, Any]:
    """Chuẩn hóa kết quả trả về từ Gemini để khớp tuyệt đối schema ở Frontend."""
    try:
        score = int(round(float(raw.get("risk_score", 50))))
    except (TypeError, ValueError):
        score = 50
    score = max(0, min(100, score))

    matched_scam = raw.get("matched_scam")
    if isinstance(matched_scam, str):
        matched_scam = matched_scam.strip() or None
    else:
        matched_scam = None

    is_new_variant = bool(raw.get("is_new_variant", False))
    is_urgent_personal_case = bool(raw.get("is_urgent_personal_case", False))

    # Chốt chặn nhất quán: không bao giờ chấm Mức Xanh (< 40) khi AI đã nhận diện dấu hiệu thủ đoạn hoặc cần xác minh
    if matched_scam:
        score = max(score, 65)
    if is_new_variant:
        score = max(score, 55)
    if is_urgent_personal_case:
        score = max(score, 55)

    if score < 40:
        level = "Xanh"
        is_new_variant = False
    elif score < 70:
        level = "Vàng"
    else:
        level = "Đỏ"

    ai_qr = raw.get("qr_content")
    ai_qr_str = ai_qr.strip() if isinstance(ai_qr, str) and ai_qr.strip() else None
    final_qr = qr_from_opencv or ai_qr_str

    raw_quality_note = raw.get("image_quality_note")
    raw_note_str = raw_quality_note.strip() if isinstance(raw_quality_note, str) and raw_quality_note.strip() else None
    image_too_blurry = bool(raw.get("image_too_blurry", False)) and has_image and (final_qr is None)
    final_quality_note = raw_note_str or local_quality_note
    if image_too_blurry and not final_quality_note:
        final_quality_note = (
            "Hình ảnh tải lên quá mờ hoặc bị che khuất nên AI không thể đọc rõ nội dung để kết luận chính xác. "
            "Vui lòng gửi lại ảnh rõ nét hơn hoặc dán nội dung tin nhắn vào ô văn bản."
        )
    if image_too_blurry:
        return {
            "image_too_blurry": True,
            "image_quality_note": final_quality_note,
            "blur_score": blur_score,
            "risk_score": None,
            "risk_level": None,
            "matched_scam": None,
            "is_new_variant": False,
            "is_urgent_personal_case": False,
            "qr_content": None,
            "summary": final_quality_note,
            "red_flags": [],
            "escape_reply": "",
            "verification_steps": [],
            "extracted_text": user_text.strip(),
            "extracted_entities": {
                "scammer_account": None,
                "bank_name": None,
                "amount": None,
                "time": None,
                "phone_or_link": None,
            },
        }

    raw_flags = raw.get("red_flags")
    red_flags: list[str] = []
    if isinstance(raw_flags, list):
        red_flags = [str(x).strip() for x in raw_flags if str(x).strip()][:3]
    default_flags = [
        "Kiểm tra kỹ danh tính người gửi qua kênh gọi trực tiếp trước khi thao tác.",
        "Không bấm vào đường link lạ hoặc cài đặt tệp ngoài kho ứng dụng chính thức.",
        "Không chuyển tiền hay cung cấp mã OTP khi đang bị thúc giục gấp gáp.",
    ]
    while len(red_flags) < 3:
        red_flags.append(default_flags[len(red_flags)])

    raw_steps = raw.get("verification_steps")
    verification_steps: list[str] = []
    if isinstance(raw_steps, list):
        verification_steps = [str(x).strip() for x in raw_steps if str(x).strip()][:3]
    if len(verification_steps) < 2:
        fallback_steps = [
            "Gọi trực tiếp số tổng đài chính thức in trên thẻ/website ngân hàng để kiểm tra.",
            "Gọi video hoặc gọi lại số điện thoại quen của người liên quan để xác minh.",
        ]
        while len(verification_steps) < 2:
            verification_steps.append(fallback_steps[len(verification_steps)])

    raw_entities = raw.get("extracted_entities")
    entities_dict = raw_entities if isinstance(raw_entities, dict) else {}

    def _clean_entity(val: Any) -> str | None:
        if val is None:
            return None
        text_val = str(val).strip()
        if not text_val or text_val.lower() in {"null", "none", "n/a", "không có"}:
            return None
        return text_val

    normalized_entities = {
        "scammer_account": _clean_entity(entities_dict.get("scammer_account")),
        "bank_name": _clean_entity(entities_dict.get("bank_name")),
        "amount": _clean_entity(entities_dict.get("amount")),
        "time": _clean_entity(entities_dict.get("time")),
        "phone_or_link": _clean_entity(entities_dict.get("phone_or_link")),
    }

    extracted_text = str(raw.get("extracted_text") or "").strip()
    if not extracted_text:
        extracted_text = user_text.strip()

    escape_reply = str(raw.get("escape_reply") or "").strip()
    if not escape_reply:
        escape_reply = (
            "Hiện tại tôi cần xác minh lại thông tin qua kênh chính thức và sẽ không thực hiện "
            "chuyển tiền hay bấm link lúc này."
        )

    summary = str(raw.get("summary") or "").strip()
    if not summary:
        summary = "Hệ thống đã hoàn tất phân tích nội dung và các dấu hiệu rủi ro."

    return {
        "image_too_blurry": False,
        "image_quality_note": final_quality_note if has_image else None,
        "blur_score": blur_score,
        "risk_score": score,
        "risk_level": level,
        "matched_scam": matched_scam,
        "is_new_variant": is_new_variant,
        "is_urgent_personal_case": is_urgent_personal_case,
        "qr_content": final_qr,
        "summary": summary,
        "red_flags": red_flags,
        "escape_reply": escape_reply,
        "verification_steps": verification_steps,
        "extracted_text": extracted_text,
        "extracted_entities": normalized_entities,
    }


def mask_remaining_pii(text: str) -> str:
    """Lớp bảo vệ regex bổ sung để chắc chắn không lọt SĐT hay STK dài trong bản ẩn danh."""
    if not text:
        return ""
    # Che SĐT Việt Nam dạng 0xxxxxxxxx hoặc +84xxxxxxxxx
    masked = re.sub(r"(?<!\d)(?:\+84|84|0)[35789]\d{8}(?!\d)", "[ĐÃ ẨN SĐT]", text)
    # Che số tài khoản / CCCD liên tục từ 9 đến 16 chữ số
    masked = re.sub(r"(?<!\d)\d{9,16}(?!\d)", "[ĐÃ ẨN STK]", masked)
    return masked


# ==============================================================================
# CÁC API ENDPOINTS CHÍNH
# ==============================================================================
@app.get("/", include_in_schema=False)
async def serve_home() -> FileResponse:
    """Trả về toàn bộ giao diện người dùng từ file index.html (chống cache để luôn nhận bản mới nhất)."""
    return FileResponse(
        INDEX_FILE,
        headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
    )


@app.get("/api/health")
async def health_check() -> JSONResponse:
    """Endpoint kiểm tra trạng thái sống của server (dùng cho Render & UptimeRobot)."""
    db_mode = "supabase" if supabase_client is not None else "local_json"
    return JSONResponse(content={"status": "ok", "db_mode": db_mode})


@app.get("/api/knowledge")
async def get_knowledge() -> JSONResponse:
    """Trả về toàn bộ danh sách thủ đoạn trong Kho Tri Thức kèm tổng số lượng."""
    items, db_mode = fetch_knowledge_items()
    return JSONResponse(
        content={
            "items": items,
            "total": len(items),
            "db_mode": db_mode,
        }
    )


@app.post("/api/analyze")
async def analyze_scam(
    text: str = Form(default=""),
    demo_id: str | None = Form(default=None),
    image: UploadFile | None = File(default=None),
) -> JSONResponse:
    """
    Phân tích đa phương thức (văn bản + ảnh chụp màn hình/bill + mã QR)
    và đối chiếu với Kho Tri Thức hiện có.
    """
    user_text = (text or "").strip()
    clean_demo_id = (demo_id or "").strip() or None

    raw_image_bytes: bytes | None = None
    image_filename: str | None = None
    image_content_type: str | None = None

    if image is not None and image.filename:
        raw_image_bytes = await image.read()
        image_filename = image.filename
        image_content_type = image.content_type
    elif clean_demo_id is not None:
        if clean_demo_id not in ALLOWED_DEMOS:
            raise HTTPException(status_code=400, detail="Mã dữ liệu demo không hợp lệ.")
        demo_path = DEMO_ASSETS_DIR / ALLOWED_DEMOS[clean_demo_id]
        if not demo_path.exists():
            raise HTTPException(
                status_code=404,
                detail=f"Không tìm thấy ảnh mẫu {ALLOWED_DEMOS[clean_demo_id]} trong thư mục demo_assets.",
            )
        raw_image_bytes = demo_path.read_bytes()
        image_filename = demo_path.name
        image_content_type = "image/png"

    if not user_text and raw_image_bytes is None:
        raise HTTPException(
            status_code=400,
            detail="Vui lòng nhập nội dung tin nhắn, đường link nghi ngờ hoặc tải lên 1 hình ảnh trước khi kiểm tra.",
        )

    processed_jpeg: bytes | None = None
    qr_content: str | None = None
    quality_info: dict[str, Any] = {"is_too_blurry": False, "blur_score": None, "note": None}
    if raw_image_bytes is not None:
        processed_jpeg, qr_content, quality_info = validate_and_process_image(
            raw_image_bytes,
            filename=image_filename,
            content_type=image_content_type,
        )

    # Lớp 1 (OpenCV): Chặn nhanh ảnh quá mờ khi không có mã QR và văn bản nhập không đủ bằng chứng (< 20 ký tự)
    if quality_info.get("is_too_blurry") and qr_content is None and len(user_text) < 20:
        return JSONResponse(
            content={
                "image_too_blurry": True,
                "image_quality_note": quality_info.get("note"),
                "blur_score": quality_info.get("blur_score"),
                "risk_score": None,
                "risk_level": None,
                "matched_scam": None,
                "is_new_variant": False,
                "is_urgent_personal_case": False,
                "qr_content": None,
                "summary": quality_info.get("note"),
                "red_flags": [],
                "escape_reply": "",
                "verification_steps": [],
                "extracted_text": user_text,
                "extracted_entities": {
                    "scammer_account": None,
                    "bank_name": None,
                    "amount": None,
                    "time": None,
                    "phone_or_link": None,
                },
            }
        )

    knowledge_items, _ = fetch_knowledge_items()
    knowledge_context = build_knowledge_context(knowledge_items)

    system_instruction = (
        "Bạn là chuyên gia phân tích phòng chống lừa đảo tài chính tại Việt Nam cho ứng dụng AI Anti-Scam Shield. "
        "Nhiệm vụ: Đánh giá rủi ro chính xác, khách quan, bảo vệ người dùng khỏi bẫy tâm lý nhưng KHÔNG báo động giả với giao dịch bình thường.\n"
        "THANG ĐIỂM CHUẨN BẮT BUỘC:\n"
        "- 0–25 (Xanh): CHỈ dùng cho tin nhắn/giao dịch sinh hoạt hoàn toàn minh bạch, KHÔNG có bất kỳ dấu hiệu lừa đảo, cờ bạc, lô đề hay lôi kéo nhóm kín nào; bắt buộc matched_scam = null và is_new_variant = false.\n"
        "- 45–69 (Vàng — Nghi ngờ): Dấu hiệu dụ dỗ mập mờ, mời vào nhóm kín Zalo/Telegram lạ, kịch bản người thân cấp cứu cần xác minh, hoặc tin mồi chài ban đầu.\n"
        "- 70–100 (Đỏ — Nguy cơ cao): Chốt số lô đề / soi cầu / cờ bạc online / bán số / cam kết trúng thưởng-lãi cao, giả danh công an/ngân hàng/nhà mạng, gửi link cài APK/QR giả, fake bill, đòi chuyển tiền/nạp phí/đọc OTP/CVV.\n"
        "QUY TẮC BẮT BUỘC:\n"
        "1. Chỉ trả về đúng 1 JSON object hợp lệ.\n"
        "2. TUYỆT ĐỐI KHÔNG tự bịa số tổng đài ngân hàng, số điện thoại công an hoặc số điều luật cụ thể.\n"
        "3. Với giao dịch bình thường, minh bạch (ví dụ chuyển tiền ăn trưa, mua hàng rõ ràng từ người quen không có dấu hiệu ép buộc/link lạ), "
        "phải chấm risk_score thấp (0–25), risk_level = 'Xanh', matched_scam = null và is_new_variant = false.\n"
        "4. Với tình huống nhạy cảm như 'người thân bị tai nạn/cấp cứu ở bệnh viện cần chuyển tiền gấp', "
        "bắt buộc đặt is_urgent_personal_case = true, chấm mức Vàng/cẩn trọng (khoảng 55–75 tùy mức độ nghi vấn) "
        "và hướng dẫn gọi video/gọi trực tiếp số quen của người thân để xác minh.\n"
        "5. Đối chiếu chặt chẽ với Kho Tri Thức bên dưới; nếu khớp thì điền chính xác tên thủ đoạn vào matched_scam và is_new_variant = false. "
        "Nếu là chiêu trò mới hoặc biến thể chưa có trong Kho Tri Thức (kể cả lô đề, cờ bạc, dẫn dụ nhóm kín) thì BẮT BUỘC chấm risk_score >= 55, matched_scam = null và is_new_variant = true.\n"
        "6. red_flags phải gồm ĐÚNG 3 câu tiếng Việt đời thường, ngắn gọn (mỗi câu tối đa khoảng 20 chữ), chỉ thẳng chi tiết bất thường trong bằng chứng.\n"
        "7. Tóm tắt và bóc tách các đoạn chữ quan trọng nhất đọc được trên ảnh kết hợp văn bản người dùng vào extracted_text (giới hạn ngắn gọn tối đa khoảng 600 ký tự, KHÔNG lặp từ), và điền các thực thể tìm thấy vào extracted_entities.\n"
        "8. KIỂM TRA CHẤT LƯỢNG ẢNH (RẤT QUAN TRỌNG): Nếu ảnh bị mờ nhòe, vỡ nét, độ phân giải quá thấp, chói sáng, bị che khuất, HOẶC ảnh ghép nhiều ảnh chụp màn hình quá nhỏ khiến chữ không thể đọc rõ từng từ được (và văn bản người dùng nhập không chứa đủ bằng chứng cụ thể — chỉ là câu hỏi chung hoặc rỗng), TUYỆT ĐỐI KHÔNG đoán mò hay chấm An toàn (Xanh). Hãy đặt image_too_blurry = true và viết câu yêu cầu người dùng gửi lại ảnh rõ nét hơn hoặc cắt gửi từng ảnh chụp màn hình riêng lẻ bằng tiếng Việt trong image_quality_note."
    )

    hint_lines: list[str] = []
    if quality_info.get("is_too_blurry"):
        hint_lines.append(
            f"\n- Cảnh báo kỹ thuật OpenCV: Ảnh có độ nét rất thấp (blur_score={quality_info.get('blur_score')}). "
            "Nếu không đọc được chữ trên ảnh và văn bản người dùng không phải bằng chứng cụ thể, bắt buộc đặt image_too_blurry = true."
        )
    if quality_info.get("is_wide_collage"):
        hint_lines.append(
            "\n- Lưu ý bố cục ảnh: Đây là ảnh ghép rộng nhiều khung nhỏ. Nếu phần chữ bên trong các khung bị nhỏ/mờ khiến không thể đọc rõ từng chữ "
            "(và văn bản người dùng nhập không chứa đủ bằng chứng cụ thể), bắt buộc đặt image_too_blurry = true và khuyên người dùng cắt gửi từng ảnh chụp màn hình riêng lẻ rõ nét hơn."
        )
    blur_hint = "".join(hint_lines)

    prompt_text = (
        f"=== KHO TRI THỨC HIỆN CÓ ({len(knowledge_items)} thủ đoạn) ===\n"
        f"{knowledge_context}\n\n"
        "=== BẰNG CHỨNG NGƯỜI DÙNG GỬI LÊN ===\n"
        f"- Văn bản người dùng nhập: {user_text if user_text else '(Không có — người dùng chỉ gửi ảnh)'}\n"
        f"- Nội dung mã QR giải mã được từ OpenCV: {qr_content if qr_content else '(Không phát hiện mã QR hoặc chưa giải mã được bằng OpenCV)'}"
        f"{blur_hint}\n\n"
        "Hãy phân tích cả văn bản, hình ảnh đính kèm (nếu có) và nội dung mã QR, rồi trả về JSON đúng cấu trúc sau:\n"
        "{\n"
        '  "image_too_blurry": false,\n'
        '  "image_quality_note": "Lý do ảnh mờ yêu cầu gửi lại bằng tiếng Việt hoặc null",\n'
        '  "risk_score": 0,\n'
        '  "risk_level": "Xanh | Vàng | Đỏ",\n'
        '  "matched_scam": "Tên thủ đoạn trùng khớp trong Kho Tri Thức hoặc null",\n'
        '  "is_new_variant": false,\n'
        '  "is_urgent_personal_case": false,\n'
        '  "qr_content": "Nội dung mã QR nếu có hoặc null",\n'
        '  "summary": "Tóm tắt tình huống trong 1 câu rõ ràng bằng tiếng Việt",\n'
        '  "red_flags": ["Dấu hiệu 1 ngắn gọn", "Dấu hiệu 2 ngắn gọn", "Dấu hiệu 3 ngắn gọn"],\n'
        '  "escape_reply": "Câu trả lời mẫu lịch sự, dứt khoát để thoát khỏi cuộc trò chuyện",\n'
        '  "verification_steps": ["Bước xác minh chính chủ 1", "Bước xác minh chính chủ 2"],\n'
        '  "extracted_text": "Toàn bộ nội dung chữ quan trọng đọc được từ ảnh kết hợp văn bản người dùng",\n'
        '  "extracted_entities": {\n'
        '    "scammer_account": "STK nghi vấn hoặc null",\n'
        '    "bank_name": "Tên ngân hàng hoặc null",\n'
        '    "amount": "Số tiền hoặc null",\n'
        '    "time": "Thời gian giao dịch/hạn chót hoặc null",\n'
        '    "phone_or_link": "Số điện thoại hoặc đường link nghi vấn hoặc null"\n'
        "  }\n"
        "}"
    )

    prompt_parts: list[Any] = [prompt_text]
    if processed_jpeg is not None:
        prompt_parts.append(genai_types.Part.from_bytes(data=processed_jpeg, mime_type="image/jpeg"))

    try:
        raw_ai = await call_gemini_json(
            prompt_parts,
            system_instruction=system_instruction,
            temperature=0.15,
            raise_on_empty=True,
        )
    except GeminiEmptyResponseError as exc:
        logger.warning("Tất cả model Gemini đều trả về phản hồi rỗng (%s).", exc)
        if processed_jpeg is not None and qr_content is None and len(user_text) < 20:
            unreadable_note = (
                "AI không thể đọc rõ nội dung từ hình ảnh này (ảnh có thể bị mờ, vỡ nét hoặc ghép nhiều ảnh chụp màn hình quá nhỏ). "
                "Vui lòng chụp rõ nét hơn, cắt gửi từng ảnh riêng lẻ hoặc dán trực tiếp nội dung tin nhắn để kiểm tra."
            )
            return JSONResponse(
                content={
                    "image_too_blurry": True,
                    "image_quality_note": unreadable_note,
                    "blur_score": quality_info.get("blur_score"),
                    "risk_score": None,
                    "risk_level": None,
                    "matched_scam": None,
                    "is_new_variant": False,
                    "is_urgent_personal_case": False,
                    "qr_content": None,
                    "summary": unreadable_note,
                    "red_flags": [],
                    "escape_reply": "",
                    "verification_steps": [],
                    "extracted_text": user_text,
                    "extracted_entities": {
                        "scammer_account": None,
                        "bank_name": None,
                        "amount": None,
                        "time": None,
                        "phone_or_link": None,
                    },
                }
            )
        raise HTTPException(
            status_code=502,
            detail="Hệ thống AI tạm thời chưa đọc được nội dung này, vui lòng thử lại sau vài giây.",
        ) from exc

    normalized = normalize_analysis_result(
        raw_ai,
        user_text=user_text,
        qr_from_opencv=qr_content,
        has_image=(processed_jpeg is not None),
        local_quality_note=quality_info.get("note"),
        blur_score=quality_info.get("blur_score"),
    )
    return JSONResponse(content=normalized)


@app.post("/api/generate-doc")
async def generate_emergency_doc(payload: GenerateDocRequest) -> JSONResponse:
    """
    Soạn thảo Đơn trình báo Công an hoặc Yêu cầu tra soát Ngân hàng
    từ bằng chứng thực tế và các thực thể đã bóc tách.
    """
    combined_evidence = "\n".join(
        part
        for part in [
            f"Văn bản người dùng cung cấp:\n{payload.evidence_text.strip()}" if payload.evidence_text.strip() else "",
            f"Nội dung trích xuất từ ảnh:\n{payload.extracted_text.strip()}" if payload.extracted_text.strip() else "",
            f"Tóm tắt phân tích: {payload.analysis_summary.strip()}" if payload.analysis_summary.strip() else "",
        ]
        if part
    )

    if not combined_evidence and not payload.extracted_entities:
        combined_evidence = (
            "Người dùng đang kích hoạt Chế độ Cấp cứu Khẩn cấp 5 phút vàng trực tiếp (chưa quét tin nhắn trước). "
            "Hãy soạn mẫu đơn hành chính chuẩn Việt Nam đầy đủ bố cục, để sẵn các ô [Điền ...] để người dùng tự điền nhanh."
        )

    entities_json = json.dumps(payload.extracted_entities or {}, ensure_ascii=False)
    doc_label = (
        "ĐƠN TRÌNH BÁO SỰ VIỆC NGHI NGỜ LỪA ĐẢO CHIẾM ĐOẠT TÀI SẢN (gửi Công an phường/xã)"
        if payload.doc_type == "police_report"
        else "GIẤY ĐỀ NGHỊ TRA SOÁT / HỖ TRỢ KHẨN CẤP GIAO DỊCH CHUYỂN TIỀN (gửi Ngân hàng / Ví điện tử)"
    )

    system_instruction = (
        "Bạn là trợ lý pháp lý hành chính Việt Nam giúp nạn nhân soạn văn bản khẩn cấp trong 5 phút vàng. "
        "QUY TẮC TUYỆT ĐỐI:\n"
        "1. Chỉ sử dụng các thông tin thực tế có trong bằng chứng (số tài khoản đối tượng, tên ngân hàng, số tiền, thời gian, SĐT/link, diễn biến).\n"
        "2. Mọi thông tin của nạn nhân hoặc chi tiết không có trong bằng chứng BẮT BUỘC đặt trong ngoặc vuông dạng [Điền họ tên của bạn], [Điền số CCCD], [Điền SĐT liên hệ], [Điền địa chỉ], [Điền ngày/giờ giao dịch]... Tuyệt đối KHÔNG tự bịa số liệu, tên người hay điều luật.\n"
        "3. Trình bày văn phong hành chính chuẩn Việt Nam, rõ ràng, lịch sự, mạch lạc, có phần Quốc hiệu Tiêu ngữ ở đầu đơn.\n"
        "4. Chỉ trả về JSON với đúng 2 khóa: document_title và document_content."
    )

    prompt_text = (
        f"Loại văn bản cần soạn: {doc_label}\n\n"
        f"Dữ liệu thực thể đã bóc tách: {entities_json}\n\n"
        f"Chi tiết bằng chứng:\n{combined_evidence}\n\n"
        "Trả về JSON đúng mẫu:\n"
        "{\n"
        '  "document_title": "Tên tiêu đề văn bản ngắn gọn",\n'
        '  "document_content": "Toàn bộ nội dung đơn hành chính hoàn chỉnh có xuống dòng rõ ràng"\n'
        "}"
    )

    raw_doc = await call_gemini_json([prompt_text], system_instruction=system_instruction, temperature=0.2)
    doc_title = str(raw_doc.get("document_title") or "").strip()
    if not doc_title:
        doc_title = (
            "Đơn trình báo sự việc nghi ngờ lừa đảo"
            if payload.doc_type == "police_report"
            else "Yêu cầu tra soát giao dịch ngân hàng khẩn cấp"
        )
    doc_content = str(raw_doc.get("document_content") or "").strip()
    if not doc_content:
        raise HTTPException(
            status_code=502,
            detail="Hệ thống AI chưa thể tạo nội dung đơn lúc này, vui lòng thử lại sau vài giây.",
        )

    return JSONResponse(
        content={
            "document_title": doc_title,
            "document_content": doc_content,
        }
    )


@app.post("/api/learn")
async def learn_new_scam(payload: LearnRequest) -> JSONResponse:
    """
    Ẩn danh thông tin cá nhân (PII Redaction), khái quát hóa thủ đoạn mới
    và lưu vào Kho Tri Thức (Supabase hoặc fallback knowledge_base.json).
    """
    try:
        risk_score = int(round(float(payload.analysis_result.get("risk_score", 0))))
    except (TypeError, ValueError):
        risk_score = 0

    user_reason = payload.user_reason.strip()
    if payload.is_missed_report:
        if len(user_reason) < 10:
            raise HTTPException(
                status_code=400,
                detail="Vui lòng mô tả ngắn lý do đây là lừa đảo (tối thiểu 10 ký tự) để AI học đúng bản chất thủ đoạn.",
            )
    elif risk_score < 40:
        raise HTTPException(
            status_code=400,
            detail="Chỉ hỗ trợ đóng góp các tình huống có dấu hiệu nghi ngờ hoặc rủi ro cao (từ 40 điểm trở lên). Nếu bạn chắc chắn AI bỏ sót, hãy dùng mục Báo cáo AI bỏ sót và nhập lý do.",
        )

    evidence_parts = [
        payload.evidence_text.strip(),
        payload.extracted_text.strip(),
    ]
    raw_evidence = "\n".join(part for part in evidence_parts if part)
    if not raw_evidence:
        raw_evidence = str(payload.analysis_result.get("summary") or "").strip()

    if not raw_evidence:
        raise HTTPException(status_code=400, detail="Không có nội dung bằng chứng để AI học hỏi.")

    missed_context = (
        f"\n\nLÝ DO NGƯỜI DÙNG BÁO CÁO AI ĐÃ BỎ SÓT LỪA ĐẢO:\n{user_reason}\n"
        "(Hãy đặc biệt chú ý dấu hiệu tinh vi mà người dùng vừa chỉ ra để rút trích quy luật chính xác cho những lần quét sau.)"
        if payload.is_missed_report
        else ""
    )

    system_instruction = (
        "Bạn là hệ thống bảo vệ quyền riêng tư và khái quát hóa tri thức chống lừa đảo. "
        "Hãy thực hiện 2 nhiệm vụ:\n"
        "1. Ẩn danh toàn bộ thông tin cá nhân/nhạy cảm trong bằng chứng (họ tên người, SĐT, số tài khoản ngân hàng, số CCCD/CMND, địa chỉ, email) "
        "bằng các thẻ chính xác: [ĐÃ ẨN TÊN], [ĐÃ ẨN SĐT], [ĐÃ ẨN STK], [ĐÃ ẨN CCCD], [ĐÃ ẨN ĐỊA CHỈ] vào trường redacted_preview.\n"
        "2. Rút trích bản chất thủ đoạn thành 1 thẻ tri thức tổng quát (KHÔNG chứa tên riêng, SĐT hay STK thật nào) với category phải thuộc ĐÚNG 1 trong 4 giá trị: "
        "'Giả danh', 'Tuyển dụng', 'Fake Bill & QR', 'Khác'.\n"
        "Chỉ trả về đúng JSON hợp lệ."
    )

    prompt_text = (
        f"Bằng chứng gốc:\n{raw_evidence}{missed_context}\n\n"
        f"Thực thể liên quan: {json.dumps(payload.extracted_entities or {}, ensure_ascii=False)}\n"
        f"Kết quả phân tích trước đó: {json.dumps(payload.analysis_result, ensure_ascii=False)}\n\n"
        "Trả về JSON theo đúng cấu trúc sau:\n"
        "{\n"
        '  "redacted_preview": "Toàn bộ nội dung bằng chứng đã thay PII bằng [ĐÃ ẨN TÊN], [ĐÃ ẨN SĐT], [ĐÃ ẨN STK]...",\n'
        '  "title": "Tên thủ đoạn ngắn gọn, tổng quát",\n'
        '  "category": "Giả danh | Tuyển dụng | Fake Bill & QR | Khác",\n'
        '  "psychological_trap": "Bẫy tâm lý cốt lõi kẻ gian sử dụng",\n'
        '  "red_flags": ["Dấu hiệu 1", "Dấu hiệu 2", "Dấu hiệu 3"],\n'
        '  "prevention": "Cách phòng tránh và xử lý nhanh cho cộng đồng"\n'
        "}"
    )

    raw_learned = await call_gemini_json([prompt_text], system_instruction=system_instruction, temperature=0.2)

    category = str(raw_learned.get("category") or "Khác").strip()
    if category not in VALID_CATEGORIES:
        category = "Khác"

    raw_flags = raw_learned.get("red_flags")
    red_flags = (
        [mask_remaining_pii(str(flag).strip()) for flag in raw_flags if str(flag).strip()][:3]
        if isinstance(raw_flags, list)
        else []
    )
    if not red_flags:
        red_flags = [
            mask_remaining_pii(str(flag))
            for flag in (payload.analysis_result.get("red_flags") or [])[:3]
            if str(flag).strip()
        ] or ["Xuất hiện dấu hiệu thúc giục thao tác tài chính bất thường."]

    title = mask_remaining_pii(str(raw_learned.get("title") or "").strip())
    if not title:
        title = "Thủ đoạn lừa đảo biến thể mới từ cộng đồng"

    psychological_trap = mask_remaining_pii(str(raw_learned.get("psychological_trap") or "").strip())
    if not psychological_trap:
        psychological_trap = "Tạo tâm lý khẩn cấp hoặc đánh vào lòng tin để ép nạn nhân chuyển tiền nhanh."

    prevention = mask_remaining_pii(str(raw_learned.get("prevention") or "").strip())
    if not prevention:
        prevention = "Dừng thao tác 15 giây, xác minh lại qua kênh chính thức trước khi chuyển tiền hoặc bấm link."

    redacted_preview = mask_remaining_pii(str(raw_learned.get("redacted_preview") or raw_evidence).strip())

    saved_case, db_mode = save_knowledge_case(
        {
            "title": title,
            "category": category,
            "psychological_trap": psychological_trap,
            "red_flags": red_flags,
            "prevention": prevention,
        }
    )

    all_items, _ = fetch_knowledge_items()
    return JSONResponse(
        content={
            "status": "saved",
            "db_mode": db_mode,
            "redacted_preview": redacted_preview,
            "scam_case": saved_case,
            "total": len(all_items),
        }
    )


if __name__ == "__main__":
    port = int(os.getenv("PORT", "8000"))
    uvicorn.run("app:app", host="0.0.0.0", port=port, reload=False)
