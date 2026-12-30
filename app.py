import os
import re
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from functools import wraps
from io import BytesIO
from threading import Lock

from dotenv import load_dotenv
from flask import Flask, Response, abort, flash, g, jsonify, redirect, render_template, request, send_file, session, url_for
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFError, CSRFProtect
from sqlalchemy import func, inspect, text
from sqlalchemy.exc import IntegrityError
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

from colleges_data import (
    COLLEGE_BY_SLUG,
    COLLEGES,
    COLLEGES_BY_DISTRICT,
    DISTRICTS,
    FEATURED_SLIDES,
)

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))


def _normalize_database_url(raw_url):
    if raw_url.startswith("postgres://"):
        raw_url = "postgresql://" + raw_url[len("postgres://"):]
    if raw_url.startswith("postgresql://"):
        return "postgresql+psycopg://" + raw_url[len("postgresql://"):]
    return raw_url


def _env_bool(name, default=False):
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


IS_DEBUG = _env_bool("FLASK_DEBUG", default=False)
SECRET_KEY_PLACEHOLDERS = {
    "",
    "dev-only-change-this-secret-key",
    "replace-with-a-long-random-secret",
}
configured_secret = os.environ.get("SECRET_KEY", "").strip()
if configured_secret in SECRET_KEY_PLACEHOLDERS:
    if not IS_DEBUG:
        raise RuntimeError("SECRET_KEY must be set to a strong random value when FLASK_DEBUG is disabled.")
    configured_secret = secrets.token_hex(32)

database_url = _normalize_database_url(
    os.environ.get("DATABASE_URL", "sqlite:///" + os.path.join(BASE_DIR, "success_meet.db"))
)

app = Flask(__name__)
if _env_bool("TRUST_PROXY", default=False):
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.config["SECRET_KEY"] = configured_secret
app.config["SQLALCHEMY_DATABASE_URI"] = database_url
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = _env_bool("SESSION_COOKIE_SECURE", default=not IS_DEBUG)
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=int(os.environ.get("SESSION_LIFETIME_HOURS", "8")))
app.config["MAX_CONTENT_LENGTH"] = 7 * 1024 * 1024
UPLOAD_ROOT = os.environ.get("UPLOAD_ROOT", os.path.join(BASE_DIR, "instance", "uploads"))
UPLOAD_DIR = os.path.join(UPLOAD_ROOT, "aadhaar")
PHOTO_UPLOAD_DIR = os.path.join(UPLOAD_ROOT, "photos")
# 'cloudinary' stores private authenticated images in Cloudinary (recommended for Render);
# 'db' stores in PostgreSQL; 'disk' writes to UPLOAD_ROOT.
UPLOAD_STORAGE = os.environ.get("UPLOAD_STORAGE", "db").strip().lower()
if UPLOAD_STORAGE not in {"cloudinary", "db", "disk"}:
    UPLOAD_STORAGE = "db"
CLOUDINARY_FOLDER = re.sub(r"[^A-Za-z0-9/_-]", "", os.environ.get("CLOUDINARY_FOLDER", "success_meet").strip("/")) or "success_meet"
CLOUDINARY_PREFIX = "cld:"


def _configure_cloudinary():
    raw_url = os.environ.get("CLOUDINARY_URL", "").strip()
    if not raw_url or "<your_api_secret>" in raw_url or "<your_api_key>" in raw_url:
        return False
    import cloudinary

    cloudinary.config(cloudinary_url=raw_url, secure=True)
    return True


def _upload_to_cloudinary(clean_bytes, category):
    if not _configure_cloudinary():
        return None, "Cloudinary is not configured. Set CLOUDINARY_URL with your real API secret."
    import cloudinary.uploader

    public_id = f"{CLOUDINARY_FOLDER}/{category}/{secrets.token_hex(16)}"
    try:
        cloudinary.uploader.upload(
            BytesIO(clean_bytes),
            public_id=public_id,
            resource_type="image",
            type="authenticated",
            format="jpg",
            overwrite=False,
        )
        return f"{CLOUDINARY_PREFIX}{public_id}", None
    except Exception:
        app.logger.exception("Cloudinary upload failed for category=%s", category)
        return None, "Could not upload image right now. Please try again."


def _delete_cloudinary_key(storage_key):
    if not storage_key or not storage_key.startswith(CLOUDINARY_PREFIX):
        return
    if not _configure_cloudinary():
        return
    import cloudinary.uploader

    public_id = storage_key[len(CLOUDINARY_PREFIX):]
    try:
        cloudinary.uploader.destroy(public_id, resource_type="image", type="authenticated", invalidate=True)
    except Exception:
        app.logger.warning("Failed to clean up Cloudinary asset %s", public_id)
MAX_AADHAAR_BYTES = 3 * 1024 * 1024
MAX_PHOTO_BYTES = 3 * 1024 * 1024
MAX_IMAGE_PIXELS = 25_000_000
ALLOWED_AADHAAR_TYPES = {
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "png": "image/png",
    "webp": "image/webp",
}
if database_url.startswith("postgresql+"):
    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
        "pool_pre_ping": True,
        "pool_recycle": 300,
    }

csrf = CSRFProtect(app)
db = SQLAlchemy(app)

ADMISSION_STATUSES = [
    "New Application",
    "Admission Completed",
    "Rejected",
]
DOCUMENT_STATUSES = [
    "Original Documents Not Received",
    "Original Documents Received",
]
AGENT_DESIGNATIONS = [
    "Admission Consultant",
    "Education Advisor",
    "Field Agent",
    "Team Coordinator",
]

QUOTA_TYPES = ["Government Quota", "Management Quota"]
YES_NO_OPTIONS = ["Yes", "No"]

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
USERNAME_RE = re.compile(r"^[a-z0-9._@-]{3,80}$")
PHONE_RE = re.compile(r"^[0-9+\-()\s]{7,30}$")
AADHAAR_RE = re.compile(r"^\d{12}$")
DUMMY_PASSWORD_HASH = generate_password_hash(secrets.token_urlsafe(24))

# Bounded in-process sliding-window rate limiter (use Redis/Flask-Limiter for multi-instance production).
_rate_buckets = defaultdict(deque)
_rate_lock = Lock()
_MAX_RATE_KEYS = 10_000


def _prune_rate_buckets(now, max_window=3600):
    stale = [k for k, q in _rate_buckets.items() if not q or now - q[-1] > max_window]
    for k in stale:
        del _rate_buckets[k]
    if len(_rate_buckets) >= _MAX_RATE_KEYS:
        # Evict oldest entries if flooded by random IPs/usernames to bound RAM.
        for k in list(_rate_buckets.keys())[: len(_rate_buckets) - _MAX_RATE_KEYS + 100]:
            _rate_buckets.pop(k, None)


def _check_rate_limit(key, max_attempts, window_seconds):
    now = time.monotonic()
    with _rate_lock:
        if len(_rate_buckets) >= _MAX_RATE_KEYS:
            _prune_rate_buckets(now)
        bucket = _rate_buckets.get(key)
        if not bucket:
            return True
        while bucket and now - bucket[0] > window_seconds:
            bucket.popleft()
        return len(bucket) < max_attempts


def _record_rate_hit(key):
    now = time.monotonic()
    with _rate_lock:
        if len(_rate_buckets) >= _MAX_RATE_KEYS:
            _prune_rate_buckets(now)
        _rate_buckets[key].append(now)


def _client_ip():
    return request.remote_addr or "unknown"


def _escape_like(value):
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def utc_now():
    # Naive UTC matches SQLAlchemy DateTime columns cleanly across SQLite and PostgreSQL without deprecation warnings.
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _safe_pdf_text(text, max_len=42):
    cleaned = (text or "").replace("\r", " ").replace("\n", " ").strip()
    return cleaned.encode("latin-1", errors="replace").decode("latin-1")[:max_len]


def _detect_image_type(stream):
    header = stream.read(16)
    stream.seek(0)
    if header.startswith(b"\xff\xd8\xff"):
        return "image/jpeg", "jpg"
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png", "png"
    if len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return "image/webp", "webp"
    return None, None


def _sanitize_and_compress_image(raw_bytes, max_dim=1600):
    """Verify, orient, resize, strip EXIF/GPS metadata, and re-encode an uploaded image safely."""
    from PIL import Image, ImageOps, UnidentifiedImageError

    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    try:
        with Image.open(BytesIO(raw_bytes)) as img:
            img.load()
            oriented = ImageOps.exif_transpose(img)
            if oriented.mode in {"RGBA", "LA", "P"}:
                background = Image.new("RGB", oriented.size, (255, 255, 255))
                alpha = oriented.convert("RGBA")
                background.paste(alpha, mask=alpha.split()[-1])
                rgb = background
            else:
                rgb = oriented.convert("RGB")
            rgb.thumbnail((max_dim, max_dim), Image.Resampling.LANCZOS)
            out = BytesIO()
            rgb.save(out, format="JPEG", quality=82, optimize=True)
            return out.getvalue(), "image/jpeg", "jpg", None
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError):
        return None, None, None, "The uploaded file could not be processed as a valid image."


def _save_image_upload(file_storage, target_dir, category, label, max_bytes=MAX_AADHAAR_BYTES, max_dim=1600):
    if not file_storage or not file_storage.filename:
        return None, None, None, f"Please upload your {label} (JPG, PNG, or WEBP)."
    original = file_storage.filename.strip()
    ext = original.rsplit(".", 1)[1].lower() if "." in original else ""
    if ext not in ALLOWED_AADHAAR_TYPES:
        return None, None, None, f"Only JPG, PNG, or WEBP images are allowed for the {label}."
    data = file_storage.read(max_bytes + 1)
    if not data:
        return None, None, None, f"The uploaded {label} file is empty."
    if len(data) > max_bytes:
        limit_mb = max_bytes // (1024 * 1024)
        return None, None, None, f"{label.capitalize()} must be {limit_mb} MB or smaller."
    mime, _canonical_ext = _detect_image_type(BytesIO(data))
    if not mime or ALLOWED_AADHAAR_TYPES[ext] != mime:
        return None, None, None, f"The uploaded {label} is not a valid JPG, PNG, or WEBP image."

    clean_bytes, clean_mime, clean_ext, proc_error = _sanitize_and_compress_image(data, max_dim=max_dim)
    if proc_error:
        return None, None, None, proc_error

    if UPLOAD_STORAGE == "cloudinary":
        storage_key, cld_error = _upload_to_cloudinary(clean_bytes, category)
        if cld_error:
            return None, None, None, cld_error
        return storage_key, clean_mime, None, None

    stored_name = f"{secrets.token_hex(16)}.{clean_ext}"
    if UPLOAD_STORAGE == "db":
        db_obj = UploadedFile(
            storage_key=stored_name,
            category=category,
            mime_type=clean_mime,
            size_bytes=len(clean_bytes),
            data=clean_bytes,
        )
        return stored_name, clean_mime, db_obj, None

    os.makedirs(target_dir, exist_ok=True)
    full_path = os.path.join(target_dir, stored_name)
    with open(full_path, "wb") as handle:
        handle.write(clean_bytes)
    return stored_name, clean_mime, None, None


def _cleanup_storage_key(storage_key, fallback_dir):
    if not storage_key:
        return
    if storage_key.startswith(CLOUDINARY_PREFIX):
        _delete_cloudinary_key(storage_key)
    elif UPLOAD_STORAGE == "disk":
        _remove_uploaded_file(fallback_dir, storage_key)


def _save_aadhaar_upload(file_storage):
    return _save_image_upload(file_storage, UPLOAD_DIR, "aadhaar", "Aadhaar card image", MAX_AADHAAR_BYTES, max_dim=1600)


def _save_photo_upload(file_storage):
    return _save_image_upload(file_storage, PHOTO_UPLOAD_DIR, "photo", "agent photo", MAX_PHOTO_BYTES, max_dim=600)


def _read_upload_bytes(category, storage_key, fallback_dir, fallback_mime="application/octet-stream"):
    """Load uploaded bytes from Cloudinary (signed private URL), PostgreSQL, or legacy local disk."""
    if not storage_key:
        return None, None
    if storage_key.startswith(CLOUDINARY_PREFIX):
        if not _configure_cloudinary():
            return None, None
        import cloudinary.utils
        import requests

        public_id = storage_key[len(CLOUDINARY_PREFIX):]
        signed_url, _opts = cloudinary.utils.cloudinary_url(
            public_id,
            resource_type="image",
            type="authenticated",
            sign_url=True,
            secure=True,
        )
        try:
            resp = requests.get(signed_url, timeout=15)
            if resp.status_code == 200 and resp.content:
                return resp.content, resp.headers.get("Content-Type", fallback_mime).split(";")[0]
        except requests.RequestException:
            app.logger.warning("Cloudinary fetch failed for %s", public_id)
        return None, None
    rec = UploadedFile.query.filter_by(storage_key=storage_key, category=category).first()
    if rec and rec.data:
        return bytes(rec.data), rec.mime_type or fallback_mime
    file_path = _safe_upload_path(fallback_dir, storage_key)
    if file_path:
        with open(file_path, "rb") as handle:
            return handle.read(), fallback_mime
    return None, None


def _remove_uploaded_file(target_dir, stored_name):
    if not stored_name:
        return
    base = os.path.realpath(target_dir)
    candidate = os.path.realpath(os.path.join(target_dir, stored_name))
    if candidate.startswith(base + os.sep) and os.path.isfile(candidate):
        try:
            os.remove(candidate)
        except OSError:
            pass


def _remove_aadhaar_file(stored_name):
    _remove_uploaded_file(UPLOAD_DIR, stored_name)


def _safe_upload_path(target_dir, stored_name):
    if not stored_name:
        return None
    base = os.path.realpath(target_dir)
    candidate = os.path.realpath(os.path.join(target_dir, stored_name))
    if not candidate.startswith(base + os.sep) or not os.path.isfile(candidate):
        return None
    return candidate


def _ensure_schema_columns():
    """Add newly introduced nullable/defaulted columns safely on existing SQLite or PostgreSQL databases."""
    inspector = inspect(db.engine)
    table_names = set(inspector.get_table_names())
    with db.engine.begin() as conn:
        if "agent_application" in table_names:
            existing_cols = {col["name"] for col in inspector.get_columns("agent_application")}
            if "aadhaar_filename" not in existing_cols:
                conn.execute(text("ALTER TABLE agent_application ADD COLUMN aadhaar_filename VARCHAR(120) DEFAULT ''"))
            if "aadhaar_mime" not in existing_cols:
                conn.execute(text("ALTER TABLE agent_application ADD COLUMN aadhaar_mime VARCHAR(40) DEFAULT ''"))
            if "photo_filename" not in existing_cols:
                conn.execute(text("ALTER TABLE agent_application ADD COLUMN photo_filename VARCHAR(120) DEFAULT ''"))
            if "photo_mime" not in existing_cols:
                conn.execute(text("ALTER TABLE agent_application ADD COLUMN photo_mime VARCHAR(40) DEFAULT ''"))
            if "reference_code_used" not in existing_cols:
                conn.execute(text("ALTER TABLE agent_application ADD COLUMN reference_code_used VARCHAR(24) DEFAULT ''"))
            if "referred_by_user_id" not in existing_cols:
                conn.execute(text("ALTER TABLE agent_application ADD COLUMN referred_by_user_id INTEGER"))
        if "user" in table_names:
            user_cols = {col["name"] for col in inspector.get_columns("user")}
            if "photo_filename" not in user_cols:
                conn.execute(text('ALTER TABLE "user" ADD COLUMN photo_filename VARCHAR(120) DEFAULT \'\''))
            if "photo_mime" not in user_cols:
                conn.execute(text('ALTER TABLE "user" ADD COLUMN photo_mime VARCHAR(40) DEFAULT \'\''))
            if "referral_code" not in user_cols:
                conn.execute(text('ALTER TABLE "user" ADD COLUMN referral_code VARCHAR(24)'))
            if "referred_by_user_id" not in user_cols:
                conn.execute(text('ALTER TABLE "user" ADD COLUMN referred_by_user_id INTEGER'))
            conn.execute(text('CREATE UNIQUE INDEX IF NOT EXISTS ix_user_referral_code ON "user" (referral_code)'))
            conn.execute(text('CREATE UNIQUE INDEX IF NOT EXISTS ix_user_referral_code_ci ON "user" (LOWER(referral_code))'))
        if "student" in table_names:
            student_cols = {col["name"] for col in inspector.get_columns("student")}
            student_additions = [
                ("father_name", "VARCHAR(120)"),
                ("aadhaar_number", "VARCHAR(20)"),
                ("religion", "VARCHAR(80)"),
                ("community", "VARCHAR(80)"),
                ("sub_caste", "VARCHAR(100)"),
                ("quota_type", "VARCHAR(40)"),
                ("management_fallback", "VARCHAR(10)"),
                ("tenth_mark", "VARCHAR(30)"),
                ("twelfth_mark", "VARCHAR(30)"),
                ("cutoff_mark", "VARCHAR(30)"),
                ("twelfth_group", "VARCHAR(120)"),
                ("counselling_id", "VARCHAR(120)"),
                ("counselling_password", "VARCHAR(255)"),
                ("documents_status", "VARCHAR(40)"),
            ]
            for col_name, col_type in student_additions:
                if col_name not in student_cols:
                    default_val = "Original Documents Not Received" if col_name == "documents_status" else ""
                    conn.execute(text(f"ALTER TABLE student ADD COLUMN {col_name} {col_type} DEFAULT '{default_val}'"))
            # Move any legacy status values cleanly into the new 3-status + documents_status model
            conn.execute(
                text(
                    "UPDATE student SET documents_status = 'Original Documents Not Received' "
                    "WHERE documents_status IS NULL OR documents_status = ''"
                )
            )
            conn.execute(
                text(
                    "UPDATE student SET documents_status = 'Original Documents Received', status = 'New Application' "
                    "WHERE status = 'Original Documents Received'"
                )
            )
            conn.execute(
                text(
                    "UPDATE student SET status = 'New Application' "
                    "WHERE status NOT IN ('New Application', 'Admission Completed', 'Rejected')"
                )
            )


class IdCounter(db.Model):
    prefix = db.Column(db.String(24), primary_key=True)
    last_number = db.Column(db.Integer, nullable=False, default=0)


class UploadedFile(db.Model):
    """Stores sanitized agent photos and Aadhaar images safely inside PostgreSQL for ephemeral hosts like Render."""
    id = db.Column(db.Integer, primary_key=True)
    storage_key = db.Column(db.String(120), unique=True, nullable=False, index=True)
    category = db.Column(db.String(20), nullable=False, index=True)
    mime_type = db.Column(db.String(40), nullable=False, default="image/jpeg")
    size_bytes = db.Column(db.Integer, nullable=False, default=0)
    data = db.Column(db.LargeBinary, nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now)


class AgentApplication(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    application_id = db.Column(db.String(24), unique=True, nullable=False)
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(160), unique=True, nullable=False, index=True)
    phone = db.Column(db.String(30), nullable=False)
    designation = db.Column(db.String(80), default="Admission Consultant")
    city = db.Column(db.String(100), default="")
    notes = db.Column(db.Text, default="")
    pending_username = db.Column(db.String(80), default="")
    pending_password_hash = db.Column(db.String(255), default="")
    aadhaar_filename = db.Column(db.String(120), default="")
    aadhaar_mime = db.Column(db.String(40), default="")
    photo_filename = db.Column(db.String(120), default="")
    photo_mime = db.Column(db.String(40), default="")
    reference_code_used = db.Column(db.String(24), default="")
    referred_by_user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True, index=True)
    status = db.Column(db.String(20), default="Pending", nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now)
    reviewed_at = db.Column(db.DateTime)
    reviewed_by = db.Column(db.Integer)
    referrer = db.relationship("User", foreign_keys=[referred_by_user_id])


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(160), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="agent")
    agent_id = db.Column(db.String(24), unique=True)
    referral_code = db.Column(db.String(24), unique=True, index=True)
    referred_by_user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True, index=True)
    full_name = db.Column(db.String(120), nullable=False)
    phone = db.Column(db.String(30), default="")
    designation = db.Column(db.String(80), default="Admission Consultant")
    photo_filename = db.Column(db.String(120), default="")
    photo_mime = db.Column(db.String(40), default="")
    active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now)
    referrer = db.relationship("User", remote_side=[id], foreign_keys=[referred_by_user_id], backref=db.backref("referrals", lazy=True))


class Student(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    student_id = db.Column(db.String(24), unique=True, nullable=False, index=True)
    agent_user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    full_name = db.Column(db.String(120), nullable=False)
    father_name = db.Column(db.String(120), default="")
    dob = db.Column(db.String(20), default="")
    phone = db.Column(db.String(30), nullable=False)
    aadhaar_number = db.Column(db.String(20), default="")
    religion = db.Column(db.String(80), default="")
    community = db.Column(db.String(80), default="")
    sub_caste = db.Column(db.String(100), default="")
    school = db.Column(db.String(160), default="")
    location = db.Column(db.String(160), default="")
    college = db.Column(db.String(160), default="")
    course = db.Column(db.String(160), default="")
    quota_type = db.Column(db.String(40), default="")
    management_fallback = db.Column(db.String(10), default="")
    tenth_mark = db.Column(db.String(30), default="")
    twelfth_mark = db.Column(db.String(30), default="")
    cutoff_mark = db.Column(db.String(30), default="")
    twelfth_group = db.Column(db.String(120), default="")
    counselling_id = db.Column(db.String(120), default="")
    counselling_password = db.Column(db.String(255), default="")
    status = db.Column(db.String(40), default="New Application", nullable=False)
    documents_status = db.Column(db.String(40), default="Original Documents Not Received", nullable=False)
    remarks = db.Column(db.Text, default="")
    created_at = db.Column(db.DateTime, default=utc_now)
    updated_at = db.Column(db.DateTime, default=utc_now, onupdate=utc_now)
    agent = db.relationship("User", backref=db.backref("students", lazy=True))


class AdmissionHistory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    student_id = db.Column(db.String(24), nullable=False, index=True)
    old_status = db.Column(db.String(40), default="")
    new_status = db.Column(db.String(40), nullable=False)
    remarks = db.Column(db.Text, default="")
    updated_by = db.Column(db.String(120), nullable=False)
    updated_at = db.Column(db.DateTime, default=utc_now)


class PublicEnquiry(db.Model):
    """Public website enquiries — intentionally kept completely separate from the agent/admin portal."""
    id = db.Column(db.Integer, primary_key=True)
    enquiry_id = db.Column(db.String(24), unique=True, nullable=False, index=True)
    full_name = db.Column(db.String(120), nullable=False)
    phone = db.Column(db.String(30), nullable=False)
    email = db.Column(db.String(160), default="")
    district = db.Column(db.String(100), default="")
    preferred_college = db.Column(db.String(160), default="")
    preferred_course = db.Column(db.String(160), default="")
    message = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now)


class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    actor = db.Column(db.String(120), nullable=False)
    action = db.Column(db.String(100), nullable=False)
    record_id = db.Column(db.String(50), default="")
    created_at = db.Column(db.DateTime, default=utc_now)


def now_text(dt):
    return dt.strftime("%d %b %Y, %I:%M %p") if dt else "—"


def status_chip_class(status):
    if status in {"Admission Completed", "Original Documents Received"}:
        return "status-done"
    if status == "Rejected":
        return "status-rejected"
    return "status-pending"


@app.context_processor
def inject_globals():
    user = current_user()
    pending_count = 0
    if user and user.role == "admin":
        allowed_ids = _subtree_user_ids(user)
        pending_count = AgentApplication.query.filter(
            AgentApplication.status == "Pending",
            AgentApplication.referred_by_user_id.in_(allowed_ids),
        ).count()
    return {
        "admission_statuses": ADMISSION_STATUSES,
        "document_statuses": DOCUMENT_STATUSES,
        "agent_designations": AGENT_DESIGNATIONS,
        "quota_types": QUOTA_TYPES,
        "yes_no_options": YES_NO_OPTIONS,
        "now_text": now_text,
        "status_chip_class": status_chip_class,
        "current_user": user,
        "pending_count": pending_count,
        "show_demo_hint": IS_DEBUG and os.environ.get("ADMIN_PASSWORD", "ChangeMe123!") == "ChangeMe123!",
    }


def current_user():
    if hasattr(g, "_current_user"):
        return g._current_user
    uid = session.get("user_id")
    user = db.session.get(User, uid) if uid else None
    g._current_user = user
    return user


def _clear_session():
    session.clear()
    if hasattr(g, "_current_user"):
        delattr(g, "_current_user")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if not user or not user.active:
            _clear_session()
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if not user or not user.active:
            _clear_session()
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        if user.role != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def audit(action, record_id="", actor=None, commit=False):
    if actor is None:
        user = current_user()
        actor = user.username if user else "system"
    db.session.add(AuditLog(actor=str(actor)[:120], action=str(action)[:100], record_id=str(record_id)[:50]))
    if commit:
        db.session.commit()


def _max_existing_sequence(column, prefix):
    values = [row[0] for row in db.session.query(column).filter(column.isnot(None)).all()]
    numbers = [
        int(value[len(prefix):])
        for value in values
        if value.startswith(prefix) and value[len(prefix):].isdigit()
    ]
    return max(numbers, default=0)


def next_id(model, column, prefix, width=4):
    """Allocate a sequential ID atomically within the current DB transaction."""
    counter = (
        db.session.query(IdCounter)
        .filter_by(prefix=prefix)
        .with_for_update()
        .first()
    )
    if not counter:
        initial = _max_existing_sequence(column, prefix)
        counter = IdCounter(prefix=prefix, last_number=initial)
        db.session.add(counter)
        try:
            db.session.flush()
        except IntegrityError:
            db.session.rollback()
            counter = (
                db.session.query(IdCounter)
                .filter_by(prefix=prefix)
                .with_for_update()
                .one()
            )
    else:
        existing_max = _max_existing_sequence(column, prefix)
        if existing_max > counter.last_number:
            counter.last_number = existing_max
    counter.last_number += 1
    db.session.flush()
    return f"{prefix}{counter.last_number:0{width}d}"


def seed_admin():
    if not User.query.filter_by(role="admin").first():
        username = os.environ.get("ADMIN_USERNAME", "admin").strip().lower()
        email = os.environ.get("ADMIN_EMAIL", "admin@successmeet.local").strip().lower()
        password = os.environ.get("ADMIN_PASSWORD", "ChangeMe123!")
        if not IS_DEBUG and password == "ChangeMe123!":
            app.logger.warning("Admin account is seeded with the default demo password. Change ADMIN_PASSWORD immediately.")
        admin = User(
            username=username,
            email=email,
            password_hash=generate_password_hash(password),
            role="admin",
            referral_code="ADMN",
            full_name="Success Meets Admin",
            designation="Super Admin",
            active=True,
        )
        db.session.add(admin)
        db.session.commit()


def _generate_referral_code(name, existing_codes, is_admin=False):
    """Generate a unique 4-letter uppercase reference code derived from the user's name."""
    if is_admin and "ADMN" not in existing_codes:
        return "ADMN"
    letters = re.sub(r"[^A-Za-z]", "", name or "").upper()
    if len(letters) < 4:
        base = (letters + "XXXX")[:4]
    else:
        base = letters[:4]
    if base not in existing_codes:
        return base
    # Try first 3 letters + remaining letters from name
    prefix3 = base[:3]
    for ch in letters[4:]:
        candidate = prefix3 + ch
        if candidate not in existing_codes:
            return candidate
    # Try first 3 letters + A-Z
    for code in range(ord("A"), ord("Z") + 1):
        candidate = prefix3 + chr(code)
        if candidate not in existing_codes:
            return candidate
    # Try first 2 letters + AA..ZZ
    prefix2 = base[:2]
    for c1 in range(ord("A"), ord("Z") + 1):
        for c2 in range(ord("A"), ord("Z") + 1):
            candidate = prefix2 + chr(c1) + chr(c2)
            if candidate not in existing_codes:
                return candidate
    # Final fallback: random 4 uppercase letters
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(4))
        if candidate not in existing_codes:
            return candidate


def _ensure_referral_codes():
    """Assign or upgrade accounts to unique 4-letter name-based reference codes."""
    changed = False
    all_users = User.query.order_by(User.id.asc()).all()
    existing_codes = {
        u.referral_code.upper()
        for u in all_users
        if u.referral_code and re.fullmatch(r"[A-Z]{4}", u.referral_code.upper())
    }
    code_updates = {}
    for user in all_users:
        current = (user.referral_code or "").upper()
        if re.fullmatch(r"[A-Z]{4}", current):
            continue
        is_admin = user.role == "admin"
        preferred_name = user.username if is_admin else user.full_name
        new_code = _generate_referral_code(preferred_name, existing_codes, is_admin=is_admin)
        if current:
            code_updates[current] = new_code
        user.referral_code = new_code
        existing_codes.add(new_code)
        changed = True
    if code_updates:
        for old_code, new_code in code_updates.items():
            AgentApplication.query.filter(
                func.upper(AgentApplication.reference_code_used) == old_code
            ).update({"reference_code_used": new_code}, synchronize_session=False)
    if changed:
        db.session.commit()


def _primary_admin_id(all_users=None):
    if all_users is not None:
        admin_ids = [u.id for u in all_users if u.role == "admin"]
        return min(admin_ids) if admin_ids else None
    return db.session.query(func.min(User.id)).filter(User.role == "admin").scalar()


def _subtree_user_ids(root_user, all_users=None):
    """Return the set of user IDs belonging to root_user's own tree (including root_user)."""
    if all_users is None:
        all_users = User.query.all()
    is_primary_admin = root_user.role == "admin" and root_user.id == _primary_admin_id(all_users)
    children_map = defaultdict(list)
    user_ids = {u.id for u in all_users}
    for u in all_users:
        if u.id == root_user.id or u.role == "admin":
            continue
        parent_id = u.referred_by_user_id
        if parent_id and parent_id in user_ids and parent_id != u.id:
            children_map[parent_id].append(u.id)
        elif is_primary_admin and u.role == "agent" and not parent_id:
            children_map[root_user.id].append(u.id)

    allowed = {root_user.id}
    queue = [root_user.id]
    while queue:
        current_id = queue.pop()
        for child_id in children_map.get(current_id, []):
            if child_id not in allowed:
                allowed.add(child_id)
                queue.append(child_id)
    return allowed


def _build_hierarchy_tree(root_user, all_users, student_counts, include_unassigned_under_root=False):
    """Build a cycle-safe recursive referral tree node dictionary."""
    children_map = defaultdict(list)
    user_ids = {u.id for u in all_users}
    for u in all_users:
        if u.id == root_user.id or u.role == "admin":
            continue
        parent_id = u.referred_by_user_id
        if parent_id and parent_id in user_ids and parent_id != u.id:
            children_map[parent_id].append(u)
        elif include_unassigned_under_root and u.role == "agent" and not parent_id:
            children_map[root_user.id].append(u)

    for key in children_map:
        children_map[key].sort(key=lambda u: (u.full_name.lower(), u.id))

    visited = set()

    def build_node(user):
        visited.add(user.id)
        child_nodes = []
        for child in children_map.get(user.id, []):
            if child.id not in visited:
                child_nodes.append(build_node(child))
        direct_count = len(child_nodes)
        team_count = sum(1 + c["team_count"] for c in child_nodes)
        return {
            "user": user,
            "children": child_nodes,
            "direct_count": direct_count,
            "team_count": team_count,
            "student_count": student_counts.get(user.id, 0),
        }

    return build_node(root_user)


def _public_base_url():
    configured = os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")
    if configured:
        return configured
    return request.url_root.rstrip("/")


def _colleges_lastmod():
    try:
        mtime = os.path.getmtime(os.path.join(BASE_DIR, "colleges_data.py"))
        return datetime.fromtimestamp(mtime, tz=timezone.utc).strftime("%Y-%m-%d")
    except OSError:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d")


@app.after_request
def apply_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "script-src 'self'; "
        "object-src 'none'; "
        "form-action 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'",
    )
    if request.is_secure or app.config["SESSION_COOKIE_SECURE"]:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    cacheable_endpoints = {
        "static",
        "index",
        "college_detail",
        "healthz",
        "favicon",
        "apple_touch_icon",
        "robots",
        "sitemap",
    }
    if request.endpoint not in cacheable_endpoints and not (request.endpoint == "enquiry" and request.method == "GET"):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
    return response


@app.route("/favicon.ico")
def favicon():
    return send_file(
        os.path.join(BASE_DIR, "static", "favicon.ico"),
        mimetype="image/vnd.microsoft.icon",
        max_age=86400,
    )


@app.route("/apple-touch-icon.png")
def apple_touch_icon():
    return send_file(
        os.path.join(BASE_DIR, "static", "img", "apple-touch-icon.png"),
        mimetype="image/png",
        max_age=86400,
    )


@app.route("/robots.txt")
def robots():
    base_url = _public_base_url()
    lines = [
        "User-agent: *",
        "Allow: /",
        "Allow: /colleges/",
        "Allow: /enquiry",
        "Disallow: /admin/",
        "Disallow: /applications",
        "Disallow: /agents",
        "Disallow: /students",
        "Disallow: /users/",
        "Disallow: /settings",
        "Disallow: /dashboard",
        "Disallow: /my-team",
        "Disallow: /id-card",
        "Disallow: /login",
        "Disallow: /logout",
        "Disallow: /apply",
        "Disallow: /healthz",
        "",
        f"Sitemap: {base_url}/sitemap.xml",
        "",
    ]
    resp = Response("\n".join(lines), mimetype="text/plain; charset=utf-8")
    resp.headers["Cache-Control"] = "public, max-age=3600"
    return resp


@app.route("/sitemap.xml")
def sitemap():
    from xml.sax.saxutils import escape as xml_escape

    base_url = _public_base_url()
    lastmod = _colleges_lastmod()
    entries = [
        (f"{base_url}/", lastmod, "weekly", "1.0"),
        (f"{base_url}/enquiry", lastmod, "monthly", "0.8"),
    ]
    for college in COLLEGES:
        entries.append((f"{base_url}/colleges/{college['slug']}", lastmod, "monthly", "0.8"))

    xml_parts = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ]
    for loc, mod, freq, prio in entries:
        xml_parts.append(
            f"  <url><loc>{xml_escape(loc)}</loc><lastmod>{mod}</lastmod>"
            f"<changefreq>{freq}</changefreq><priority>{prio}</priority></url>"
        )
    xml_parts.append("</urlset>")
    resp = Response("\n".join(xml_parts), mimetype="application/xml; charset=utf-8")
    resp.headers["Cache-Control"] = "public, max-age=3600"
    return resp


@app.route("/healthz")
def healthz():
    try:
        db.session.execute(text("SELECT 1"))
        return jsonify({"status": "ok"}), 200
    except Exception:
        db.session.rollback()
        return jsonify({"status": "error"}), 503


@app.route("/")
def index():
    if current_user():
        return redirect(url_for("dashboard"))
    total_departments = sum(len(c["departments"]) for c in COLLEGES)
    base_url = _public_base_url()
    canonical_url = f"{base_url}/"
    og_image = f"{base_url}{url_for('static', filename='img/logo.png')}"
    structured_data = {
        "@context": "https://schema.org",
        "@type": "EducationalOrganization",
        "name": "SuccessMeets Educational Consultancy",
        "alternateName": ["Success Meets", "SuccessMeets", "Success Meets Educational Consultancy"],
        "url": canonical_url,
        "logo": og_image,
        "telephone": "+91-9345422503",
        "email": "rithicksellamuthu@gmail.com",
        "address": {
            "@type": "PostalAddress",
            "addressLocality": "Namakkal",
            "addressRegion": "Tamil Nadu",
            "addressCountry": "IN",
        },
        "sameAs": [
            "https://www.instagram.com/success_meet_edu?bqrl=dDE1cm5qNW80dGNr",
        ],
    }
    return render_template(
        "landing.html",
        featured_slides=FEATURED_SLIDES,
        colleges=COLLEGES,
        college_by_slug=COLLEGE_BY_SLUG,
        districts=DISTRICTS,
        colleges_by_district=COLLEGES_BY_DISTRICT,
        total_departments=total_departments,
        canonical_url=canonical_url,
        og_image=og_image,
        structured_data=structured_data,
    )


@app.route("/colleges/<slug>")
def college_detail(slug):
    college = COLLEGE_BY_SLUG.get(slug)
    if not college:
        abort(404)
    base_url = _public_base_url()
    canonical_url = f"{base_url}/colleges/{college['slug']}"
    og_image = (
        f"{base_url}{url_for('static', filename=college['photo'])}"
        if college.get("photo")
        else f"{base_url}{url_for('static', filename='img/logo.png')}"
    )
    sample_depts = ", ".join(d["name"] for d in college["departments"][:5])
    meta_description = (
        f"{college['name']} ({college['district']}) — Explore {len(college['departments'])} departments "
        f"and academic objectives including {sample_depts}. Guided by SuccessMeets Educational Consultancy."
    )
    structured_data = {
        "@context": "https://schema.org",
        "@type": "BreadcrumbList",
        "itemListElement": [
            {"@type": "ListItem", "position": 1, "name": "Home", "item": f"{base_url}/"},
            {"@type": "ListItem", "position": 2, "name": college["district"], "item": f"{base_url}/#directory"},
            {"@type": "ListItem", "position": 3, "name": college["name"], "item": canonical_url},
        ],
    }
    return render_template(
        "college_detail.html",
        college=college,
        canonical_url=canonical_url,
        og_image=og_image,
        meta_description=meta_description,
        structured_data=structured_data,
    )


@app.route("/enquiry", methods=["GET", "POST"])
def enquiry():
    college_names = sorted({c["name"] for c in COLLEGES})
    base_url = _public_base_url()
    canonical_url = f"{base_url}/enquiry"
    og_image = f"{base_url}{url_for('static', filename='img/logo.png')}"
    structured_data = {
        "@context": "https://schema.org",
        "@type": "ContactPage",
        "name": "Admission Enquiry · SuccessMeets Educational Consultancy",
        "url": canonical_url,
        "description": "Submit a student admission enquiry for engineering, AI, biomedical, MBA, MCA, or MBBS abroad programmes.",
    }
    seo_ctx = {
        "canonical_url": canonical_url,
        "og_image": og_image,
        "structured_data": structured_data,
    }
    if request.method == "POST":
        rate_key = f"enquiry:{_client_ip()}"
        if not _check_rate_limit(rate_key, max_attempts=10, window_seconds=3600):
            flash("Too many enquiries submitted recently. Please try again later.", "danger")
            return render_template("enquiry.html", college_names=college_names, form_data=request.form, submitted_id=None, **seo_ctx), 429

        full_name = request.form.get("full_name", "").strip()
        phone = request.form.get("phone", "").strip()
        email = request.form.get("email", "").strip().lower()
        district = request.form.get("district", "").strip()
        preferred_college = request.form.get("preferred_college", "").strip()
        preferred_course = request.form.get("preferred_course", "").strip()
        message = request.form.get("message", "").strip()
        form_data = {
            "full_name": full_name,
            "phone": phone,
            "email": email,
            "district": district,
            "preferred_college": preferred_college,
            "preferred_course": preferred_course,
            "message": message,
        }

        if not full_name or not phone or not message:
            flash("Please enter your name, mobile number, and enquiry message.", "danger")
            return render_template("enquiry.html", college_names=college_names, form_data=form_data, submitted_id=None, **seo_ctx)
        if not PHONE_RE.match(phone):
            flash("Please enter a valid mobile number.", "danger")
            return render_template("enquiry.html", college_names=college_names, form_data=form_data, submitted_id=None, **seo_ctx)
        if email and not EMAIL_RE.match(email):
            flash("Please enter a valid email address.", "danger")
            return render_template("enquiry.html", college_names=college_names, form_data=form_data, submitted_id=None, **seo_ctx)
        if (
            len(full_name) > 120
            or len(phone) > 30
            or len(email) > 160
            or len(district) > 100
            or len(preferred_college) > 160
            or len(preferred_course) > 160
            or len(message) > 2000
        ):
            flash("One or more fields exceed the maximum allowed length.", "danger")
            return render_template("enquiry.html", college_names=college_names, form_data=form_data, submitted_id=None, **seo_ctx)

        try:
            record = PublicEnquiry(
                enquiry_id=next_id(PublicEnquiry, PublicEnquiry.enquiry_id, "SM-ENQ-"),
                full_name=full_name,
                phone=phone,
                email=email,
                district=district,
                preferred_college=preferred_college,
                preferred_course=preferred_course,
                message=message,
            )
            db.session.add(record)
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("Could not submit your enquiry right now. Please try again.", "danger")
            return render_template("enquiry.html", college_names=college_names, form_data=form_data, submitted_id=None, **seo_ctx)

        _record_rate_hit(rate_key)
        return render_template("enquiry.html", college_names=college_names, form_data={}, submitted_id=record.enquiry_id, **seo_ctx)

    prefill_college = request.args.get("college", "").strip()[:160]
    return render_template(
        "enquiry.html",
        college_names=college_names,
        form_data={"preferred_college": prefill_college} if prefill_college else {},
        submitted_id=None,
        **seo_ctx,
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        identity = request.form.get("identity", "").strip().lower()[:160]
        password = request.form.get("password", "")
        rate_key = f"login:{_client_ip()}:{identity}"
        if not _check_rate_limit(rate_key, max_attempts=10, window_seconds=900):
            flash("Too many failed login attempts. Please wait 15 minutes and try again.", "danger")
            return render_template("login.html"), 429

        user = User.query.filter(
            (func.lower(User.username) == identity) | (func.lower(User.email) == identity)
        ).first()
        password_hash = user.password_hash if user else DUMMY_PASSWORD_HASH
        password_ok = check_password_hash(password_hash, password)

        if user and user.active and password_ok:
            _clear_session()
            session["user_id"] = user.id
            session.permanent = True
            g._current_user = user
            audit("login_success", user.agent_id or user.username, actor=user.username, commit=True)
            flash(f"Welcome back, {user.full_name.split()[0]}.", "success")
            return redirect(url_for("dashboard"))

        _record_rate_hit(rate_key)
        audit("login_failed", identity[:50], actor="anonymous", commit=True)
        flash("Invalid login details or account not yet approved.", "danger")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    user = current_user()
    audit("logout", user.agent_id or user.username, actor=user.username, commit=True)
    _clear_session()
    flash("You have been signed out.", "success")
    return redirect(url_for("index"))


@app.route("/apply", methods=["GET", "POST"])
def apply():
    if request.method == "POST":
        rate_key = f"apply:{_client_ip()}"
        if not _check_rate_limit(rate_key, max_attempts=8, window_seconds=3600):
            flash("Too many applications submitted recently. Please try again later.", "danger")
            return render_template("apply.html", form_data=request.form), 429

        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        designation = request.form.get("designation", "Admission Consultant").strip()
        city = request.form.get("city", "").strip()
        notes = request.form.get("notes", "").strip()
        password = request.form.get("password", "")
        username = request.form.get("username", "").strip().lower()
        reference_code = request.form.get("reference_code", "").strip().upper()
        form_data = {
            "full_name": full_name,
            "email": email,
            "phone": phone,
            "designation": designation,
            "city": city,
            "notes": notes,
            "username": username,
            "reference_code": reference_code,
        }

        if not all([full_name, email, phone, username, password, reference_code]):
            flash("Please complete all required fields, including the reference code.", "danger")
            return render_template("apply.html", form_data=form_data)
        if len(full_name) > 120 or len(email) > 160 or len(phone) > 30 or len(city) > 100 or len(notes) > 2000 or len(reference_code) > 24:
            flash("One or more fields exceed the maximum allowed length.", "danger")
            return render_template("apply.html", form_data=form_data)
        referrer = User.query.filter(
            func.upper(User.referral_code) == reference_code,
            User.active.is_(True),
        ).first()
        if not referrer:
            flash("Invalid or inactive reference code. Please check the code provided by your sponsor or administrator.", "danger")
            return render_template("apply.html", form_data=form_data)
        if not EMAIL_RE.match(email):
            flash("Please enter a valid email address.", "danger")
            return render_template("apply.html", form_data=form_data)
        if not USERNAME_RE.match(username):
            flash("Username must be 3–80 characters using letters, numbers, dots, underscores, hyphens, or @.", "danger")
            return render_template("apply.html", form_data=form_data)
        if not PHONE_RE.match(phone):
            flash("Please enter a valid mobile number.", "danger")
            return render_template("apply.html", form_data=form_data)
        if designation not in AGENT_DESIGNATIONS:
            designation = "Admission Consultant"
        if len(password) < 10 or len(password) > 128:
            flash("Use a password between 10 and 128 characters.", "warning")
            return render_template("apply.html", form_data=form_data)

        if User.query.filter((func.lower(User.username) == username) | (func.lower(User.email) == email)).first():
            flash("That username or email is already registered.", "danger")
            return render_template("apply.html", form_data=form_data)

        existing_app = AgentApplication.query.filter(func.lower(AgentApplication.email) == email).first()
        if existing_app:
            if existing_app.status == "Pending":
                flash("An application for this email is already pending.", "warning")
            elif existing_app.status == "Approved":
                flash("This email has already been approved. Please sign in.", "danger")
            else:
                flash("A previous application for this email was rejected. Please contact the administrator.", "warning")
            return render_template("apply.html", form_data=form_data)

        if AgentApplication.query.filter(
            func.lower(AgentApplication.pending_username) == username,
            AgentApplication.status == "Pending",
        ).first():
            flash("That username is already reserved by a pending application. Please choose another.", "danger")
            return render_template("apply.html", form_data=form_data)

        stored_photo, photo_mime, photo_db_obj, photo_error = _save_photo_upload(request.files.get("agent_photo"))
        if photo_error:
            flash(photo_error, "danger")
            return render_template("apply.html", form_data=form_data)

        stored_aadhaar, aadhaar_mime, aadhaar_db_obj, upload_error = _save_aadhaar_upload(request.files.get("aadhaar_card"))
        if upload_error:
            _cleanup_storage_key(stored_photo, PHOTO_UPLOAD_DIR)
            flash(upload_error, "danger")
            return render_template("apply.html", form_data=form_data)

        try:
            if photo_db_obj is not None:
                db.session.add(photo_db_obj)
            if aadhaar_db_obj is not None:
                db.session.add(aadhaar_db_obj)
            application = AgentApplication(
                application_id=next_id(AgentApplication, AgentApplication.application_id, "SM-APP-"),
                full_name=full_name,
                email=email,
                phone=phone,
                designation=designation,
                city=city,
                notes=notes,
                pending_username=username,
                pending_password_hash=generate_password_hash(password),
                aadhaar_filename=stored_aadhaar,
                aadhaar_mime=aadhaar_mime,
                photo_filename=stored_photo,
                photo_mime=photo_mime,
                reference_code_used=referrer.referral_code,
                referred_by_user_id=referrer.id,
            )
            db.session.add(application)
            audit("agent_applied", application.application_id, actor=username)
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            _cleanup_storage_key(stored_aadhaar, UPLOAD_DIR)
            _cleanup_storage_key(stored_photo, PHOTO_UPLOAD_DIR)
            flash("An application with that email already exists or a conflict occurred. Please try again.", "danger")
            return render_template("apply.html", form_data=form_data)
        except Exception:
            db.session.rollback()
            _cleanup_storage_key(stored_aadhaar, UPLOAD_DIR)
            _cleanup_storage_key(stored_photo, PHOTO_UPLOAD_DIR)
            raise

        _record_rate_hit(rate_key)
        flash("Application submitted. The Super Admin must approve it before you can sign in.", "success")
        return redirect(url_for("login"))
    return render_template("apply.html", form_data={})


@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    if user.role == "admin":
        allowed_ids = _subtree_user_ids(user)
        agent_ids = allowed_ids - {user.id}
        total_agents = (
            User.query.filter(User.id.in_(agent_ids), User.role == "agent", User.active.is_(True)).count()
            if agent_ids
            else 0
        )
        pending = AgentApplication.query.filter(
            AgentApplication.status == "Pending",
            AgentApplication.referred_by_user_id.in_(allowed_ids),
        ).count()
        grouped = dict(
            db.session.query(Student.status, func.count(Student.id))
            .filter(Student.agent_user_id.in_(allowed_ids))
            .group_by(Student.status)
            .all()
        )
        status_counts = {s: grouped.get(s, 0) for s in ADMISSION_STATUSES}
        total_students = sum(status_counts.values())
        completed = status_counts.get("Admission Completed", 0)
        latest_students = (
            Student.query.filter(Student.agent_user_id.in_(allowed_ids))
            .order_by(Student.created_at.desc())
            .limit(8)
            .all()
        )
        applications = (
            AgentApplication.query.filter(
                AgentApplication.status == "Pending",
                AgentApplication.referred_by_user_id.in_(allowed_ids),
            )
            .order_by(AgentApplication.created_at.desc())
            .limit(6)
            .all()
        )
        return render_template(
            "admin_dashboard.html",
            total_agents=total_agents,
            pending=pending,
            total_students=total_students,
            completed=completed,
            latest_students=latest_students,
            status_counts=status_counts,
            applications=applications,
        )
    students = Student.query.filter_by(agent_user_id=user.id).order_by(Student.created_at.desc()).all()
    total = len(students)
    completed = sum(1 for s in students if s.status == "Admission Completed")
    ongoing = sum(1 for s in students if s.status == "New Application")
    return render_template("agent_dashboard.html", students=students, total=total, completed=completed, ongoing=ongoing)


@app.route("/admin/applications")
@admin_required
def applications():
    status = request.args.get("status", "Pending")
    if status not in ["Pending", "Approved", "Rejected"]:
        status = "Pending"
    allowed_ids = _subtree_user_ids(current_user())
    apps = (
        AgentApplication.query.filter(
            AgentApplication.status == status,
            AgentApplication.referred_by_user_id.in_(allowed_ids),
        )
        .order_by(AgentApplication.created_at.desc())
        .all()
    )
    return render_template("applications.html", applications=apps, selected_status=status)


@app.route("/admin/applications/<int:app_id>/aadhaar")
@admin_required
def view_aadhaar(app_id):
    application = db.session.get(AgentApplication, app_id)
    if not application or not application.aadhaar_filename:
        abort(404)
    allowed_ids = _subtree_user_ids(current_user())
    if application.referred_by_user_id not in allowed_ids:
        abort(403)
    raw, mime = _read_upload_bytes("aadhaar", application.aadhaar_filename, UPLOAD_DIR, application.aadhaar_mime or "image/jpeg")
    if raw is None:
        abort(404)
    audit("aadhaar_viewed", application.application_id, commit=True)
    as_download = request.args.get("download") == "1"
    ext = "jpg" if mime == "image/jpeg" else application.aadhaar_filename.rsplit(".", 1)[-1]
    safe_app_id = re.sub(r"[^A-Za-z0-9_-]", "", application.application_id or "application")
    return send_file(
        BytesIO(raw),
        mimetype=mime,
        as_attachment=as_download,
        download_name=f"{safe_app_id}-aadhaar.{ext}",
        max_age=0,
    )


@app.route("/admin/applications/<int:app_id>/photo")
@admin_required
def view_application_photo(app_id):
    application = db.session.get(AgentApplication, app_id)
    if not application or not application.photo_filename:
        abort(404)
    allowed_ids = _subtree_user_ids(current_user())
    if application.referred_by_user_id not in allowed_ids:
        abort(403)
    raw, mime = _read_upload_bytes("photo", application.photo_filename, PHOTO_UPLOAD_DIR, application.photo_mime or "image/jpeg")
    if raw is None:
        abort(404)
    ext = "jpg" if mime == "image/jpeg" else application.photo_filename.rsplit(".", 1)[-1]
    safe_app_id = re.sub(r"[^A-Za-z0-9_-]", "", application.application_id or "application")
    return send_file(
        BytesIO(raw),
        mimetype=mime,
        as_attachment=request.args.get("download") == "1",
        download_name=f"{safe_app_id}-photo.{ext}",
        max_age=0,
    )


@app.route("/users/<int:user_id>/photo")
@login_required
def user_photo(user_id):
    viewer = current_user()
    if viewer.id != user_id and user_id not in _subtree_user_ids(viewer):
        abort(403)
    target = db.session.get(User, user_id)
    if not target or not target.photo_filename:
        abort(404)
    raw, mime = _read_upload_bytes("photo", target.photo_filename, PHOTO_UPLOAD_DIR, target.photo_mime or "image/jpeg")
    if raw is None:
        abort(404)
    return send_file(
        BytesIO(raw),
        mimetype=mime,
        as_attachment=False,
        max_age=0,
    )


@app.route("/agent-photo")
@login_required
def agent_photo():
    user = current_user()
    if user.role != "agent" or not user.photo_filename:
        abort(404)
    raw, mime = _read_upload_bytes("photo", user.photo_filename, PHOTO_UPLOAD_DIR, user.photo_mime or "image/jpeg")
    if raw is None:
        abort(404)
    return send_file(
        BytesIO(raw),
        mimetype=mime,
        as_attachment=False,
        max_age=0,
    )


@app.route("/admin/applications/<int:app_id>/review", methods=["POST"])
@admin_required
def review_application(app_id):
    application = db.session.get(AgentApplication, app_id)
    if not application:
        abort(404)
    allowed_ids = _subtree_user_ids(current_user())
    if application.referred_by_user_id not in allowed_ids:
        abort(403)
    decision = request.form.get("decision")
    if application.status != "Pending":
        flash("This application has already been reviewed.", "warning")
        return redirect(url_for("applications"))
    if decision == "approve":
        chosen_username = (application.pending_username or "").strip().lower()
        stored_hash = application.pending_password_hash
        if not chosen_username or not stored_hash:
            flash("Could not find the pending account details. Ask the applicant to submit again.", "danger")
            return redirect(url_for("applications"))
        if User.query.filter(
            (func.lower(User.username) == chosen_username) | (func.lower(User.email) == application.email.lower())
        ).first():
            flash("Username or email is already in use. Reject or resolve the duplicate before approval.", "danger")
            return redirect(url_for("applications"))
        try:
            existing_codes = {
                row[0].upper()
                for row in db.session.query(User.referral_code).filter(User.referral_code.isnot(None)).all()
            }
            new_ref_code = _generate_referral_code(application.full_name, existing_codes, is_admin=False)
            agent = User(
                username=chosen_username,
                email=application.email.lower(),
                password_hash=stored_hash,
                role="agent",
                agent_id=next_id(User, User.agent_id, "SM-AG-", width=4),
                referral_code=new_ref_code,
                referred_by_user_id=application.referred_by_user_id,
                full_name=application.full_name,
                phone=application.phone,
                designation=application.designation,
                photo_filename=application.photo_filename or "",
                photo_mime=application.photo_mime or "",
                active=True,
            )
            db.session.add(agent)
            application.status = "Approved"
            application.reviewed_at = utc_now()
            application.reviewed_by = current_user().id
            audit("agent_approved", agent.agent_id)
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("Could not approve agent due to a conflicting username, email, or agent ID.", "danger")
            return redirect(url_for("applications"))
        flash(
            f"Agent approved. Assigned ID: {agent.agent_id}. For this local demo, share credentials securely; production should send an activation link.",
            "success",
        )
    elif decision == "reject":
        application.status = "Rejected"
        application.reviewed_at = utc_now()
        application.reviewed_by = current_user().id
        audit("agent_rejected", application.application_id)
        db.session.commit()
        flash("Application rejected.", "success")
    else:
        flash("Unknown decision.", "danger")
    return redirect(url_for("applications"))


@app.route("/admin/agents")
@admin_required
def agents():
    query = request.args.get("q", "").strip()[:100]
    admin_user = current_user()
    allowed_agent_ids = _subtree_user_ids(admin_user) - {admin_user.id}
    if not allowed_agent_ids:
        return render_template("agents.html", agents=[], query=query, student_counts={})
    base = User.query.filter(User.role == "agent", User.id.in_(allowed_agent_ids))
    if query:
        like = f"%{_escape_like(query)}%"
        base = base.filter(
            User.full_name.ilike(like, escape="\\")
            | User.agent_id.ilike(like, escape="\\")
            | User.email.ilike(like, escape="\\")
            | User.referral_code.ilike(like, escape="\\")
        )
    all_agents = base.order_by(User.created_at.desc()).all()
    student_counts = dict(
        db.session.query(Student.agent_user_id, func.count(Student.id))
        .filter(Student.agent_user_id.in_(allowed_agent_ids))
        .group_by(Student.agent_user_id)
        .all()
    )
    return render_template("agents.html", agents=all_agents, query=query, student_counts=student_counts)


@app.route("/admin/network")
@admin_required
def admin_network():
    all_users = User.query.order_by(User.created_at.asc()).all()
    admin_root = current_user()
    allowed_ids = _subtree_user_ids(admin_root, all_users)
    scoped_users = [u for u in all_users if u.id in allowed_ids]
    student_counts = dict(
        db.session.query(Student.agent_user_id, func.count(Student.id))
        .filter(Student.agent_user_id.in_(allowed_ids))
        .group_by(Student.agent_user_id)
        .all()
    )
    is_primary = admin_root.id == _primary_admin_id(all_users)
    root_node = _build_hierarchy_tree(admin_root, scoped_users, student_counts, include_unassigned_under_root=is_primary)
    return render_template(
        "network_tree.html",
        roots=[root_node],
        is_admin_view=True,
        total_agents_in_tree=root_node["team_count"],
        direct_referrals=root_node["direct_count"],
        total_students_in_tree=_sum_tree_students(root_node),
    )


def _sum_tree_students(node):
    return node["student_count"] + sum(_sum_tree_students(c) for c in node["children"])


@app.route("/my-team")
@login_required
def my_team():
    user = current_user()
    if user.role == "admin":
        return redirect(url_for("admin_network"))
    all_users = User.query.order_by(User.created_at.asc()).all()
    # Agents may only see their own admission count — never other agents' admissions or counts.
    own_student_count = Student.query.filter_by(agent_user_id=user.id).count()
    student_counts = {user.id: own_student_count}
    root_node = _build_hierarchy_tree(user, all_users, student_counts, include_unassigned_under_root=False)
    return render_template(
        "network_tree.html",
        roots=[root_node],
        is_admin_view=False,
        total_agents_in_tree=root_node["team_count"],
        direct_referrals=root_node["direct_count"],
        total_students_in_tree=own_student_count,
    )


@app.route("/admin/agents/<int:user_id>/toggle", methods=["POST"])
@admin_required
def toggle_agent(user_id):
    agent = db.session.get(User, user_id)
    if not agent or agent.role != "agent":
        abort(404)
    allowed_agent_ids = _subtree_user_ids(current_user()) - {current_user().id}
    if agent.id not in allowed_agent_ids:
        abort(403)
    agent.active = not agent.active
    audit("agent_activated" if agent.active else "agent_deactivated", agent.agent_id)
    db.session.commit()
    flash(f"{agent.full_name}'s account has been {'activated' if agent.active else 'deactivated'}.", "success")
    return redirect(url_for("agents"))


@app.route("/students")
@login_required
def students():
    user = current_user()
    query = request.args.get("q", "").strip()[:100]
    status = request.args.get("status", "").strip()
    agent_param = request.args.get("agent", "").strip()
    selected_agent = None
    agents_list = []

    base = Student.query
    if user.role != "admin":
        base = base.filter_by(agent_user_id=user.id)
    else:
        allowed_ids = _subtree_user_ids(user)
        base = base.filter(Student.agent_user_id.in_(allowed_ids))
        agents_list = (
            User.query.filter(User.id.in_(allowed_ids))
            .order_by(User.role.desc(), User.full_name.asc())
            .all()
        )
        if agent_param.isdigit():
            selected_agent = int(agent_param)
            if selected_agent in allowed_ids:
                base = base.filter(Student.agent_user_id == selected_agent)
            else:
                base = base.filter(Student.id == -1)
    if query:
        like = f"%{_escape_like(query)}%"
        if user.role == "admin":
            base = base.join(User, Student.agent_user_id == User.id).filter(
                Student.full_name.ilike(like, escape="\\")
                | Student.student_id.ilike(like, escape="\\")
                | Student.phone.ilike(like, escape="\\")
                | User.full_name.ilike(like, escape="\\")
                | User.agent_id.ilike(like, escape="\\")
            )
        else:
            base = base.filter(
                Student.full_name.ilike(like, escape="\\")
                | Student.student_id.ilike(like, escape="\\")
                | Student.phone.ilike(like, escape="\\")
            )
    if status in ADMISSION_STATUSES:
        base = base.filter(Student.status == status)
    records = base.order_by(Student.created_at.desc()).all()
    return render_template(
        "students.html",
        students=records,
        query=query,
        selected_status=status,
        agents_list=agents_list,
        selected_agent=selected_agent,
    )


@app.route("/students/new", methods=["GET", "POST"])
@login_required
def new_student():
    if request.method == "POST":
        user = current_user()
        full_name = request.form.get("full_name", "").strip()
        father_name = request.form.get("father_name", "").strip()
        phone = request.form.get("phone", "").strip()
        dob = request.form.get("dob", "").strip()
        aadhaar_raw = request.form.get("aadhaar_number", "").strip()
        aadhaar_digits = re.sub(r"[\s-]", "", aadhaar_raw)
        religion = request.form.get("religion", "").strip()
        community = request.form.get("community", "").strip()
        sub_caste = request.form.get("sub_caste", "").strip()
        school = request.form.get("school", "").strip()
        location = request.form.get("location", "").strip()
        college = request.form.get("college", "").strip()
        course = request.form.get("course", "").strip()
        quota_type = request.form.get("quota_type", "").strip()
        management_fallback = request.form.get("management_fallback", "").strip()
        tenth_mark = request.form.get("tenth_mark", "").strip()
        twelfth_mark = request.form.get("twelfth_mark", "").strip()
        cutoff_mark = request.form.get("cutoff_mark", "").strip()
        twelfth_group = request.form.get("twelfth_group", "").strip()
        counselling_id = request.form.get("counselling_id", "").strip()
        counselling_password = request.form.get("counselling_password", "").strip()
        remarks = request.form.get("remarks", "").strip()
        form_data = {
            "full_name": full_name,
            "father_name": father_name,
            "phone": phone,
            "dob": dob,
            "aadhaar_number": aadhaar_raw,
            "religion": religion,
            "community": community,
            "sub_caste": sub_caste,
            "school": school,
            "location": location,
            "college": college,
            "course": course,
            "quota_type": quota_type,
            "management_fallback": management_fallback,
            "tenth_mark": tenth_mark,
            "twelfth_mark": twelfth_mark,
            "cutoff_mark": cutoff_mark,
            "twelfth_group": twelfth_group,
            "counselling_id": counselling_id,
            "remarks": remarks,
        }
        if not full_name or not phone:
            flash("Student name and phone number are required.", "danger")
            return render_template("student_form.html", student=None, form_data=form_data)
        if not PHONE_RE.match(phone):
            flash("Please enter a valid mobile number.", "danger")
            return render_template("student_form.html", student=None, form_data=form_data)
        if aadhaar_digits and not AADHAAR_RE.match(aadhaar_digits):
            flash("Aadhaar number must be exactly 12 digits.", "danger")
            return render_template("student_form.html", student=None, form_data=form_data)
        if quota_type and quota_type not in QUOTA_TYPES:
            flash("Please select a valid quota type.", "danger")
            return render_template("student_form.html", student=None, form_data=form_data)
        if management_fallback and management_fallback not in YES_NO_OPTIONS:
            flash("Please select Yes or No for management quota willingness.", "danger")
            return render_template("student_form.html", student=None, form_data=form_data)
        if (
            len(full_name) > 120
            or len(father_name) > 120
            or len(phone) > 30
            or len(dob) > 20
            or len(religion) > 80
            or len(community) > 80
            or len(sub_caste) > 100
            or len(school) > 160
            or len(location) > 160
            or len(college) > 160
            or len(course) > 160
            or len(tenth_mark) > 30
            or len(twelfth_mark) > 30
            or len(cutoff_mark) > 30
            or len(twelfth_group) > 120
            or len(counselling_id) > 120
            or len(counselling_password) > 255
            or len(remarks) > 2000
        ):
            flash("One or more fields exceed the maximum allowed length.", "danger")
            return render_template("student_form.html", student=None, form_data=form_data)
        formatted_aadhaar = (
            f"{aadhaar_digits[:4]} {aadhaar_digits[4:8]} {aadhaar_digits[8:]}" if aadhaar_digits else ""
        )
        try:
            student = Student(
                student_id=next_id(Student, Student.student_id, "SM-ST-"),
                agent_user_id=user.id,
                full_name=full_name,
                father_name=father_name,
                dob=dob,
                phone=phone,
                aadhaar_number=formatted_aadhaar,
                religion=religion,
                community=community,
                sub_caste=sub_caste,
                school=school,
                location=location,
                college=college,
                course=course,
                quota_type=quota_type,
                management_fallback=management_fallback,
                tenth_mark=tenth_mark,
                twelfth_mark=twelfth_mark,
                cutoff_mark=cutoff_mark,
                twelfth_group=twelfth_group,
                counselling_id=counselling_id,
                counselling_password=counselling_password,
                status="New Application",
                remarks=remarks,
            )
            db.session.add(student)
            db.session.add(
                AdmissionHistory(
                    student_id=student.student_id,
                    old_status="",
                    new_status=student.status,
                    remarks="Student registered",
                    updated_by=user.username,
                )
            )
            audit("student_created", student.student_id)
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("Could not create student record due to a conflict. Please try again.", "danger")
            return render_template("student_form.html", student=None, form_data=form_data)
        flash(f"Student registered successfully. ID: {student.student_id}", "success")
        return redirect(url_for("students"))
    return render_template("student_form.html", student=None, form_data={})


@app.route("/students/<int:student_pk>")
@login_required
def student_detail(student_pk):
    user = current_user()
    student = db.session.get(Student, student_pk)
    if not student:
        abort(404)
    if user.role != "admin":
        if student.agent_user_id != user.id:
            abort(403)
    elif student.agent_user_id not in _subtree_user_ids(user):
        abort(403)
    history = (
        AdmissionHistory.query.filter_by(student_id=student.student_id)
        .order_by(AdmissionHistory.updated_at.desc())
        .all()
    )
    return render_template("student_detail.html", student=student, history=history)


@app.route("/students/<int:student_pk>/education", methods=["POST"])
@login_required
def update_student_education(student_pk):
    user = current_user()
    student = db.session.get(Student, student_pk)
    if not student:
        abort(404)
    if user.role != "admin":
        if student.agent_user_id != user.id:
            abort(403)
    elif student.agent_user_id not in _subtree_user_ids(user):
        abort(403)
    twelfth_mark = request.form.get("twelfth_mark", "").strip()
    cutoff_mark = request.form.get("cutoff_mark", "").strip()
    counselling_id = request.form.get("counselling_id", "").strip()
    counselling_password = request.form.get("counselling_password", "").strip()
    if (
        len(twelfth_mark) > 30
        or len(cutoff_mark) > 30
        or len(counselling_id) > 120
        or len(counselling_password) > 255
    ):
        flash("One or more updated fields exceed the maximum allowed length.", "danger")
        return redirect(url_for("student_detail", student_pk=student_pk))
    if (
        twelfth_mark == (student.twelfth_mark or "")
        and cutoff_mark == (student.cutoff_mark or "")
        and counselling_id == (student.counselling_id or "")
        and counselling_password == (student.counselling_password or "")
    ):
        flash("No changes to save.", "warning")
        return redirect(url_for("student_detail", student_pk=student_pk))
    student.twelfth_mark = twelfth_mark
    student.cutoff_mark = cutoff_mark
    student.counselling_id = counselling_id
    student.counselling_password = counselling_password
    student.updated_at = utc_now()
    audit("student_education_updated", student.student_id)
    db.session.commit()
    flash("12th mark, cutoff, and counselling details updated.", "success")
    return redirect(url_for("student_detail", student_pk=student_pk))


@app.route("/students/<int:student_pk>/documents", methods=["POST"])
@login_required
def update_student_documents(student_pk):
    user = current_user()
    student = db.session.get(Student, student_pk)
    if not student:
        abort(404)
    if student.agent_user_id != user.id:
        abort(403)
    new_doc_status = request.form.get("documents_status", "").strip()
    remarks = request.form.get("doc_remarks", "").strip()
    if new_doc_status not in DOCUMENT_STATUSES:
        flash("Invalid document status.", "danger")
        return redirect(url_for("student_detail", student_pk=student_pk))
    if len(remarks) > 2000:
        flash("Remarks must be 2000 characters or fewer.", "danger")
        return redirect(url_for("student_detail", student_pk=student_pk))
    old_doc_status = student.documents_status or "Original Documents Not Received"
    if new_doc_status == old_doc_status and not remarks:
        flash("No changes to save.", "warning")
        return redirect(url_for("student_detail", student_pk=student_pk))
    student.documents_status = new_doc_status
    if remarks:
        student.remarks = remarks
    student.updated_at = utc_now()
    db.session.add(
        AdmissionHistory(
            student_id=student.student_id,
            old_status=old_doc_status,
            new_status=new_doc_status,
            remarks=remarks,
            updated_by=user.username,
        )
    )
    audit("documents_status_updated", student.student_id)
    db.session.commit()
    flash("Original documents status updated.", "success")
    return redirect(url_for("student_detail", student_pk=student_pk))


@app.route("/students/<int:student_pk>/status", methods=["POST"])
@admin_required
def update_status(student_pk):
    student = db.session.get(Student, student_pk)
    if not student:
        abort(404)
    if student.agent_user_id not in _subtree_user_ids(current_user()):
        abort(403)
    new_status = request.form.get("status", "")
    remarks = request.form.get("remarks", "").strip()
    if new_status not in ADMISSION_STATUSES:
        flash("Invalid admission status.", "danger")
        return redirect(url_for("student_detail", student_pk=student_pk))
    if len(remarks) > 2000:
        flash("Remarks must be 2000 characters or fewer.", "danger")
        return redirect(url_for("student_detail", student_pk=student_pk))
    old = student.status
    if new_status == old and not remarks:
        flash("No changes to save.", "warning")
        return redirect(url_for("student_detail", student_pk=student_pk))
    student.status = new_status
    if remarks:
        student.remarks = remarks
    student.updated_at = utc_now()
    db.session.add(
        AdmissionHistory(
            student_id=student.student_id,
            old_status=old,
            new_status=new_status,
            remarks=remarks,
            updated_by=current_user().username,
        )
    )
    audit("admission_status_updated", student.student_id)
    db.session.commit()
    flash("Admission status updated.", "success")
    return redirect(url_for("student_detail", student_pk=student_pk))


@app.route("/id-card")
@login_required
def id_card():
    user = current_user()
    if user.role != "agent":
        flash("ID cards are available for approved agents.", "warning")
        return redirect(url_for("dashboard"))
    return render_template("id_card.html", agent=user)


@app.route("/id-card.pdf")
@login_required
def id_card_pdf():
    user = current_user()
    if user.role != "agent":
        abort(403)
    try:
        from reportlab.lib.colors import HexColor, white
        from reportlab.lib.pagesizes import A6, landscape
        from reportlab.pdfgen import canvas

        buffer = BytesIO()
        pdf = canvas.Canvas(buffer, pagesize=landscape(A6))
        w, h = landscape(A6)
        pdf.setFillColor(HexColor("#102A43"))
        pdf.roundRect(16, 16, w - 32, h - 32, 12, fill=1, stroke=0)
        pdf.setFillColor(HexColor("#46C2A8"))
        pdf.rect(16, h - 54, w - 32, 38, fill=1, stroke=0)
        logo_path = os.path.join(BASE_DIR, "static", "img", "logo.png")
        text_x = 28
        if os.path.isfile(logo_path):
            pdf.setFillColor(white)
            pdf.roundRect(24, h - 49, 28, 28, 6, fill=1, stroke=0)
            pdf.drawImage(logo_path, 26, h - 47, width=24, height=24, preserveAspectRatio=True, mask="auto")
            text_x = 60
        pdf.setFillColor(HexColor("#102A43"))
        pdf.setFont("Helvetica-Bold", 16)
        pdf.drawString(text_x, h - 40, "SUCCESS MEETS")

        # Draw agent photo box (falls back to initial badge when no photo is on file)
        photo_x, photo_y, photo_w, photo_h = 28, h - 156, 76, 88
        pdf.setFillColor(HexColor("#D7EEE8"))
        pdf.roundRect(photo_x, photo_y, photo_w, photo_h, 8, fill=1, stroke=0)
        photo_drawn = False
        photo_bytes, _photo_mime = _read_upload_bytes("photo", user.photo_filename, PHOTO_UPLOAD_DIR, user.photo_mime or "image/jpeg")
        if photo_bytes:
            try:
                from PIL import Image, ImageOps
                from reportlab.lib.utils import ImageReader

                Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
                with Image.open(BytesIO(photo_bytes)) as raw_img:
                    fitted = ImageOps.fit(raw_img.convert("RGB"), (304, 352), method=Image.Resampling.LANCZOS)
                    img_buf = BytesIO()
                    fitted.save(img_buf, format="PNG")
                    img_buf.seek(0)
                pdf.drawImage(ImageReader(img_buf), photo_x + 2, photo_y + 2, width=photo_w - 4, height=photo_h - 4)
                photo_drawn = True
            except Exception:
                photo_drawn = False
        if not photo_drawn:
            pdf.setFillColor(HexColor("#157F6B"))
            pdf.setFont("Helvetica-Bold", 28)
            initial = _safe_pdf_text((user.full_name or "A")[:1].upper(), 1)
            pdf.drawCentredString(photo_x + photo_w / 2, photo_y + photo_h / 2 - 10, initial)

        info_x = 120
        pdf.setFillColor(white)
        pdf.setFont("Helvetica-Bold", 13)
        pdf.drawString(info_x, h - 82, _safe_pdf_text(user.full_name, 34))
        pdf.setFont("Helvetica", 9)
        pdf.drawString(info_x, h - 101, _safe_pdf_text(user.designation or "Admission Consultant", 38))
        pdf.drawString(info_x, h - 120, f"Agent ID: {_safe_pdf_text(user.agent_id or 'Pending', 24)}")
        pdf.drawString(info_x, h - 136, f"Email: {_safe_pdf_text(user.email, 36)}")
        pdf.drawString(info_x, h - 152, "Authorized Success Meets Agent")
        pdf.showPage()
        pdf.save()
        buffer.seek(0)
        safe_id = re.sub(r"[^A-Za-z0-9_-]", "", user.agent_id or "agent")
        return send_file(
            buffer,
            as_attachment=True,
            download_name=f"{safe_id}-id-card.pdf",
            mimetype="application/pdf",
        )
    except ImportError:
        flash("PDF library is not installed. Run pip install -r requirements.txt.", "danger")
        return redirect(url_for("id_card"))


@app.route("/settings")
@login_required
def settings():
    return render_template("settings.html")


@app.errorhandler(CSRFError)
def handle_csrf_error(_error):
    return render_template(
        "error.html",
        code=400,
        title="Security token invalid",
        message="Your session form token expired or was invalid. Please refresh the page and try again.",
    ), 400


@app.errorhandler(403)
def forbidden(_error):
    return render_template(
        "error.html",
        code=403,
        title="Access denied",
        message="You do not have permission to access this page.",
    ), 403


@app.errorhandler(404)
def not_found(_error):
    return render_template(
        "error.html",
        code=404,
        title="Page not found",
        message="The page may have moved or you may have followed an invalid link.",
    ), 404


@app.errorhandler(405)
def method_not_allowed(_error):
    return render_template(
        "error.html",
        code=405,
        title="Method not allowed",
        message="This action cannot be performed with that request method.",
    ), 405


@app.errorhandler(413)
def request_too_large(_error):
    return render_template(
        "error.html",
        code=413,
        title="File too large",
        message="The submitted request exceeded the allowed limit. Keep each uploaded image under 3 MB.",
    ), 413


@app.errorhandler(429)
def too_many_requests(_error):
    return render_template(
        "error.html",
        code=429,
        title="Too many requests",
        message="Please wait a little while before trying again.",
    ), 429


@app.errorhandler(500)
def internal_error(_error):
    db.session.rollback()
    return render_template(
        "error.html",
        code=500,
        title="Something went wrong",
        message="An unexpected error occurred. Please try again.",
    ), 500


def _init_db_safe():
    """Initialize schema & seed data safely even when multiple Gunicorn workers boot simultaneously."""
    is_pg = db.engine.dialect.name == "postgresql"
    lock_id = 742910384
    if is_pg:
        with db.engine.connect() as lock_conn:
            lock_conn.execute(text("SELECT pg_advisory_lock(:lid)"), {"lid": lock_id})
            try:
                db.create_all()
                _ensure_schema_columns()
                if _env_bool("AUTO_SEED_ADMIN", default=True):
                    seed_admin()
                _ensure_referral_codes()
            finally:
                lock_conn.execute(text("SELECT pg_advisory_unlock(:lid)"), {"lid": lock_id})
                lock_conn.commit()
    else:
        db.create_all()
        _ensure_schema_columns()
        if _env_bool("AUTO_SEED_ADMIN", default=True):
            seed_admin()
        _ensure_referral_codes()


with app.app_context():
    _init_db_safe()


@app.cli.command("create-admin")
def create_admin_command():
    """Developer-only CLI command to create an isolated Super Admin account."""
    import click

    full_name = click.prompt("Full name").strip()
    username = click.prompt("Username").strip().lower()
    email = click.prompt("Email").strip().lower()
    custom_code = click.prompt("4-letter reference code (leave blank to auto-generate)", default="", show_default=False).strip().upper()
    password = click.prompt("Password", hide_input=True, confirmation_prompt=True)

    if not full_name or len(full_name) > 120:
        raise click.ClickException("Invalid full name.")
    if not USERNAME_RE.match(username):
        raise click.ClickException("Username must be 3–80 chars using letters, numbers, dots, underscores, hyphens, or @.")
    if len(email) > 160 or not EMAIL_RE.match(email):
        raise click.ClickException("Invalid email address.")
    if len(password) < 8 or len(password) > 128:
        raise click.ClickException("Password must be 8–128 characters.")
    if custom_code and not re.fullmatch(r"[A-Z]{4}", custom_code):
        raise click.ClickException("Reference code must be exactly 4 letters (A–Z).")
    if User.query.filter((func.lower(User.username) == username) | (func.lower(User.email) == email)).first():
        raise click.ClickException("Username or email already exists.")

    existing_codes = {
        row[0].upper()
        for row in db.session.query(User.referral_code).filter(User.referral_code.isnot(None)).all()
    }
    if custom_code:
        if custom_code in existing_codes:
            raise click.ClickException(f"Reference code '{custom_code}' is already in use.")
        ref_code = custom_code
    else:
        ref_code = _generate_referral_code(full_name, existing_codes, is_admin=False)

    admin_user = User(
        username=username,
        email=email,
        password_hash=generate_password_hash(password),
        role="admin",
        referral_code=ref_code,
        full_name=full_name,
        designation="Super Admin",
        active=True,
    )
    db.session.add(admin_user)
    audit("super_admin_created", ref_code, actor="developer_cli")
    db.session.commit()
    click.echo(f"Created isolated Super Admin '{username}' with reference code: {ref_code}")


@app.cli.command("list-enquiries")
def list_enquiries_command():
    """List public website enquiries outside the agent/admin portal."""
    import click

    rows = PublicEnquiry.query.order_by(PublicEnquiry.created_at.desc()).all()
    if not rows:
        click.echo("No public enquiries yet.")
        return
    for row in rows:
        click.echo(
            f"{row.enquiry_id} | {now_text(row.created_at)} | {row.full_name} | {row.phone} | "
            f"{row.email or '-'} | {row.district or '-'} | {row.preferred_college or '-'} | "
            f"{row.preferred_course or '-'} | {row.message}"
        )


@app.cli.command("migrate-uploads")
def migrate_uploads_command():
    """Copy existing local disk uploads into PostgreSQL uploaded_file so they persist on Render."""
    import click

    migrated = 0
    for category, folder, max_dim in [("aadhaar", UPLOAD_DIR, 1600), ("photo", PHOTO_UPLOAD_DIR, 600)]:
        if not os.path.isdir(folder):
            continue
        for fname in sorted(os.listdir(folder)):
            if UploadedFile.query.filter_by(storage_key=fname, category=category).first():
                continue
            fpath = _safe_upload_path(folder, fname)
            if not fpath:
                continue
            with open(fpath, "rb") as handle:
                raw = handle.read()
            clean_bytes, clean_mime, _ext, err = _sanitize_and_compress_image(raw, max_dim=max_dim)
            if err:
                click.echo(f"SKIP {category}/{fname}: {err}")
                continue
            db.session.add(
                UploadedFile(
                    storage_key=fname,
                    category=category,
                    mime_type=clean_mime,
                    size_bytes=len(clean_bytes),
                    data=clean_bytes,
                )
            )
            migrated += 1
            click.echo(f"MIGRATED {category}/{fname} ({len(raw)} -> {len(clean_bytes)} bytes)")
    db.session.commit()
    click.echo(f"Done. Migrated {migrated} file(s) into database storage.")


@app.cli.command("migrate-to-cloudinary")
def migrate_to_cloudinary_command():
    """Migrate existing DB/disk agent photos & Aadhaar images privately to Cloudinary."""
    import click

    if not _configure_cloudinary():
        raise click.ClickException("Set a real CLOUDINARY_URL in .env before running migrate-to-cloudinary.")

    key_map = {}

    def migrate_key(category, fallback_dir, old_key, old_mime):
        if not old_key or old_key.startswith(CLOUDINARY_PREFIX):
            return old_key, old_mime
        if (category, old_key) in key_map:
            return key_map[(category, old_key)]
        raw, mime = _read_upload_bytes(category, old_key, fallback_dir, old_mime or "image/jpeg")
        if not raw:
            click.echo(f"SKIP missing {category}/{old_key}")
            return old_key, old_mime
        new_key, err = _upload_to_cloudinary(raw, category)
        if err:
            raise click.ClickException(f"Upload failed for {category}/{old_key}: {err}")
        key_map[(category, old_key)] = (new_key, mime or "image/jpeg")
        click.echo(f"UPLOADED {category}/{old_key} -> {new_key}")
        return key_map[(category, old_key)]

    for app_rec in AgentApplication.query.all():
        app_rec.aadhaar_filename, app_rec.aadhaar_mime = migrate_key("aadhaar", UPLOAD_DIR, app_rec.aadhaar_filename, app_rec.aadhaar_mime)
        app_rec.photo_filename, app_rec.photo_mime = migrate_key("photo", PHOTO_UPLOAD_DIR, app_rec.photo_filename, app_rec.photo_mime)

    for usr in User.query.all():
        usr.photo_filename, usr.photo_mime = migrate_key("photo", PHOTO_UPLOAD_DIR, usr.photo_filename, usr.photo_mime)

    db.session.commit()
    click.echo(f"Done. Migrated {len(key_map)} unique image(s) privately to Cloudinary.")


if __name__ == "__main__":
    app.run(
        host=os.environ.get("HOST", "0.0.0.0"),
        port=int(os.environ.get("PORT", 5000)),
        debug=IS_DEBUG,
    )
