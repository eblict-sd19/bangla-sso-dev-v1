"""
Profile pictures: validate, shrink and re-encode uploads before storing them.

Re-encoding means only pixels we produced are ever served back, never the
uploaded bytes (no smuggled scripts, polyglots or EXIF/GPS metadata).
"""
import io
import secrets

from PIL import Image, ImageOps, UnidentifiedImageError

MAX_UPLOAD_BYTES = 5 * 1024 * 1024   # 5 MB
MAX_SIDE = 512                       # pixels; avatars are shown small
MAX_SOURCE_PIXELS = 40_000_000       # refuse decompression bombs early
ALLOWED_FORMATS = {"JPEG", "PNG", "WEBP", "GIF"}
OUTPUT_FORMAT = "WEBP"
OUTPUT_CONTENT_TYPE = "image/webp"


class PictureError(ValueError):
    """The upload is not an acceptable image. The message is safe to show."""


def normalize_picture(data):
    """Bytes of an uploaded image -> (webp_bytes, content_type). Raises PictureError."""
    if not data:
        raise PictureError("The file is empty.")
    if len(data) > MAX_UPLOAD_BYTES:
        raise PictureError("The picture must be 5 MB or smaller.")
    try:
        with Image.open(io.BytesIO(data)) as probe:
            if probe.format not in ALLOWED_FORMATS:
                raise PictureError("Use a JPEG, PNG, WebP or GIF image.")
            width, height = probe.size
            if width * height > MAX_SOURCE_PIXELS:
                raise PictureError("The picture's dimensions are too large.")
            probe.verify()
        # verify() leaves the image unusable; open it again to read the pixels.
        with Image.open(io.BytesIO(data)) as image:
            image.seek(0)  # first frame of an animated GIF/WebP
            image = ImageOps.exif_transpose(image)
            image = image.convert("RGBA" if _has_alpha(image) else "RGB")
            image.thumbnail((MAX_SIDE, MAX_SIDE))
            out = io.BytesIO()
            image.save(out, OUTPUT_FORMAT, quality=85, method=4)
    except PictureError:
        raise
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError) as exc:
        raise PictureError("The file is not a readable image.") from exc
    return out.getvalue(), OUTPUT_CONTENT_TYPE


def _has_alpha(image):
    return image.mode in ("RGBA", "LA", "PA") or (image.mode == "P" and "transparency" in image.info)


def set_picture(user, data):
    """Store a normalized picture on `user` (not saved). Raises PictureError."""
    user.picture, user.picture_content_type = normalize_picture(data)
    user.picture_key = secrets.token_urlsafe(24)   # new URL, so caches never show the old picture


def clear_picture(user):
    """Remove the picture from `user` (not saved)."""
    user.picture = None
    user.picture_content_type = ""
    user.picture_key = ""


PICTURE_FIELDS = ["picture", "picture_content_type", "picture_key"]
