"""Privacy-guarded local V4L2 camera enumeration and instant JPEG snapshot capture."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

_SAFE_VIDEO_DEV_RE = re.compile(r"^/dev/video([0-9]{1,2})$")


class CameraError(RuntimeError):
    """Raised when camera enumeration or capture fails."""


def _device_has_capture_cap(dev_path: str) -> bool:
    v4l2 = shutil.which("v4l2-ctl")
    if v4l2:
        try:
            proc = subprocess.run(
                [v4l2, "-d", dev_path, "-D"],
                capture_output=True,
                text=True,
                timeout=2.0,
                check=False,
            )
            if proc.returncode == 0:
                lines = proc.stdout.splitlines()
                in_dev_caps = False
                for line in lines:
                    stripped = line.strip()
                    if stripped.startswith("Device Caps"):
                        in_dev_caps = True
                        continue
                    if in_dev_caps:
                        if not line.startswith("\t\t") and not line.startswith("        "):
                            in_dev_caps = False
                        elif stripped == "Video Capture":
                            return True
                return "Video Capture" in proc.stdout and "Metadata Capture" not in proc.stdout
        except Exception:
            pass
    idx_file = Path("/sys/class/video4linux") / Path(dev_path).name / "index"
    if idx_file.is_file():
        try:
            return idx_file.read_text(encoding="utf-8").strip() == "0"
        except OSError:
            pass
    return True


_has_video_capture = _device_has_capture_cap


def list_cameras(*, sys_v4l_dir: Path | None = None) -> list[dict[str, Any]]:
    """Return available local video capture devices without exposing hardware serials."""
    root = sys_v4l_dir or Path("/sys/class/video4linux")
    if not root.is_dir():
        return []
    devices: list[dict[str, Any]] = []
    entries = sorted(root.iterdir(), key=lambda p: p.name)
    for entry in entries:
        if not re.fullmatch(r"video[0-9]{1,2}", entry.name):
            continue
        dev_path = f"/dev/{entry.name}"
        if sys_v4l_dir is None and not Path(dev_path).exists():
            continue
        if not _device_has_capture_cap(dev_path):
            continue
        idx = entry.name.replace("video", "")
        devices.append(
            {
                "device": dev_path,
                "label": f"Camera {idx}",
            }
        )
    return devices


def validate_camera_device(device: str | None) -> str:
    """Validate and resolve a safe `/dev/videoN` device path."""
    raw = (device or "").strip()
    if not raw:
        cams = list_cameras()
        if not cams:
            raise FileNotFoundError("No video capture camera detected on this workstation.")
        return cams[0]["device"]
    if not _SAFE_VIDEO_DEV_RE.fullmatch(raw):
        raise ValueError("Camera device must match `/dev/videoN`.")
    if not Path(raw).exists():
        raise FileNotFoundError(f"Camera device not found: {raw}")
    if not _device_has_capture_cap(raw):
        raise ValueError(f"Device {raw} does not support video capture.")
    return raw


def capture_snapshot(
    device: str | None = None,
    *,
    max_width: int = 1280,
    quality: int = 6,
) -> tuple[bytes, str]:
    """Capture a single JPEG frame directly into memory and close the camera immediately."""
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        raise FileNotFoundError("`ffmpeg` is required for live camera capture.")

    dev_path = validate_camera_device(device)
    width = max(320, min(int(max_width), 1920))
    qual = max(2, min(int(quality), 18))

    cmd = [
        ffmpeg,
        "-hide_banner",
        "-loglevel",
        "error",
        "-y",
        "-f",
        "v4l2",
        "-i",
        dev_path,
        "-frames:v",
        "1",
        "-vf",
        f"scale='min({width},iw)':-2",
        "-f",
        "image2",
        "-vcodec",
        "mjpeg",
        "-q:v",
        str(qual),
        "pipe:1",
    ]
    proc = subprocess.run(cmd, capture_output=True, timeout=6.0, check=False)
    if proc.returncode != 0 or not proc.stdout:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise CameraError(err or f"Failed to capture camera frame from {dev_path}.")
    return proc.stdout, dev_path
