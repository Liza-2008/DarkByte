"""Thin wrappers around external CLI tools (apktool, jadx, adb)."""
import shutil
import subprocess

from ..config import settings


def run(cmd: list[str], timeout: int = 600, check: bool = False) -> subprocess.CompletedProcess:
    # On Windows apktool/jadx are .bat wrappers: resolve the full path so no shell is needed
    exe = shutil.which(cmd[0])
    if exe:
        cmd = [exe, *cmd[1:]]
    return subprocess.run(cmd, capture_output=True, timeout=timeout, check=check,
                          errors="replace", text=True)


def have(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def adb(*args, timeout: int = 60, binary: bool = False):
    cmd = [settings.adb_cmd, "-s", settings.sandbox_device, *args]
    if binary:
        return subprocess.run(cmd, capture_output=True, timeout=timeout).stdout
    return run(cmd, timeout=timeout)


def sandbox_ready() -> tuple[bool, str]:
    if not settings.sandbox_enabled:
        return False, "disabled in .env"
    if not have(settings.adb_cmd):
        return False, "adb not found"
    try:
        out = run([settings.adb_cmd, "devices"], timeout=15).stdout
    except Exception as e:  # noqa
        return False, str(e)
    if settings.sandbox_device not in out:
        return False, f"device {settings.sandbox_device} not connected"
    try:
        import frida  # noqa
    except ImportError:
        return False, "frida python package missing"
    ps = adb("shell", "ps -A | grep frida-server", timeout=15).stdout
    if "frida-server" not in ps:
        return False, "frida-server not running on device (run scripts/setup_emulator.py)"
    return True, "ready"


def tool_status() -> dict:
    ok, msg = sandbox_ready()
    from ..genai.llm import llm_available
    from ..features.code_embeddings import backend_name
    return {
        "apktool": have(settings.apktool_cmd),
        "jadx": have(settings.jadx_cmd),
        "adb": have(settings.adb_cmd),
        "sandbox": {"ready": ok, "message": msg, "device": settings.sandbox_device},
        "llm": {"provider": settings.llm_provider, "available": llm_available()},
        "embedding_backend": backend_name(),
        "models": sorted(p.name for p in settings.models_dir.glob("*") if p.is_file()),
    }
