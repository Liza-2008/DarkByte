"""One-time (and after every emulator reboot) sandbox setup.

1. Downloads the frida-server that matches your installed `frida` version and
   the emulator's CPU architecture (cached in scripts/.cache).
2. adb root  ->  push  ->  chmod  ->  start frida-server in background.
3. Disables Play Protect verification so samples install without prompts.

Usage:  python scripts/setup_emulator.py  [--device emulator-5554]
Needs a "Google APIs" (NOT "Google Play") x86_64 system image so `adb root` works.
"""
import argparse
import lzma
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import frida

ARCH = {"x86_64": "x86_64", "x86": "x86", "arm64-v8a": "arm64", "armeabi-v7a": "arm"}


def adb(dev, *a, check=False):
    r = subprocess.run(["adb", "-s", dev, *a], capture_output=True, text=True)
    if check and r.returncode:
        sys.exit(r.stderr)
    return r.stdout.strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--device", default="emulator-5554")
    dev = ap.parse_args().device

    if dev not in subprocess.run(["adb", "devices"], capture_output=True, text=True).stdout:
        sys.exit(f"{dev} not connected. Start the emulator first (Android Studio > Device Manager).")

    abi = adb(dev, "shell", "getprop", "ro.product.cpu.abi")
    arch = ARCH.get(abi)
    if not arch:
        sys.exit(f"unsupported ABI {abi}")
    ver = frida.__version__
    cache = Path(__file__).parent / ".cache"
    cache.mkdir(exist_ok=True)
    binp = cache / f"frida-server-{ver}-android-{arch}"
    if not binp.exists():
        url = f"https://github.com/frida/frida/releases/download/{ver}/frida-server-{ver}-android-{arch}.xz"
        print("downloading", url)
        data = urllib.request.urlopen(url).read()
        binp.write_bytes(lzma.decompress(data))

    print("adb root:", adb(dev, "root"))
    time.sleep(3)
    adb(dev, "wait-for-device")
    adb(dev, "push", str(binp), "/data/local/tmp/frida-server", check=True)
    adb(dev, "shell", "chmod 755 /data/local/tmp/frida-server")
    adb(dev, "shell", "pkill -f frida-server")
    subprocess.Popen(["adb", "-s", dev, "shell", "/data/local/tmp/frida-server -D &"],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(3)

    # quieter sandbox
    adb(dev, "shell", "settings put global verifier_verify_adb_installs 0")
    adb(dev, "shell", "settings put global package_verifier_enable 0")
    adb(dev, "shell", "settings put global window_animation_scale 0")
    adb(dev, "shell", "settings put global transition_animation_scale 0")
    adb(dev, "shell", "settings put global animator_duration_scale 0")

    ps = adb(dev, "shell", "ps -A | grep frida-server")
    try:
        procs = frida.get_device(dev, timeout=5).enumerate_processes()
        print(f"OK — frida-server running, {len(procs)} processes visible.")
    except Exception as e:  # noqa
        print("frida-server process:", ps or "NOT RUNNING")
        sys.exit(f"Frida could not connect: {e}")


if __name__ == "__main__":
    main()
