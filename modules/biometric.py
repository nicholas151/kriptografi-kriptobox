"""Login biometrik lintas-platform: Touch ID (macOS) & Windows Hello (Windows)."""
import asyncio
import os
import sys
import threading


def _verify_macos():
    try:
        import LocalAuthentication
    except ImportError:
        return False, (
            "Library pyobjc belum terpasang di macOS. "
            "Jalankan: pip install pyobjc-framework-LocalAuthentication"
        )

    context = LocalAuthentication.LAContext.alloc().init()
    policy = 2  # LAPolicyDeviceOwnerAuthentication (Touch ID atau Password Mac)
    can_eval, err = context.canEvaluatePolicy_error_(policy, None)
    if not can_eval:
        return False, f"Touch ID / Autentikasi macOS tidak tersedia: {err}"

    done = threading.Event()
    result = [False, "Verifikasi biometrik macOS dibatalkan."]

    def reply(success, error):
        if success:
            result[0], result[1] = True, "Touch ID macOS berhasil."
        else:
            msg = error.localizedDescription() if error else "Gagal/Dibatalkan"
            result[0], result[1] = False, f"Touch ID gagal: {msg}"
        done.set()

    context.evaluatePolicy_localizedReason_reply_(
        policy,
        "KriptoBox: verifikasi identitas Anda",
        reply,
    )
    done.wait(timeout=60)
    return result[0], result[1]


def _verify_windows():
    try:
        from winrt.windows.security.credentials.ui import (
            UserConsentVerifier,
            UserConsentVerifierAvailability,
            UserConsentVerificationResult as R,
        )
    except ImportError:
        return False, (
            "Library winrt belum terpasang. Jalankan: pip install "
            "winrt-runtime winrt-Windows.Foundation "
            "winrt-Windows.Security.Credentials.UI"
        )

    async def go():
        avail = await UserConsentVerifier.check_availability_async()
        if avail != UserConsentVerifierAvailability.AVAILABLE:
            return False, "Windows Hello belum diatur / tidak tersedia di perangkat ini."
        res = await UserConsentVerifier.request_verification_async(
            "KriptoBox: verifikasi identitas Anda"
        )
        if res == R.VERIFIED:
            return True, "Biometrik berhasil."
        return False, "Verifikasi biometrik gagal atau dibatalkan."

    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(go())
    except Exception as e:
        return False, f"Windows Hello error: {e}"
    finally:
        loop.close()


def verify_biometric():
    if sys.platform == "darwin":
        return _verify_macos()
    if os.name == "nt":
        return _verify_windows()
    return False, "Biometrik hanya didukung di Windows Hello atau macOS Touch ID."