"""Domain knowledge shared by heuristic fallbacks and feature encoders.

Heuristic weights are starting priors; once you train models (training/),
the trained models take over and these are only used for explanations.
"""

# Full Android permission vocabulary used for the binary vector.
# Unknown/custom permissions are bucketed into "OTHER_CUSTOM".
PERMISSION_VOCAB = [
    "ACCESS_BACKGROUND_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_FINE_LOCATION",
    "ACCESS_NETWORK_STATE", "ACCESS_WIFI_STATE", "ANSWER_PHONE_CALLS", "BIND_ACCESSIBILITY_SERVICE",
    "BIND_DEVICE_ADMIN", "BIND_NOTIFICATION_LISTENER_SERVICE", "BLUETOOTH", "BODY_SENSORS",
    "CALL_PHONE", "CAMERA", "CHANGE_WIFI_STATE", "DISABLE_KEYGUARD", "FOREGROUND_SERVICE",
    "GET_ACCOUNTS", "INTERNET", "MANAGE_EXTERNAL_STORAGE", "MODIFY_AUDIO_SETTINGS",
    "PACKAGE_USAGE_STATS", "POST_NOTIFICATIONS", "PROCESS_OUTGOING_CALLS", "QUERY_ALL_PACKAGES",
    "READ_CALENDAR", "READ_CALL_LOG", "READ_CONTACTS", "READ_EXTERNAL_STORAGE", "READ_PHONE_NUMBERS",
    "READ_PHONE_STATE", "READ_SMS", "RECEIVE_BOOT_COMPLETED", "RECEIVE_MMS", "RECEIVE_SMS",
    "RECEIVE_WAP_PUSH", "RECORD_AUDIO", "REQUEST_DELETE_PACKAGES", "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
    "REQUEST_INSTALL_PACKAGES", "SEND_SMS", "SYSTEM_ALERT_WINDOW", "USE_BIOMETRIC", "USE_FULL_SCREEN_INTENT",
    "VIBRATE", "WAKE_LOCK", "WRITE_CALL_LOG", "WRITE_CONTACTS", "WRITE_EXTERNAL_STORAGE",
    "WRITE_SETTINGS", "WRITE_SMS", "OTHER_CUSTOM",
]

# Individual permission risk (0..1)
PERMISSION_RISK = {
    "BIND_ACCESSIBILITY_SERVICE": 0.9, "BIND_DEVICE_ADMIN": 0.85, "READ_SMS": 0.8, "RECEIVE_SMS": 0.75,
    "SEND_SMS": 0.75, "SYSTEM_ALERT_WINDOW": 0.6, "REQUEST_INSTALL_PACKAGES": 0.6,
    "BIND_NOTIFICATION_LISTENER_SERVICE": 0.65, "READ_CALL_LOG": 0.55, "PROCESS_OUTGOING_CALLS": 0.6,
    "CALL_PHONE": 0.45, "READ_CONTACTS": 0.4, "READ_PHONE_STATE": 0.35, "READ_PHONE_NUMBERS": 0.4,
    "QUERY_ALL_PACKAGES": 0.35, "DISABLE_KEYGUARD": 0.5, "RECORD_AUDIO": 0.4, "CAMERA": 0.25,
    "WRITE_SETTINGS": 0.4, "REQUEST_DELETE_PACKAGES": 0.4, "MANAGE_EXTERNAL_STORAGE": 0.35,
    "RECEIVE_BOOT_COMPLETED": 0.2, "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": 0.3,
    "ANSWER_PHONE_CALLS": 0.5, "RECEIVE_MMS": 0.4, "RECEIVE_WAP_PUSH": 0.4, "WRITE_SMS": 0.6,
    "PACKAGE_USAGE_STATS": 0.4, "ACCESS_BACKGROUND_LOCATION": 0.3, "GET_ACCOUNTS": 0.3,
}

# Combinations strongly associated with banking trojans (pair -> weight 0..1, explanation)
DANGEROUS_COMBOS = [
    (("BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN"), 1.0, "Accessibility + Device Admin: full device takeover, uninstall-protection"),
    (("RECEIVE_SMS", "INTERNET"), 0.8, "Can intercept incoming SMS (OTP) and send it out"),
    (("READ_SMS", "INTERNET"), 0.8, "Can read stored SMS/OTP and exfiltrate"),
    (("RECEIVE_SMS", "SEND_SMS"), 0.7, "SMS interception + forwarding"),
    (("SYSTEM_ALERT_WINDOW", "BIND_ACCESSIBILITY_SERVICE"), 0.9, "Overlay + Accessibility: classic banking overlay attack"),
    (("SYSTEM_ALERT_WINDOW", "QUERY_ALL_PACKAGES"), 0.6, "Watches which app is open to draw fake overlay"),
    (("REQUEST_INSTALL_PACKAGES", "INTERNET"), 0.5, "Dropper: can download and install other APKs"),
    (("BIND_NOTIFICATION_LISTENER_SERVICE", "INTERNET"), 0.6, "Reads notification OTPs and exfiltrates"),
    (("CALL_PHONE", "PROCESS_OUTGOING_CALLS"), 0.55, "Call forwarding / USSD fraud"),
    (("READ_CONTACTS", "SEND_SMS"), 0.6, "Worm-like spreading via SMS to contacts"),
    (("RECEIVE_BOOT_COMPLETED", "BIND_DEVICE_ADMIN"), 0.5, "Persistence across reboots with admin rights"),
]

# Sensitive Android APIs: (class substring, method name) -> (category, weight)
SENSITIVE_APIS = {
    ("Landroid/telephony/SmsManager;", "sendTextMessage"): ("sms_send", 0.8),
    ("Landroid/telephony/SmsManager;", "sendMultipartTextMessage"): ("sms_send", 0.8),
    ("Landroid/telephony/SmsMessage;", "createFromPdu"): ("sms_intercept", 0.85),
    ("Landroid/telephony/SmsMessage;", "getMessageBody"): ("sms_intercept", 0.7),
    ("Landroid/telephony/TelephonyManager;", "getDeviceId"): ("device_id", 0.4),
    ("Landroid/telephony/TelephonyManager;", "getLine1Number"): ("device_id", 0.5),
    ("Landroid/telephony/TelephonyManager;", "getSubscriberId"): ("device_id", 0.45),
    ("Landroid/telephony/TelephonyManager;", "getSimSerialNumber"): ("device_id", 0.45),
    ("Landroid/accessibilityservice/AccessibilityService;", "performGlobalAction"): ("accessibility", 0.85),
    ("Landroid/accessibilityservice/AccessibilityService;", "getRootInActiveWindow"): ("accessibility", 0.8),
    ("Landroid/view/accessibility/AccessibilityNodeInfo;", "performAction"): ("accessibility", 0.8),
    ("Landroid/view/accessibility/AccessibilityNodeInfo;", "getText"): ("accessibility", 0.6),
    ("Landroid/app/admin/DevicePolicyManager;", "lockNow"): ("device_admin", 0.8),
    ("Landroid/app/admin/DevicePolicyManager;", "resetPassword"): ("device_admin", 0.9),
    ("Landroid/app/admin/DevicePolicyManager;", "wipeData"): ("device_admin", 0.9),
    ("Landroid/view/WindowManager;", "addView"): ("overlay", 0.55),
    ("Ldalvik/system/DexClassLoader;", "<init>"): ("dynamic_code", 0.75),
    ("Ldalvik/system/InMemoryDexClassLoader;", "<init>"): ("dynamic_code", 0.8),
    ("Ldalvik/system/PathClassLoader;", "<init>"): ("dynamic_code", 0.4),
    ("Ljava/lang/reflect/Method;", "invoke"): ("reflection", 0.3),
    ("Ljava/lang/Class;", "forName"): ("reflection", 0.25),
    ("Ljava/lang/Runtime;", "exec"): ("shell_exec", 0.7),
    ("Ljavax/crypto/Cipher;", "doFinal"): ("crypto", 0.3),
    ("Landroid/content/pm/PackageInstaller$Session;", "commit"): ("install_pkg", 0.7),
    ("Landroid/content/ClipboardManager;", "getPrimaryClip"): ("clipboard", 0.5),
    ("Landroid/media/projection/MediaProjectionManager;", "createScreenCaptureIntent"): ("screen_capture", 0.7),
    ("Landroid/media/MediaRecorder;", "setAudioSource"): ("audio", 0.5),
    ("Landroid/content/pm/PackageManager;", "setComponentEnabledSetting"): ("hide_icon", 0.6),
    ("Landroid/content/pm/PackageManager;", "getInstalledPackages"): ("app_enum", 0.35),
    ("Landroid/webkit/WebView;", "addJavascriptInterface"): ("webview_bridge", 0.45),
    ("Landroid/provider/Telephony$Sms;", "getDefaultSmsPackage"): ("sms_intercept", 0.5),
    ("Landroid/service/notification/NotificationListenerService;", "getActiveNotifications"): ("notif_read", 0.65),
    ("Ljava/net/Socket;", "<init>"): ("raw_socket", 0.3),
}

# URL / host heuristics
SUSPICIOUS_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "buzz", "icu", "cyou", "rest", "click",
                   "shop", "live", "online", "site", "fun", "monster", "sbs", "cfd", "lol"}
DYNAMIC_DNS = ("ngrok", "duckdns", "no-ip", "ddns", "serveo", "trycloudflare", "000webhost",
               "firebaseio.com", "herokuapp", "glitch.me", "repl.co", "pages.dev", "workers.dev")
PHISH_WORDS = ("login", "verify", "kyc", "update", "secure", "account", "bank", "otp", "reward",
               "pan", "aadhaar", "refund", "loan", "netbanking", "upi", "card", "pin")
BENIGN_HOSTS = ("google.com", "googleapis.com", "gstatic.com", "android.com", "schemas.android.com",
                "w3.org", "apache.org", "facebook.com", "crashlytics.com", "github.com", "xmlpull.org",
                "jetbrains.org", "kotlinlang.org", "firebase.google.com", "play.google.com", "example.com",
                "ns.adobe.com", "json.org", "mozilla.org", "youtube.com", "microsoft.com", "apple.com")
