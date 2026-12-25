/*
 * DarkByte runtime monitor — injected with Frida into the sample at spawn.
 * Every hooked call is sent to Python as {type:"api", api, cat, args, t}.
 * Hooks never change behaviour: they log, then call the original.
 */
'use strict';

const T0 = Date.now();
function emit(api, cat, args) {
  try {
    send({ type: 'api', api: api, cat: cat, t: (Date.now() - T0) / 1000.0,
           args: (args || []).map(function (a) { try { return ('' + a).substring(0, 300); } catch (e) { return '?'; } }) });
  } catch (e) {}
}

function hook(cls, method, cat, opts) {
  opts = opts || {};
  try {
    const C = Java.use(cls);
    if (!C[method]) return;
    C[method].overloads.forEach(function (ov) {
      ov.implementation = function () {
        const args = Array.prototype.slice.call(arguments);
        const ret = ov.apply(this, arguments);
        let shown = opts.argsFn ? opts.argsFn.call(this, args, ret) : args;
        emit(cls.split('.').pop() + '.' + method, cat, shown);
        return ret;
      };
    });
  } catch (e) { /* class not present on this API level */ }
}

Java.perform(function () {
  // ---------------- SMS / OTP ----------------
  hook('android.telephony.SmsManager', 'sendTextMessage', 'sms_send');
  hook('android.telephony.SmsManager', 'sendMultipartTextMessage', 'sms_send');
  hook('android.telephony.SmsMessage', 'createFromPdu', 'sms_intercept', { argsFn: function (a, r) { return [r ? r.getOriginatingAddress() : '', r ? r.getMessageBody() : '']; } });
  hook('android.telephony.SmsMessage', 'getMessageBody', 'sms_intercept', { argsFn: function (a, r) { return [r]; } });
  hook('android.content.ContentResolver', 'query', 'content_query', { argsFn: function (a) { return [a[0]]; } });

  // ---------------- device identity ----------------
  ['getDeviceId', 'getImei', 'getLine1Number', 'getSubscriberId', 'getSimSerialNumber', 'getNetworkOperatorName']
    .forEach(function (m) { hook('android.telephony.TelephonyManager', m, 'device_id', { argsFn: function () { return []; } }); });

  // ---------------- network ----------------
  hook('java.net.URL', 'openConnection', 'network', { argsFn: function () { return [this.toString()]; } });
  hook('java.net.InetAddress', 'getByName', 'dns');
  hook('java.net.InetAddress', 'getAllByName', 'dns');
  hook('java.net.Socket', 'connect', 'network', { argsFn: function (a) { return [a[0]]; } });
  hook('okhttp3.Request$Builder', 'url', 'network');
  hook('android.webkit.WebView', 'loadUrl', 'webview');
  hook('android.webkit.WebView', 'addJavascriptInterface', 'webview_bridge', { argsFn: function (a) { return [a[1]]; } });
  hook('javax.net.ssl.HttpsURLConnection', 'setHostnameVerifier', 'ssl_bypass', { argsFn: function () { return []; } });
  hook('javax.net.ssl.SSLContext', 'init', 'ssl_trust', { argsFn: function () { return []; } });

  // ---------------- accessibility / overlay ----------------
  hook('android.view.accessibility.AccessibilityNodeInfo', 'performAction', 'accessibility');
  hook('android.view.accessibility.AccessibilityNodeInfo', 'getText', 'accessibility', { argsFn: function (a, r) { return [r]; } });
  hook('android.accessibilityservice.AccessibilityService', 'performGlobalAction', 'accessibility');
  hook('android.accessibilityservice.AccessibilityService', 'dispatchGesture', 'accessibility', { argsFn: function () { return []; } });
  hook('android.view.WindowManagerImpl', 'addView', 'overlay', { argsFn: function (a) { try { return ['type=' + a[1].type.value]; } catch (e) { return []; } } });

  // ---------------- device admin / persistence ----------------
  ['lockNow', 'resetPassword', 'wipeData', 'isAdminActive'].forEach(function (m) { hook('android.app.admin.DevicePolicyManager', m, 'device_admin'); });
  hook('android.content.pm.PackageManager', 'setComponentEnabledSetting', 'hide_icon');
  hook('android.app.ApplicationPackageManager', 'setComponentEnabledSetting', 'hide_icon');
  hook('android.app.ApplicationPackageManager', 'getInstalledPackages', 'app_enum', { argsFn: function () { return []; } });
  hook('android.app.ApplicationPackageManager', 'getInstalledApplications', 'app_enum', { argsFn: function () { return []; } });

  // ---------------- dynamic code / droppers ----------------
  hook('dalvik.system.DexClassLoader', '$init', 'dynamic_code', { argsFn: function (a) { return [a[0]]; } });
  hook('dalvik.system.InMemoryDexClassLoader', '$init', 'dynamic_code', { argsFn: function () { return ['<in-memory dex>']; } });
  hook('dalvik.system.PathClassLoader', '$init', 'dynamic_code', { argsFn: function (a) { return [a[0]]; } });
  hook('android.content.pm.PackageInstaller$Session', 'commit', 'install_pkg', { argsFn: function () { return []; } });
  hook('java.lang.Runtime', 'exec', 'shell_exec');
  hook('java.lang.reflect.Method', 'invoke', 'reflection', { argsFn: function () { try { return [this.getDeclaringClass().getName() + '.' + this.getName()]; } catch (e) { return []; } } });

  // ---------------- files / crypto / clipboard ----------------
  hook('java.io.FileOutputStream', '$init', 'file_write', { argsFn: function (a) { return [a[0]]; } });
  hook('java.io.File', 'delete', 'file_delete', { argsFn: function () { return [this.getAbsolutePath()]; } });
  hook('javax.crypto.Cipher', 'doFinal', 'crypto', { argsFn: function () { try { return [this.getAlgorithm()]; } catch (e) { return []; } } });
  hook('android.content.ClipboardManager', 'getPrimaryClip', 'clipboard', { argsFn: function () { return []; } });

  // ---------------- calls / audio / camera / location ----------------
  hook('android.telecom.TelecomManager', 'placeCall', 'call', { argsFn: function (a) { return [a[0]]; } });
  hook('android.media.MediaRecorder', 'setAudioSource', 'audio');
  hook('android.hardware.Camera', 'open', 'camera');
  hook('android.location.LocationManager', 'getLastKnownLocation', 'location');
  hook('android.media.projection.MediaProjectionManager', 'getMediaProjection', 'screen_capture', { argsFn: function () { return []; } });

  // ---------------- intents (install, SMS role, settings abuse) ----------------
  hook('android.app.Activity', 'startActivity', 'intent', { argsFn: function (a) { try { return [a[0].getAction(), a[0].getDataString()]; } catch (e) { return []; } } });
  hook('android.content.ContextWrapper', 'registerReceiver', 'receiver', { argsFn: function (a) { try { const f = a[1]; const out = []; for (let i = 0; i < f.countActions(); i++) out.push(f.getAction(i)); return out; } catch (e) { return []; } } });

  send({ type: 'ready' });
});
