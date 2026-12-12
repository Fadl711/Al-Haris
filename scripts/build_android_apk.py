"""
Al-Hisn Android APK Native Compiler
Compiles and packages a complete, standalone, signed Android APK using the local Android SDK and OpenJDK.
"""
import os
import sys
import subprocess
import shutil
import zipfile
from pathlib import Path

# Force UTF-8 on Windows terminal
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

# Paths
ROOT = Path(__file__).resolve().parent.parent
SDK_DIR = Path(r"C:\Users\ASUS\AppData\Local\Android\Sdk")
BUILD_TOOLS_DIR = SDK_DIR / "build-tools" / "34.0.0"
PLATFORM_JAR = SDK_DIR / "platforms" / "android-34" / "android.jar"
JDK_BIN = Path(r"C:\Program Files\Eclipse Adoptium\jdk-17.0.14.7-hotspot\bin")

JAVAC = JDK_BIN / "javac.exe"
KEYTOOL = JDK_BIN / "keytool.exe"
AAPT2 = BUILD_TOOLS_DIR / "aapt2.exe"
D8 = BUILD_TOOLS_DIR / "d8.bat"
ZIPALIGN = BUILD_TOOLS_DIR / "zipalign.exe"
APKSIGNER = BUILD_TOOLS_DIR / "apksigner.bat"

BUILD_DIR = Path(os.environ.get("TEMP", "C:/Temp")) / "alharis_android_build"
OUTPUT_DIR = ROOT / "dist"
OUTPUT_APK = OUTPUT_DIR / "Al-Haris.apk"

def create_android_project_files():
    print("[1/6] تجهيز ملفات مشروع الأندرويد...")
    if BUILD_DIR.exists():
        shutil.rmtree(BUILD_DIR)
    
    src_dir = BUILD_DIR / "src" / "com" / "alharis" / "security"
    res_dir = BUILD_DIR / "res"
    values_dir = res_dir / "values"
    mipmap_dir = res_dir / "mipmap"
    assets_dir = BUILD_DIR / "assets"

    src_dir.mkdir(parents=True, exist_ok=True)
    values_dir.mkdir(parents=True, exist_ok=True)
    mipmap_dir.mkdir(parents=True, exist_ok=True)
    assets_dir.mkdir(parents=True, exist_ok=True)

    # 1. AndroidManifest.xml
    manifest_content = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.alharis.security"
    android:versionCode="1"
    android:versionName="1.0.0">

    <uses-sdk
        android:minSdkVersion="24"
        android:targetSdkVersion="34" />

    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.READ_EXTERNAL_STORAGE" />
    <uses-permission android:name="android.permission.WRITE_EXTERNAL_STORAGE" />

    <supports-screens
        android:anyDensity="true"
        android:largeScreens="true"
        android:normalScreens="true"
        android:smallScreens="true"
        android:xlargeScreens="true" />

    <application
        android:allowBackup="true"
        android:icon="@mipmap/ic_launcher"
        android:label="@string/app_name"
        android:roundIcon="@mipmap/ic_launcher"
        android:supportsRtl="true"
        android:hardwareAccelerated="true"
        android:theme="@android:style/Theme.DeviceDefault.NoActionBar">
        
        <activity
            android:name=".MainActivity"
            android:exported="true"
            android:configChanges="orientation|screenSize|keyboardHidden"
            android:windowSoftInputMode="adjustResize">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
"""
    (BUILD_DIR / "AndroidManifest.xml").write_text(manifest_content, encoding="utf-8")

    # 2. strings.xml
    strings_content = """<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_name">حِصن</string>
</resources>
"""
    (values_dir / "strings.xml").write_text(strings_content, encoding="utf-8")

    # 3. styles.xml
    styles_content = """<?xml version="1.0" encoding="utf-8"?>
<resources>
    <style name="Theme.AlHaris" parent="@android:style/Theme.DeviceDefault.NoActionBar">
        <item name="android:windowBackground">#0D1117</item>
        <item name="android:statusBarColor">#161B22</item>
        <item name="android:navigationBarColor">#161B22</item>
    </style>
</resources>
"""
    (values_dir / "styles.xml").write_text(styles_content, encoding="utf-8")

    # 4. Copy Icon
    icon_src = ROOT / "mobile_web" / "icon.png"
    if icon_src.exists():
        shutil.copy(icon_src, mipmap_dir / "ic_launcher.png")

    # 5. Copy Web Assets
    for f in (ROOT / "mobile_web").glob("*"):
        if f.is_file():
            shutil.copy(f, assets_dir / f.name)

    # 6. MainActivity.java
    java_content = """package com.alharis.security;

import android.app.Activity;
import android.os.Bundle;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.ValueCallback;
import android.webkit.JavascriptInterface;
import android.net.Uri;
import android.content.Intent;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Toast;

public class MainActivity extends Activity {
    private WebView webView;
    private ValueCallback<Uri[]> uploadMessage;
    private final static int FILECHOOSER_RESULTCODE = 1;

    public class AndroidBridge {
        @JavascriptInterface
        public void shareText(String text, String title) {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    try {
                        Intent sendIntent = new Intent();
                        sendIntent.setAction(Intent.ACTION_SEND);
                        sendIntent.putExtra(Intent.EXTRA_TEXT, text);
                        sendIntent.setType("text/plain");
                        Intent shareIntent = Intent.createChooser(sendIntent, title != null ? title : "مشاركة عبر");
                        startActivity(shareIntent);
                    } catch (Exception e) {
                        Toast.makeText(MainActivity.this, "فشلت المشاركة: " + e.getMessage(), Toast.LENGTH_SHORT).show();
                    }
                }
            });
        }

        @JavascriptInterface
        public void openWhatsApp(String text) {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    try {
                        Intent intent = new Intent(Intent.ACTION_SEND);
                        intent.setType("text/plain");
                        intent.setPackage("com.whatsapp");
                        intent.putExtra(Intent.EXTRA_TEXT, text);
                        startActivity(intent);
                    } catch (Exception e) {
                        try {
                            Intent browserIntent = new Intent(Intent.ACTION_VIEW, Uri.parse("https://api.whatsapp.com/send?text=" + Uri.encode(text)));
                            startActivity(browserIntent);
                        } catch (Exception e2) {
                            shareText(text, "مشاركة الرسالة المشفرة");
                        }
                    }
                }
            });
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        
        webView = new WebView(this);
        webView.setBackgroundColor(0xFF030712);
        webView.clearCache(true);
        setContentView(webView);

        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setAllowFileAccess(true);
        ws.setAllowContentAccess(true);
        ws.setAllowFileAccessFromFileURLs(true);
        ws.setAllowUniversalAccessFromFileURLs(true);
        ws.setDatabaseEnabled(true);
        ws.setUseWideViewPort(true);
        ws.setLoadWithOverviewMode(true);
        ws.setJavaScriptCanOpenWindowsAutomatically(true);
        ws.setCacheMode(WebSettings.LOAD_NO_CACHE);

        webView.addJavascriptInterface(new AndroidBridge(), "AndroidBridge");

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return handleUrl(request.getUrl().toString());
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, String url) {
                return handleUrl(url);
            }

            private boolean handleUrl(String url) {
                if (url.startsWith("https://api.whatsapp.com") || url.startsWith("https://wa.me") || url.startsWith("whatsapp:") || url.startsWith("mailto:") || url.startsWith("tel:") || url.startsWith("intent:")) {
                    try {
                        Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
                        startActivity(intent);
                        return true;
                    } catch (Exception e) {
                        return false;
                    }
                }
                return false;
            }
        });

        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView webView, ValueCallback<Uri[]> filePathCallback, FileChooserParams fileChooserParams) {
                if (uploadMessage != null) {
                    uploadMessage.onReceiveValue(null);
                    uploadMessage = null;
                }
                uploadMessage = filePathCallback;
                Intent intent = fileChooserParams.createIntent();
                try {
                    startActivityForResult(intent, FILECHOOSER_RESULTCODE);
                } catch (Exception e) {
                    uploadMessage = null;
                    return false;
                }
                return true;
            }
        });

        webView.loadUrl("file:///android_asset/index.html");
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent intent) {
        if (requestCode == FILECHOOSER_RESULTCODE) {
            if (uploadMessage == null) return;
            uploadMessage.onReceiveValue(WebChromeClient.FileChooserParams.parseResult(resultCode, intent));
            uploadMessage = null;
        }
    }

    @Override
    public void onBackPressed() {
        if (webView.canGoBack()) {
            webView.goBack();
        } else {
            super.onBackPressed();
        }
    }
}
"""
    (src_dir / "MainActivity.java").write_text(java_content, encoding="utf-8")
    print("  ✓ تم تجهيز ملفات المصدر بنجاح.")

def compile_and_package():
    gen_dir = BUILD_DIR / "gen"
    bin_dir = BUILD_DIR / "bin"
    obj_dir = BUILD_DIR / "obj"
    gen_dir.mkdir(parents=True, exist_ok=True)
    bin_dir.mkdir(parents=True, exist_ok=True)
    obj_dir.mkdir(parents=True, exist_ok=True)

    # 1. AAPT2 Compile
    print("[2/6] تجميع الموارد الرسومية (AAPT2 Compile)...")
    compiled_res_zip = bin_dir / "compiled_res.zip"
    cmd_compile = [
        str(AAPT2), "compile",
        "--dir", str(BUILD_DIR / "res"),
        "-o", str(compiled_res_zip)
    ]
    res = subprocess.run(cmd_compile, capture_output=True, text=True)
    if res.returncode != 0:
        print("AAPT2 Compile Error:", res.stderr)
        return False

    # 2. AAPT2 Link
    print("[3/6] ربط الحزمة وإنشاء R.java (AAPT2 Link)...")
    unaligned_apk = bin_dir / "app-unaligned.apk"
    cmd_link = [
        str(AAPT2), "link",
        "-I", str(PLATFORM_JAR),
        "-A", str(BUILD_DIR / "assets"),
        "--manifest", str(BUILD_DIR / "AndroidManifest.xml"),
        "--java", str(gen_dir),
        "--min-sdk-version", "24",
        "--target-sdk-version", "34",
        "-o", str(unaligned_apk),
        "--auto-add-overlay",
        str(compiled_res_zip)
    ]
    res = subprocess.run(cmd_link, capture_output=True, text=True)
    if res.returncode != 0:
        print("AAPT2 Link Error:", res.stderr)
        return False

    # 3. Javac Compile
    print("[4/6] تصريف كود Java إلى بايت كود (Javac)...")
    java_files = list((BUILD_DIR / "src").rglob("*.java")) + list(gen_dir.rglob("*.java"))
    cmd_javac = [
        str(JAVAC),
        "-encoding", "UTF-8",
        "-cp", str(PLATFORM_JAR),
        "-d", str(obj_dir),
        "-source", "1.8",
        "-target", "1.8"
    ] + [str(f) for f in java_files]
    res = subprocess.run(cmd_javac, capture_output=True, text=True)
    if res.returncode != 0:
        print("Javac Error:", res.stderr)
        return False

    # 4. D8 Dexing
    print("[5/6] تحويل البايت كود إلى Dex (D8 Dexing)...")
    class_files = list(obj_dir.rglob("*.class"))
    cmd_d8 = [
        str(D8),
        "--lib", str(PLATFORM_JAR),
        "--output", str(bin_dir)
    ] + [str(f) for f in class_files]
    res = subprocess.run(cmd_d8, shell=True, capture_output=True, text=True)
    if res.returncode != 0:
        print("D8 Error:", res.stderr)
        return False

    # Add classes.dex into unaligned_apk
    with zipfile.ZipFile(unaligned_apk, 'a') as zf:
        zf.write(bin_dir / "classes.dex", "classes.dex")

    # 5. Zipalign & Apksigner
    print("[6/6] محاذاة وتوقيع ملف الـ APK (Zipalign & Sign)...")
    aligned_apk = bin_dir / "app-aligned.apk"
    if aligned_apk.exists():
        aligned_apk.unlink()

    cmd_zipalign = [
        str(ZIPALIGN),
        "-p", "-f", "4",
        str(unaligned_apk),
        str(aligned_apk)
    ]
    res = subprocess.run(cmd_zipalign, capture_output=True, text=True)
    if res.returncode != 0:
        print("Zipalign Error:", res.stderr)
        return False

    # Keystore (Persist permanently for consistent app updates)
    keystore_src = ROOT / "scripts" / "alharis.keystore"
    keystore = BUILD_DIR / "alharis.keystore"
    if keystore_src.exists():
        shutil.copy(keystore_src, keystore)
    elif not keystore.exists():
        cmd_key = [
            str(KEYTOOL),
            "-genkeypair",
            "-v",
            "-keystore", str(keystore),
            "-alias", "alhariskey",
            "-keypass", "alharis123",
            "-storepass", "alharis123",
            "-keyalg", "RSA",
            "-keysize", "2048",
            "-validity", "10000",
            "-dname", "CN=AlHaris,O=Security,C=SA"
        ]
        subprocess.run(cmd_key, capture_output=True, text=True)
        shutil.copy(keystore, keystore_src)

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    if OUTPUT_APK.exists():
        OUTPUT_APK.unlink()

    temp_signed_apk = BUILD_DIR / "Al-Haris-signed.apk"
    cmd_sign = [
        str(APKSIGNER),
        "sign",
        "--ks", str(keystore),
        "--ks-pass", "pass:alharis123",
        "--ks-key-alias", "alhariskey",
        "--key-pass", "pass:alharis123",
        "--v1-signing-enabled", "true",
        "--v2-signing-enabled", "true",
        "--v3-signing-enabled", "true",
        "--out", str(temp_signed_apk),
        str(aligned_apk)
    ]
    res = subprocess.run(cmd_sign, shell=True, capture_output=True, text=True)
    if res.returncode != 0:
        print("Apksigner Error:", res.stderr)
        return False

    shutil.copy2(temp_signed_apk, OUTPUT_APK)

    print("=" * 60)
    print("🎉 تم بناء وتوقيع تطبيق الأندرويد APK بنجاح!")
    print(f"📦 مسار ملف APK الجاهز للتثبيت: {OUTPUT_APK}")
    print(f"📊 حجم الملف: {OUTPUT_APK.stat().st_size / (1024*1024):.2f} MB")
    print("=" * 60)
    return True

if __name__ == "__main__":
    create_android_project_files()
    success = compile_and_package()
    if not success:
        sys.exit(1)
