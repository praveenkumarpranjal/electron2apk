pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn android_manifest(
    package_id: &str,
    app_name: &str,
    version_name: &str,
    version_code: u32,
) -> String {
    let esc_name = xml_escape(app_name);
    let esc_ver = xml_escape(version_name);
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="{package_id}"
    android:versionCode="{version_code}"
    android:versionName="{esc_ver}">

    <application
        android:allowBackup="true"
        android:enableOnBackInvokedCallback="false"
        android:hardwareAccelerated="true"
        android:icon="@mipmap/ic_launcher"
        android:label="{esc_name}"
        android:theme="@style/Theme.Electron2Apk"
        android:usesCleartextTraffic="false">
        <activity
            android:name="dev.electron2apk.runtime.MainActivity"
            android:configChanges="orientation|screenSize|keyboardHidden|smallestScreenSize|screenLayout"
            android:exported="true"
            android:windowSoftInputMode="adjustResize">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
"#
    )
}

pub fn styles_xml(bg_color: &str) -> String {
    let color = if bg_color.starts_with('#') && (bg_color.len() == 7 || bg_color.len() == 9) {
        bg_color
    } else {
        "#0b0e14"
    };
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<resources>
    <style name="Theme.Electron2Apk" parent="android:Theme.DeviceDefault.NoActionBar">
        <item name="android:windowBackground">@color/e2a_bg</item>
        <item name="android:statusBarColor">@color/e2a_bg</item>
        <item name="android:navigationBarColor">@color/e2a_bg</item>
    </style>
    <color name="e2a_bg">{color}</color>
</resources>
"#
    )
}

pub fn rust_bridge_java() -> &'static str {
    r#"package dev.electron2apk.runtime;

public final class RustBridge {
    static {
        System.loadLibrary("electron2apk_rt");
    }

    public static native String nativeInit(
        String filesDir,
        String cacheDir,
        String appDir,
        String mainScriptRel,
        String appName,
        String appVersion,
        String allowedCapsJson
    );

    public static native String nativeInvokeIpc(String channel, String argsJson);

    public static native void nativeSendIpc(String channel, String argsJson);

    public static native boolean nativeHasRendererEvents();

    public static native String nativeDrainRendererEvents();

    public static native String nativeGetTelemetry();
}
"#
}

pub fn native_adapters_java() -> &'static str {
    r#"package dev.electron2apk.runtime;

import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.net.Uri;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;

public final class NativeAdapters {
    private static final String TAG = "Electron2Apk";
    private static volatile Context appContext;
    private static volatile MainActivity currentActivity;
    private static final AtomicInteger NEXT_DB_ID = new AtomicInteger(1);
    private static final ConcurrentHashMap<Integer, SQLiteDatabase> OPEN_DBS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, Uri> SAF_URI_MAP = new ConcurrentHashMap<>();
    private static final String KEY_ALIAS = "e2a_keytar_aes_v1";
    private static final String PREFS_NAME = "e2a_keytar_store";
    private static final String SAF_PREFS_NAME = "e2a_saf_uris";

    public static void init(Context ctx) {
        if (ctx != null) {
            appContext = ctx.getApplicationContext();
            SharedPreferences safPrefs = appContext.getSharedPreferences(SAF_PREFS_NAME, Context.MODE_PRIVATE);
            for (Map.Entry<String, ?> entry : safPrefs.getAll().entrySet()) {
                if (entry.getValue() instanceof String) {
                    try {
                        SAF_URI_MAP.put(entry.getKey(), Uri.parse((String) entry.getValue()));
                    } catch (Exception ignored) {}
                }
            }
        }
    }

    public static void setActivity(MainActivity activity) {
        currentActivity = activity;
    }

    public static void clearActivity(MainActivity activity) {
        if (currentActivity == activity) {
            currentActivity = null;
        }
    }

    public static int sqliteOpen(String dbPath) {
        SQLiteDatabase db;
        if (":memory:".equals(dbPath)) {
            db = SQLiteDatabase.create(null);
        } else {
            db = SQLiteDatabase.openOrCreateDatabase(dbPath, null);
        }
        int id = NEXT_DB_ID.getAndIncrement();
        OPEN_DBS.put(id, db);
        return id;
    }

    public static String sqliteExec(int dbId, String sql) {
        JSONObject out = new JSONObject();
        try {
            SQLiteDatabase db = OPEN_DBS.get(dbId);
            if (db == null) throw new IllegalStateException("Database not open: " + dbId);
            for (String stmt : sql.split(";")) {
                String trimmed = stmt.trim();
                if (!trimmed.isEmpty()) {
                    db.execSQL(trimmed);
                }
            }
            out.put("ok", true);
        } catch (Throwable t) {
            try {
                out.put("ok", false);
                out.put("error", String.valueOf(t.getMessage()));
            } catch (Exception ignored) {}
        }
        return out.toString();
    }

    public static String sqliteRun(int dbId, String sql, String paramsJson) {
        JSONObject out = new JSONObject();
        try {
            SQLiteDatabase db = OPEN_DBS.get(dbId);
            if (db == null) throw new IllegalStateException("Database not open: " + dbId);
            JSONArray arr = new JSONArray(paramsJson == null ? "[]" : paramsJson);
            Object[] bindArgs = new Object[arr.length()];
            for (int i = 0; i < arr.length(); i++) {
                Object v = arr.get(i);
                bindArgs[i] = (v == JSONObject.NULL) ? null : v;
            }
            db.execSQL(sql, bindArgs);

            long changes = 0;
            long lastId = 0;
            try (Cursor c = db.rawQuery("SELECT changes(), last_insert_rowid()", null)) {
                if (c.moveToFirst()) {
                    changes = c.getLong(0);
                    lastId = c.getLong(1);
                }
            }
            out.put("ok", true);
            out.put("changes", changes);
            out.put("lastInsertRowid", lastId);
        } catch (Throwable t) {
            try {
                out.put("ok", false);
                out.put("error", String.valueOf(t.getMessage()));
            } catch (Exception ignored) {}
        }
        return out.toString();
    }

    public static String sqliteQuery(int dbId, String sql, String paramsJson) {
        JSONObject out = new JSONObject();
        try {
            SQLiteDatabase db = OPEN_DBS.get(dbId);
            if (db == null) throw new IllegalStateException("Database not open: " + dbId);
            JSONArray arr = new JSONArray(paramsJson == null ? "[]" : paramsJson);
            String[] strArgs = new String[arr.length()];
            for (int i = 0; i < arr.length(); i++) {
                Object v = arr.get(i);
                strArgs[i] = (v == null || v == JSONObject.NULL) ? null : String.valueOf(v);
            }
            JSONArray rows = new JSONArray();
            try (Cursor c = db.rawQuery(sql, strArgs)) {
                int cols = c.getColumnCount();
                while (c.moveToNext()) {
                    JSONObject row = new JSONObject();
                    for (int i = 0; i < cols; i++) {
                        String colName = c.getColumnName(i);
                        switch (c.getType(i)) {
                            case Cursor.FIELD_TYPE_NULL:
                                row.put(colName, JSONObject.NULL);
                                break;
                            case Cursor.FIELD_TYPE_INTEGER:
                                row.put(colName, c.getLong(i));
                                break;
                            case Cursor.FIELD_TYPE_FLOAT:
                                row.put(colName, c.getDouble(i));
                                break;
                            case Cursor.FIELD_TYPE_BLOB:
                                row.put(colName, Base64.encodeToString(c.getBlob(i), Base64.NO_WRAP));
                                break;
                            default:
                                row.put(colName, c.getString(i));
                                break;
                        }
                    }
                    rows.put(row);
                }
            }
            out.put("ok", true);
            out.put("rows", rows);
        } catch (Throwable t) {
            try {
                out.put("ok", false);
                out.put("error", String.valueOf(t.getMessage()));
            } catch (Exception ignored) {}
        }
        return out.toString();
    }

    public static void sqliteClose(int dbId) {
        SQLiteDatabase db = OPEN_DBS.remove(dbId);
        if (db != null && db.isOpen()) {
            db.close();
        }
    }

    private static SecretKey getOrCreateKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(KEY_ALIAS)) {
            KeyStore.SecretKeyEntry entry = (KeyStore.SecretKeyEntry) ks.getEntry(KEY_ALIAS, null);
            if (entry != null) return entry.getSecretKey();
        }
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        kg.init(new KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build());
        return kg.generateKey();
    }

    public static String keytarSecurityLevel() {
        try {
            SecretKey key = getOrCreateKey();
            SecretKeyFactory factory = SecretKeyFactory.getInstance(key.getAlgorithm(), "AndroidKeyStore");
            KeyInfo info = (KeyInfo) factory.getKeySpec(key, KeyInfo.class);
            if (Build.VERSION.SDK_INT >= 31) {
                int lvl = info.getSecurityLevel();
                if (lvl == KeyProperties.SECURITY_LEVEL_STRONGBOX) return "STRONGBOX";
                if (lvl == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT) return "TRUSTED_ENVIRONMENT";
                if (lvl == KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE) return "UNKNOWN_SECURE";
                if (lvl == KeyProperties.SECURITY_LEVEL_SOFTWARE) return "SOFTWARE";
                return "UNKNOWN";
            }
            return info.isInsideSecureHardware() ? "TRUSTED_ENVIRONMENT" : "SOFTWARE";
        } catch (Throwable t) {
            Log.w(TAG, "keytarSecurityLevel failed", t);
            return "ERROR:" + t.getClass().getSimpleName();
        }
    }

    private static String prefKey(String service, String account) {
        return service + "\u0000" + account;
    }

    public static boolean keytarSet(String service, String account, String password) {
        if (appContext == null) return false;
        try {
            SecretKey key = getOrCreateKey();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key);
            byte[] iv = cipher.getIV();
            byte[] ct = cipher.doFinal(password.getBytes(StandardCharsets.UTF_8));
            String encoded = Base64.encodeToString(iv, Base64.NO_WRAP) + ":" + Base64.encodeToString(ct, Base64.NO_WRAP);
            SharedPreferences prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
            prefs.edit().putString(prefKey(service, account), encoded).apply();
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    public static String keytarGet(String service, String account) {
        if (appContext == null) return null;
        try {
            SharedPreferences prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
            String encoded = prefs.getString(prefKey(service, account), null);
            if (encoded == null) return null;
            String[] parts = encoded.split(":", 2);
            if (parts.length != 2) return null;
            byte[] iv = Base64.decode(parts[0], Base64.NO_WRAP);
            byte[] ct = Base64.decode(parts[1], Base64.NO_WRAP);
            SecretKey key = getOrCreateKey();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
            byte[] pt = cipher.doFinal(ct);
            return new String(pt, StandardCharsets.UTF_8);
        } catch (Throwable t) {
            return null;
        }
    }

    public static boolean keytarDelete(String service, String account) {
        if (appContext == null) return false;
        SharedPreferences prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        String k = prefKey(service, account);
        boolean existed = prefs.contains(k);
        prefs.edit().remove(k).apply();
        return existed;
    }

    private static String sanitizeFileName(String raw, String fallback) {
        String base = (raw == null || raw.trim().isEmpty()) ? fallback : new File(raw.trim()).getName();
        String cleaned = base.replaceAll("[\\\\/:*?\"<>|\\p{Cntrl}]", "_");
        return cleaned.isEmpty() ? fallback : cleaned;
    }

    private static String resolveSafDisplayName(Uri uri, String fallback) {
        if (appContext == null || uri == null) return fallback;
        try (Cursor c = appContext.getContentResolver().query(uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (idx >= 0) {
                    String name = c.getString(idx);
                    if (name != null && !name.trim().isEmpty()) {
                        return sanitizeFileName(name, fallback);
                    }
                }
            }
        } catch (Exception ignored) {}
        String last = uri.getLastPathSegment();
        return sanitizeFileName(last, fallback);
    }

    private static void rememberSafMapping(File localFile, Uri uri) {
        if (appContext == null || localFile == null || uri == null) return;
        try {
            appContext.getContentResolver().takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION
            );
        } catch (SecurityException | UnsupportedOperationException ignored) {}

        String absPath = localFile.getAbsolutePath();
        String canonPath = absPath;
        try {
            canonPath = localFile.getCanonicalPath();
        } catch (Exception ignored) {}

        SAF_URI_MAP.put(absPath, uri);
        SAF_URI_MAP.put(canonPath, uri);

        SharedPreferences prefs = appContext.getSharedPreferences(SAF_PREFS_NAME, Context.MODE_PRIVATE);
        prefs.edit()
                .putString(absPath, uri.toString())
                .putString(canonPath, uri.toString())
                .apply();
    }

    public static String showOpenDialog(String optionsJson) {
        JSONObject canceled = new JSONObject();
        try {
            canceled.put("canceled", true);
            canceled.put("filePaths", new JSONArray());
        } catch (Exception ignored) {}

        MainActivity act = currentActivity;
        if (act == null || appContext == null) return canceled.toString();

        Uri picked = act.awaitOpenDocument("*/*");
        if (picked == null) return canceled.toString();

        try {
            File docsDir = new File(appContext.getFilesDir(), "documents");
            if (!docsDir.exists()) docsDir.mkdirs();
            String name = resolveSafDisplayName(picked, "opened_file");
            File dest = new File(docsDir, name);

            try (InputStream in = appContext.getContentResolver().openInputStream(picked);
                 FileOutputStream out = new FileOutputStream(dest)) {
                if (in == null) return canceled.toString();
                byte[] buf = new byte[16384];
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                }
            }

            rememberSafMapping(dest, picked);
            String finalPath = dest.getAbsolutePath();
            JSONObject ok = new JSONObject();
            ok.put("canceled", false);
            JSONArray paths = new JSONArray();
            paths.put(finalPath);
            ok.put("filePaths", paths);
            Log.i(TAG, "SAF showOpenDialog imported " + name + " -> " + finalPath);
            return ok.toString();
        } catch (Throwable t) {
            Log.w(TAG, "SAF showOpenDialog failed", t);
            return canceled.toString();
        }
    }

    public static String showSaveDialog(String optionsJson) {
        JSONObject canceled = new JSONObject();
        try {
            canceled.put("canceled", true);
            canceled.put("filePath", "");
        } catch (Exception ignored) {}

        MainActivity act = currentActivity;
        if (act == null || appContext == null) return canceled.toString();

        String defaultName = "Untitled Diagram.drawio";
        String mimeType = "application/octet-stream";
        try {
            JSONObject opts = new JSONObject(optionsJson == null ? "{}" : optionsJson);
            String dp = opts.optString("defaultPath", "");
            if (!dp.isEmpty()) {
                defaultName = sanitizeFileName(dp, defaultName);
            }
            JSONArray filters = opts.optJSONArray("filters");
            if (filters != null && filters.length() > 0) {
                JSONObject firstFilter = filters.optJSONObject(0);
                if (firstFilter != null) {
                    JSONArray exts = firstFilter.optJSONArray("extensions");
                    if (exts != null && exts.length() > 0) {
                        String ext = exts.optString(0, "").replace(".", "").trim();
                        if (!ext.isEmpty() && !"*".equals(ext) && !defaultName.contains(".")) {
                            defaultName = defaultName + "." + ext;
                        }
                    }
                }
            }
            if (defaultName.endsWith(".png")) mimeType = "image/png";
            else if (defaultName.endsWith(".svg")) mimeType = "image/svg+xml";
            else if (defaultName.endsWith(".pdf")) mimeType = "application/pdf";
            else if (defaultName.endsWith(".json")) mimeType = "application/json";
            else if (defaultName.endsWith(".txt") || defaultName.endsWith(".md")) mimeType = "text/plain";
        } catch (Exception ignored) {}

        Uri picked = act.awaitCreateDocument(mimeType, defaultName);
        if (picked == null) return canceled.toString();

        try {
            File docsDir = new File(appContext.getFilesDir(), "documents");
            if (!docsDir.exists()) docsDir.mkdirs();
            String finalName = resolveSafDisplayName(picked, defaultName);
            File dest = new File(docsDir, finalName);
            if (!dest.exists()) {
                new FileOutputStream(dest).close();
            }
            rememberSafMapping(dest, picked);
            String finalPath = dest.getAbsolutePath();
            JSONObject ok = new JSONObject();
            ok.put("canceled", false);
            ok.put("filePath", finalPath);
            Log.i(TAG, "SAF showSaveDialog bound " + finalPath + " -> " + picked);
            return ok.toString();
        } catch (Throwable t) {
            Log.w(TAG, "SAF showSaveDialog failed", t);
            return canceled.toString();
        }
    }

    public static String syncPathToSafIfMapped(String localPath) {
        if (localPath == null || localPath.isEmpty()) return "";
        File f = new File(localPath);
        Uri target = SAF_URI_MAP.get(localPath);
        if (target == null) {
            try {
                target = SAF_URI_MAP.get(f.getCanonicalPath());
            } catch (Exception ignored) {}
        }
        if (target == null) return "";
        if (appContext == null) {
            return "EIO: SAF sync failed for " + localPath + ": Android appContext unavailable";
        }
        if (!f.isFile()) {
            return "ENOENT: SAF sync source file missing: " + localPath;
        }

        long expectedLen = f.length();
        ContentResolver cr = appContext.getContentResolver();
        byte[] buf = new byte[16384];
        Throwable preWriteErr = null;
        boolean startedWrite = false;

        ParcelFileDescriptor pfd = null;
        for (String pfdMode : new String[]{"rwt", "rw"}) {
            try {
                pfd = cr.openFileDescriptor(target, pfdMode);
                if (pfd != null) break;
            } catch (Throwable t) {
                preWriteErr = t;
            }
        }

        if (pfd != null) {
            try (ParcelFileDescriptor closePfd = pfd) {
                try (FileInputStream in = new FileInputStream(f);
                     FileOutputStream fos = new FileOutputStream(closePfd.getFileDescriptor())) {
                    FileChannel ch = fos.getChannel();
                    ch.truncate(0);
                    ch.position(0);
                    startedWrite = true;

                    long written = 0;
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        fos.write(buf, 0, n);
                        written += n;
                    }
                    if (written != expectedLen) {
                        throw new IOException("short SAF write: wrote " + written + " of " + expectedLen + " bytes");
                    }
                    ch.truncate(expectedLen);
                    fos.flush();
                    fos.getFD().sync();
                }
                if (closePfd.canDetectErrors()) {
                    closePfd.checkError();
                }
                Log.i(TAG, "SAF synced (pfd+truncate+fsync) " + f.getName() + " (" + expectedLen + " B) -> " + target);
                return "";
            } catch (Throwable t) {
                if (startedWrite) {
                    Log.e(TAG, "SAF sync failed after truncation/write for " + localPath, t);
                    return "EIO: SAF sync failed for " + localPath + ": " + t;
                }
                preWriteErr = t;
            }
        }

        OutputStream out = null;
        String usedStreamMode = null;
        for (String mode : new String[]{"rwt", "wt"}) {
            try {
                out = cr.openOutputStream(target, mode);
                if (out != null) {
                    usedStreamMode = mode;
                    break;
                }
            } catch (Throwable t) {
                preWriteErr = t;
            }
        }
        if (out == null) {
            String reason = preWriteErr != null ? String.valueOf(preWriteErr) : "provider refused truncating stream (rwt/wt)";
            Log.e(TAG, "SAF sync failed opening truncating stream for " + localPath + ": " + reason);
            return "EIO: SAF sync failed for " + localPath + ": " + reason;
        }

        try (FileInputStream in = new FileInputStream(f); OutputStream closeOut = out) {
            long written = 0;
            int n;
            while ((n = in.read(buf)) > 0) {
                closeOut.write(buf, 0, n);
                written += n;
            }
            if (written != expectedLen) {
                throw new IOException("short SAF stream write: wrote " + written + " of " + expectedLen + " bytes");
            }
            closeOut.flush();
        } catch (Throwable t) {
            Log.e(TAG, "SAF truncating stream sync failed for " + localPath, t);
            return "EIO: SAF sync failed for " + localPath + ": " + t;
        }

        Log.i(TAG, "SAF synced (" + usedStreamMode + ") " + f.getName() + " (" + expectedLen + " B) -> " + target);
        return "";
    }
}
"#
}

#[allow(clippy::too_many_arguments)]
pub fn main_activity_java(
    app_name: &str,
    pkg_name: &str,
    app_version: &str,
    main_script: &str,
    entry_html: &str,
    preload_script: Option<&str>,
    bg_color: &str,
    build_stamp: &str,
    allowed_caps_json: &str,
    mobile_adapt: bool,
) -> String {
    let java_str = |s: &str| {
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\r', "")
    };

    let preload_literal = preload_script.unwrap_or("");
    let mobile_flag = if mobile_adapt { "true" } else { "false" };
    format!(
        r##"package dev.electron2apk.runtime;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.res.AssetManager;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.view.ViewGroup;
import android.webkit.ConsoleMessage;
import android.webkit.WebChromeClient;
import android.webkit.WebMessage;
import android.webkit.WebMessagePort;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public final class MainActivity extends Activity {{
    private static final String TAG = "Electron2Apk";
    private static final String ORIGIN_HOST = "appassets.electron2apk.local";
    private static final String ORIGIN_URI_STR = "https://" + ORIGIN_HOST;
    private static final String ORIGIN_BASE = ORIGIN_URI_STR + "/";
    private static final int REQ_OPEN_DOCUMENT = 4001;
    private static final int REQ_CREATE_DOCUMENT = 4002;

    private static final String APP_NAME = "{app_name}";
    private static final String PKG_NAME = "{pkg_name}";
    private static final String APP_VERSION = "{app_version}";
    private static final String MAIN_SCRIPT = "{main_script}";
    private static final String DEFAULT_ENTRY_HTML = "{entry_html}";
    private static final String DEFAULT_PRELOAD = "{preload_script}";
    private static final String DEFAULT_BG = "{bg_color}";
    private static final String BUILD_STAMP = "{build_stamp}";
    private static final String ALLOWED_CAPS_JSON = "{allowed_caps_json}";
    private static final boolean MOBILE_ADAPT = {mobile_flag};

    private final String bridgeInitMagic = "__e2a_port_init__:" + UUID.randomUUID().toString();
    private WebView webView;
    private volatile WebMessagePort activeJsPort;
    private JSONObject ipcAllowList = new JSONObject();
    private JSONObject touchFlags = new JSONObject();
    private boolean inspectorEnabled = false;
    private final java.util.LinkedHashMap<String, JSONObject> pendingTimings = new java.util.LinkedHashMap<>();
    private final java.util.concurrent.atomic.AtomicLong inspectorIds = new java.util.concurrent.atomic.AtomicLong();
    private long lastMemorySample = 0;
    private volatile boolean portBoundForLoad = false;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final ExecutorService ipcExecutor = Executors.newSingleThreadExecutor();
    private final ExecutorService invokes = new java.util.concurrent.ThreadPoolExecutor(
            4, 4, 0L, TimeUnit.MILLISECONDS, new java.util.concurrent.ArrayBlockingQueue<>(128));
    private volatile String resolvedEntryHtml = DEFAULT_ENTRY_HTML;
    private volatile String resolvedQuery = "";
    private volatile String resolvedPreload = DEFAULT_PRELOAD;
    private volatile boolean isResumed = false;

    private final Object safLock = new Object();
    private CountDownLatch safLatch;
    private Uri safResultUri;
    private int safPendingCode;

    private final Runnable eventPump = new Runnable() {{
        @Override
        public void run() {{
            if (!isResumed) return;
            if (activeJsPort != null && RustBridge.nativeHasRendererEvents()) {{
                ipcExecutor.execute(MainActivity.this::drainRendererEventsToWebView);
            }}
            long now = android.os.SystemClock.elapsedRealtime();
            if (inspectorEnabled && now - lastMemorySample >= 2000) {{
                lastMemorySample = now;
                ipcExecutor.execute(MainActivity.this::recordMemory);
            }}
            mainHandler.postDelayed(this, 50);
        }}
    }};

    @Override
    protected void onCreate(Bundle savedInstanceState) {{
        super.onCreate(savedInstanceState);
        final Thread.UncaughtExceptionHandler previousCrashHandler = Thread.getDefaultUncaughtExceptionHandler();
        Thread.setDefaultUncaughtExceptionHandler((thread, error) -> {{
            Log.e(TAG, "Project process crash: " + error.getClass().getSimpleName());
            if (previousCrashHandler != null) previousCrashHandler.uncaughtException(thread, error);
        }});
        NativeAdapters.init(this);
        NativeAdapters.setActivity(this);
        try {{
            JSONObject policy = new JSONObject(new String(
                    readAssetBytes("app/e2a-ipc-policy.json"), StandardCharsets.UTF_8));
            if ("e2a.ipc/v1".equals(policy.optString("schema"))) {{
                ipcAllowList = policy.getJSONObject("allowList");
            }}
        }} catch (Exception e) {{
            Log.e(TAG, "IPC policy unavailable. App channels are denied.");
        }}
        try {{
            touchFlags = new JSONObject(new String(readAssetBytes("app/e2a-touch.json"), StandardCharsets.UTF_8));
        }} catch (IOException | org.json.JSONException ignored) {{}}
        try {{
            inspectorEnabled = "true".equals(new String(readAssetBytes("app/e2a-telemetry.json"), StandardCharsets.UTF_8));
        }} catch (IOException ignored) {{}}

        FrameLayout root = new FrameLayout(this);
        try {{
            root.setBackgroundColor(Color.parseColor(DEFAULT_BG));
        }} catch (IllegalArgumentException ignored) {{
            root.setBackgroundColor(Color.parseColor("#0b0e14"));
        }}

        webView = new WebView(this);
        webView.setLayoutParams(new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
        ));
        try {{
            webView.setBackgroundColor(Color.parseColor(DEFAULT_BG));
        }} catch (IllegalArgumentException ignored) {{
            webView.setBackgroundColor(Color.parseColor("#0b0e14"));
        }}
        root.addView(webView);
        setContentView(root);

        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setBlockNetworkLoads(true);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setUseWideViewPort(true);
        settings.setLoadWithOverviewMode(true);
        settings.setMediaPlaybackRequiresUserGesture(false);
        String uaPkg = PKG_NAME.trim().replaceAll("\\s+", "-");
        String uaApp = APP_NAME.trim().replaceAll("\\s+", "-");
        String baseUa = settings.getUserAgentString();
        StringBuilder ua = new StringBuilder(baseUa != null ? baseUa : "");
        if (!uaPkg.isEmpty()) ua.append(" ").append(uaPkg).append("/").append(APP_VERSION);
        if (!uaApp.isEmpty() && !uaApp.equals(uaPkg)) ua.append(" ").append(uaApp).append("/").append(APP_VERSION);
        ua.append(" Electron/33.0.0");
        settings.setUserAgentString(ua.toString());

        // NOTE: Zero direct JS-object bridge annotations registered on this WebView.
        // All IPC travels over origin-restricted WebView.createWebMessageChannel() ports.

        webView.setWebChromeClient(new WebChromeClient() {{
            @Override
            public boolean onConsoleMessage(ConsoleMessage msg) {{
                Log.i(TAG, "[WebView:" + msg.messageLevel() + "] " + msg.message() + " (" + msg.sourceId() + ":" + msg.lineNumber() + ")");
                return true;
            }}
        }});

        webView.setWebViewClient(new WebViewClient() {{
            @Override
            public void onPageStarted(WebView view, String url, Bitmap favicon) {{
                super.onPageStarted(view, url, favicon);
                WebMessagePort previousPort = activeJsPort;
                activeJsPort = null;
                portBoundForLoad = false;
                if (previousPort != null) previousPort.close();
            }}

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {{
                Uri url = request.getUrl();
                if (url == null) return true;
                if (isAppOrigin(url)) return false;
                if (!request.isForMainFrame()) {{
                    return !isLocalDocument(url);
                }}
                if (request.hasGesture() && isExternalWebLink(url)) openExternalLink(url);
                return true;
            }}

            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {{
                Uri url = request.getUrl();
                if (!isAppOrigin(url)) {{
                    if (url != null && isLocalDocument(url)) return null;
                    return new WebResourceResponse("text/plain", "UTF-8", 403, "Offline",
                            java.util.Collections.emptyMap(), new ByteArrayInputStream(new byte[0]));
                }}
                String path = url.getPath();
                if (path == null || path.equals("/") || path.isEmpty()) {{
                    path = resolvedEntryHtml;
                }} else if (path.startsWith("/")) {{
                    path = path.substring(1);
                }}

                Map<String, String> secHeaders = new HashMap<>();
                secHeaders.put("X-Content-Type-Options", "nosniff");
                secHeaders.put("Referrer-Policy", "no-referrer");
                secHeaders.put("X-Frame-Options", "SAMEORIGIN");

                if ("__e2a_preload__.js".equals(path)) {{
                    String js = buildPreloadBundle();
                    return new WebResourceResponse(
                            "application/javascript",
                            "UTF-8",
                            200,
                            "OK",
                            secHeaders,
                            new ByteArrayInputStream(js.getBytes(StandardCharsets.UTF_8))
                    );
                }}

                try {{
                    byte[] data = readAssetBytes("app/" + path);
                    String mime = guessMime(path);
                    if ("text/html".equals(mime)) {{
                        secHeaders.put(
                                "Content-Security-Policy",
                                "default-src 'self' data: blob: 'unsafe-inline' 'unsafe-eval'; " +
                                "connect-src 'self'; " +
                                "frame-src 'self' about: blob: data:; " +
                                "object-src 'none'; " +
                                "form-action 'none'; " +
                                "base-uri 'self'"
                        );
                    }}
                    if ("text/html".equals(mime) && path.equals(resolvedEntryHtml)) {{
                        String html = new String(data, StandardCharsets.UTF_8);
                        String inject = "<script src=\"" + ORIGIN_BASE + "__e2a_preload__.js\"></script>";
                        String patched;
                        int headIdx = html.toLowerCase().indexOf("<head>");
                        if (headIdx >= 0) {{
                            int insertAt = headIdx + 6;
                            patched = html.substring(0, insertAt) + "\n" + inject + html.substring(insertAt);
                        }} else {{
                            patched = inject + "\n" + html;
                        }}
                        data = patched.getBytes(StandardCharsets.UTF_8);
                    }}
                    return new WebResourceResponse(mime, "UTF-8", 200, "OK", secHeaders, new ByteArrayInputStream(data));
                }} catch (IOException e) {{
                    Log.w(TAG, "Missing asset: app/" + path);
                    return new WebResourceResponse("text/plain", "UTF-8", 404, "Not Found", secHeaders,
                            new ByteArrayInputStream(("Not found: " + path).getBytes(StandardCharsets.UTF_8)));
                }}
            }}

            @Override
            public void onPageFinished(WebView view, String url) {{
                super.onPageFinished(view, url);
                if (url != null && isAppOrigin(Uri.parse(url)) && !portBoundForLoad) {{
                    attachWebMessagePort(view);
                    portBoundForLoad = true;
                    ipcExecutor.execute(() -> {{
                        RustBridge.nativeSendIpc("__e2a:did-finish-load", "[]");
                        drainRendererEventsToWebView();
                    }});
                }}
            }}
        }});

        ipcExecutor.execute(() -> {{
            File appDir = new File(getFilesDir(), "app");
            try {{
                extractAssetsIfNeeded(appDir);
            }} catch (IOException e) {{
                Log.e(TAG, "Asset extraction failed", e);
            }}

            String initJson = RustBridge.nativeInit(
                    getFilesDir().getAbsolutePath(),
                    getCacheDir().getAbsolutePath(),
                    appDir.getAbsolutePath(),
                    MAIN_SCRIPT,
                    APP_NAME,
                    APP_VERSION,
                    ALLOWED_CAPS_JSON
            );
            Log.i(TAG, "RustBridge.nativeInit -> " + initJson);

            try {{
                JSONObject cfg = new JSONObject(initJson);
                if (cfg.optBoolean("ok", false)) {{
                    String entry = cfg.optString("entryHtml", DEFAULT_ENTRY_HTML);
                    if (!entry.isEmpty()) resolvedEntryHtml = entry;
                    String q = cfg.optString("entryQuery", "");
                    if (!q.isEmpty()) resolvedQuery = q;
                    String pre = cfg.optString("preloadScript", "");
                    if (!pre.isEmpty()) resolvedPreload = pre;
                }}
            }} catch (Exception e) {{
                Log.e(TAG, "Failed parsing initJson", e);
            }}

            String targetUrl = ORIGIN_BASE + resolvedEntryHtml + (resolvedQuery.isEmpty() ? "" : "?" + resolvedQuery);
            mainHandler.post(() -> webView.loadUrl(targetUrl));
        }});
    }}

    private static boolean isAppOrigin(Uri uri) {{
        return uri != null && "https".equalsIgnoreCase(uri.getScheme())
                && ORIGIN_HOST.equalsIgnoreCase(uri.getHost()) && uri.getUserInfo() == null
                && (uri.getPort() == -1 || uri.getPort() == 443);
    }}

    private static boolean isLocalDocument(Uri uri) {{
        String scheme = uri.getScheme();
        return "about".equals(scheme) || "blob".equals(scheme) || "data".equals(scheme);
    }}

    private static boolean isExternalWebLink(Uri uri) {{
        String scheme = uri.getScheme();
        return ("https".equalsIgnoreCase(scheme) || "http".equalsIgnoreCase(scheme))
                && uri.getHost() != null && uri.getUserInfo() == null && !isAppOrigin(uri);
    }}

    private void openExternalLink(Uri uri) {{
        try {{
            startActivity(new Intent(Intent.ACTION_VIEW, uri));
        }} catch (android.content.ActivityNotFoundException | SecurityException ignored) {{}}
    }}

    private boolean isAllowedAppChannel(String direction, String channel) {{
        if (channel.isEmpty() || channel.startsWith("__e2a:")
                || channel.getBytes(StandardCharsets.UTF_8).length > 256) return false;
        for (int i = 0; i < channel.length(); i++) {{
            if (Character.isISOControl(channel.charAt(i))) return false;
        }}
        JSONArray channels = ipcAllowList.optJSONArray(direction);
        if (channels == null) return false;
        for (int i = 0; i < channels.length(); i++) {{
            if (channel.equals(channels.opt(i))) return true;
        }}
        return false;
    }}

    private void attachWebMessagePort(WebView view) {{
        WebMessagePort[] channel = view.createWebMessageChannel();
        final WebMessagePort localPort = channel[0];
        activeJsPort = localPort;

        localPort.setWebMessageCallback(new WebMessagePort.WebMessageCallback() {{
            @Override
            public void onMessage(WebMessagePort port, WebMessage message) {{
                if (message == null || message.getData() == null) return;
                handleRendererPortMessage(localPort, message.getData());
            }}
        }}, mainHandler);

        view.postWebMessage(
                new WebMessage(bridgeInitMagic, new WebMessagePort[]{{ channel[1] }}),
                Uri.parse(ORIGIN_URI_STR)
        );
        Log.i(TAG, "WebMessageChannel bound exclusively to origin " + ORIGIN_URI_STR);
    }}

    private void handleRendererPortMessage(final WebMessagePort replyPort, final String rawJson) {{
        ipcExecutor.execute(() -> {{
            if (replyPort != activeJsPort) return;
            try {{
                JSONObject req = new JSONObject(rawJson);
                String kind = req.optString("type", "");
                if ("invoke".equals(kind)) {{
                    int reqId = req.optInt("reqId", -1);
                    if (reqId < 1) return;
                    String ch = req.optString("channel", "");
                    String argsJson = req.optString("args", "[]");
                    if (!isAllowedAppChannel("invoke", ch)) {{
                        postInvokeResult(replyPort, reqId, new JSONObject().put("ok", false)
                                .put("error", "IPC channel is not allowed").toString());
                        return;
                    }}
                    try {{
                        invokes.execute(() -> {{
                            if (replyPort != activeJsPort) return;
                            String respJson = RustBridge.nativeInvokeIpc(ch, argsJson);
                            if (inspectorEnabled) recordInvoke(replyPort, reqId, ch, argsJson, respJson);
                            postInvokeResult(replyPort, reqId, respJson);
                            ipcExecutor.execute(this::drainRendererEventsToWebView);
                        }});
                    }} catch (java.util.concurrent.RejectedExecutionException busy) {{
                        postInvokeResult(replyPort, reqId, new JSONObject().put("ok", false)
                                .put("error", "IPC invoke queue is busy").toString());
                    }}
                }} else if ("send".equals(kind)) {{
                    String ch = req.optString("channel", "");
                    if (!isAllowedAppChannel("send", ch)) return;
                    String argsJson = req.optString("args", "[]");
                    RustBridge.nativeSendIpc(ch, argsJson);
                    recordEvent("send", "rendererToMain", ch, argsJson);
                    drainRendererEventsToWebView();
                }} else if ("touchSelect".equals(kind) && hasTouchMenu()) {{
                    String id = req.optString("id", "");
                    if (id.length() <= 96 && id.matches("item-[0-9]+-[a-z0-9-]+")) {{
                        RustBridge.nativeSendIpc("__e2a:touch-select", new JSONArray().put(id).toString());
                        drainRendererEventsToWebView();
                    }}
                }} else if ("e2a.haptic".equals(kind) && touchFlags.optBoolean("gestures")) {{
                    mainHandler.post(() -> {{
                        if (replyPort == activeJsPort && isResumed) {{
                            webView.performHapticFeedback(android.view.HapticFeedbackConstants.LONG_PRESS);
                        }}
                    }});
                }} else if ("touchExit".equals(kind) && touchFlags.optBoolean("back")) {{
                    mainHandler.post(() -> {{ if (replyPort == activeJsPort && isResumed) finish(); }});
                }} else if ("ipcTiming".equals(kind) && inspectorEnabled) {{
                    flushTiming(timingId(replyPort, req.optInt("reqId", -1)), req.optLong("roundTripUs", -1));
                }} else if ("telemetry".equals(kind)) {{
                    int reqId = req.optInt("reqId", -1);
                    String snap = RustBridge.nativeGetTelemetry();
                    JSONObject reply = new JSONObject();
                    reply.put("type", "telemetryResult");
                    reply.put("reqId", reqId);
                    reply.put("data", snap);
                    final String payload = reply.toString();
                    mainHandler.post(() -> {{
                        if (replyPort != activeJsPort) return;
                        try {{
                            replyPort.postMessage(new WebMessage(payload));
                        }} catch (Exception ignored) {{}}
                    }});
                }}
            }} catch (Exception e) {{
                Log.w(TAG, "Failed handling WebMessageChannel payload", e);
            }}
        }});
    }}

    private void postPacket(WebMessagePort target, JSONObject packet) {{
        final String message = packet.toString();
        mainHandler.post(() -> {{
            if (target != activeJsPort) return;
            try {{ target.postMessage(new WebMessage(message)); }} catch (IllegalStateException ignored) {{}}
        }});
    }}

    private void postInvokeResult(WebMessagePort target, int id, String response) {{
        try {{
            postPacket(target, new JSONObject().put("type", "ipcResult").put("reqId", id).put("resp", response));
        }} catch (org.json.JSONException ignored) {{}}
    }}

    private boolean hasTouchMenu() {{
        return touchFlags.optBoolean("menus") || touchFlags.optBoolean("shortcuts");
    }}

    private static String timingId(WebMessagePort port, int id) {{
        return System.identityHashCode(port) + "-" + id;
    }}

    private void recordInvoke(WebMessagePort port, int reqId, String channel, String args, String response) {{
        try {{
            JSONObject result = new JSONObject(response);
            String id = timingId(port, reqId);
            JSONObject record = new JSONObject().put("type", "ipc").put("id", id)
                    .put("channel", channel).put("direction", "rendererToMain").put("operation", "invoke")
                    .put("payloadBytes", args.getBytes(StandardCharsets.UTF_8).length)
                    .put("ok", result.optBoolean("ok"))
                    .put("handlerUs", result.optLong("durationUs"));
            synchronized (pendingTimings) {{
                pendingTimings.put(id, record);
                if (pendingTimings.size() > 128) {{
                    String first = pendingTimings.keySet().iterator().next();
                    Log.i("E2aInspector", pendingTimings.remove(first).toString());
                }}
            }}
        }} catch (org.json.JSONException ignored) {{}}
    }}

    private void flushTiming(String id, long rendererUs) {{
        synchronized (pendingTimings) {{
            JSONObject entry = pendingTimings.remove(id);
            if (entry == null) return;
            try {{
                if (rendererUs >= 0) entry.put("roundTripUs", rendererUs);
                Log.i("E2aInspector", entry.toString());
            }} catch (org.json.JSONException ignored) {{}}
        }}
    }}

    private void recordEvent(String operation, String direction, String channel, String args) {{
        if (!inspectorEnabled) return;
        try {{
            JSONObject record = new JSONObject().put("type", "ipc")
                    .put("id", "event-" + inspectorIds.incrementAndGet()).put("channel", channel)
                    .put("direction", direction).put("operation", operation)
                    .put("payloadBytes", args.getBytes(StandardCharsets.UTF_8).length).put("ok", true);
            Log.i("E2aInspector", record.toString());
        }} catch (org.json.JSONException ignored) {{}}
    }}

    private void recordMemory() {{
        synchronized (pendingTimings) {{
            for (JSONObject record : pendingTimings.values()) Log.i("E2aInspector", record.toString());
            pendingTimings.clear();
        }}
        try {{
            android.os.Debug.MemoryInfo memory = new android.os.Debug.MemoryInfo();
            android.os.Debug.getMemoryInfo(memory);
            JSONObject snapshot = new JSONObject(RustBridge.nativeGetTelemetry());
            JSONObject record = new JSONObject().put("type", "memory").put("appPssKb", memory.getTotalPss());
            if (!snapshot.isNull("runtimeHeapBytes")) {{
                record.put("runtimeHeapBytes", snapshot.getLong("runtimeHeapBytes"));
            }}
            if (!snapshot.isNull("boaHeapBytes")) {{
                record.put("boaHeapBytes", snapshot.getLong("boaHeapBytes"));
            }}
            Log.i("E2aInspector", record.toString());
        }} catch (org.json.JSONException ignored) {{}}
    }}

    public Uri awaitOpenDocument(String mimeType) {{
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType(mimeType == null || mimeType.isEmpty() ? "*/*" : mimeType);
        return awaitSafIntent(intent, REQ_OPEN_DOCUMENT);
    }}

    public Uri awaitCreateDocument(String mimeType, String defaultName) {{
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType(mimeType == null || mimeType.isEmpty() ? "application/octet-stream" : mimeType);
        intent.putExtra(Intent.EXTRA_TITLE, defaultName);
        return awaitSafIntent(intent, REQ_CREATE_DOCUMENT);
    }}

    private Uri awaitSafIntent(Intent intent, int reqCode) {{
        CountDownLatch latch;
        synchronized (safLock) {{
            safLatch = new CountDownLatch(1);
            safResultUri = null;
            safPendingCode = reqCode;
            latch = safLatch;
        }}
        mainHandler.post(() -> {{
            try {{
                startActivityForResult(intent, reqCode);
            }} catch (Exception e) {{
                Log.e(TAG, "Failed starting SAF intent", e);
                synchronized (safLock) {{
                    if (safLatch != null) safLatch.countDown();
                }}
            }}
        }});
        try {{
            latch.await(180, TimeUnit.SECONDS);
        }} catch (InterruptedException ignored) {{}}
        synchronized (safLock) {{
            return safResultUri;
        }}
    }}

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {{
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_OPEN_DOCUMENT || requestCode == REQ_CREATE_DOCUMENT) {{
            synchronized (safLock) {{
                if (requestCode == safPendingCode) {{
                    safResultUri = (resultCode == RESULT_OK && data != null) ? data.getData() : null;
                    if (safLatch != null) safLatch.countDown();
                }}
            }}
        }}
    }}

    @Override
    protected void onResume() {{
        super.onResume();
        NativeAdapters.setActivity(this);
        isResumed = true;
        if (activeJsPort != null && RustBridge.nativeHasRendererEvents()) {{
            ipcExecutor.execute(this::drainRendererEventsToWebView);
        }}
        mainHandler.postDelayed(eventPump, 50);
    }}

    @Override
    protected void onPause() {{
        isResumed = false;
        mainHandler.removeCallbacks(eventPump);
        super.onPause();
    }}

    @Override
    protected void onDestroy() {{
        NativeAdapters.clearActivity(this);
        super.onDestroy();
        ipcExecutor.shutdownNow();
        invokes.shutdownNow();
    }}

    @Override
    public void onBackPressed() {{
        WebMessagePort port = activeJsPort;
        if (port != null && touchFlags.optBoolean("back")) {{
            try {{
                postPacket(port, new JSONObject().put("type", "touchBack")
                        .put("canGoBack", webView.canGoBack()));
            }} catch (org.json.JSONException ignored) {{}}
            return;
        }}
        if (webView != null && webView.canGoBack()) {{
            webView.goBack();
        }} else {{
            super.onBackPressed();
        }}
    }}

    private void extractAssetsIfNeeded(File appDir) throws IOException {{
        File stampFile = new File(appDir, ".e2a_stamp");
        if (stampFile.isFile()) {{
            byte[] existing = readFileBytes(stampFile);
            if (BUILD_STAMP.equals(new String(existing, StandardCharsets.UTF_8))) {{
                return;
            }}
        }}
        deleteRecursive(appDir);
        if (!appDir.exists()) appDir.mkdirs();

        String apkPath = getApplicationInfo().sourceDir;
        if (apkPath != null) {{
            try (ZipFile zf = new ZipFile(apkPath)) {{
                Enumeration<? extends ZipEntry> entries = zf.entries();
                byte[] buf = new byte[32768];
                while (entries.hasMoreElements()) {{
                    ZipEntry ze = entries.nextElement();
                    if (ze.isDirectory()) continue;
                    String name = ze.getName();
                    if (!name.startsWith("assets/app/")) continue;
                    String rel = name.substring("assets/app/".length());
                    if (rel.isEmpty() || rel.contains("..")) continue;
                    File outFile = new File(appDir, rel);
                    File parent = outFile.getParentFile();
                    if (parent != null && !parent.exists()) parent.mkdirs();
                    try (InputStream in = zf.getInputStream(ze); FileOutputStream out = new FileOutputStream(outFile)) {{
                        int n;
                        while ((n = in.read(buf)) > 0) {{
                            out.write(buf, 0, n);
                        }}
                    }}
                }}
            }}
        }} else {{
            copyAssetTree("app", appDir);
        }}

        try (FileOutputStream fos = new FileOutputStream(stampFile)) {{
            fos.write(BUILD_STAMP.getBytes(StandardCharsets.UTF_8));
        }}
    }}

    private void copyAssetTree(String assetPath, File dest) throws IOException {{
        AssetManager am = getAssets();
        String[] children = am.list(assetPath);
        if (children == null || children.length == 0) {{
            File parent = dest.getParentFile();
            if (parent != null && !parent.exists()) parent.mkdirs();
            try (InputStream in = am.open(assetPath); FileOutputStream out = new FileOutputStream(dest)) {{
                byte[] buf = new byte[16384];
                int n;
                while ((n = in.read(buf)) > 0) {{
                    out.write(buf, 0, n);
                }}
            }}
        }} else {{
            if (!dest.exists()) dest.mkdirs();
            for (String child : children) {{
                copyAssetTree(assetPath + "/" + child, new File(dest, child));
            }}
        }}
    }}

    private byte[] readAssetBytes(String assetPath) throws IOException {{
        try (InputStream in = getAssets().open(assetPath)) {{
            byte[] buf = new byte[16384];
            java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream();
            int n;
            while ((n = in.read(buf)) > 0) {{
                baos.write(buf, 0, n);
            }}
            return baos.toByteArray();
        }}
    }}

    private byte[] readFileBytes(File f) throws IOException {{
        try (InputStream in = new java.io.FileInputStream(f)) {{
            byte[] buf = new byte[(int) f.length()];
            int off = 0;
            while (off < buf.length) {{
                int n = in.read(buf, off, buf.length - off);
                if (n < 0) break;
                off += n;
            }}
            return buf;
        }}
    }}

    private void deleteRecursive(File f) {{
        if (!f.exists()) return;
        if (f.isDirectory()) {{
            File[] list = f.listFiles();
            if (list != null) {{
                for (File c : list) deleteRecursive(c);
            }}
        }}
        f.delete();
    }}

    private String guessMime(String path) {{
        String lower = path.toLowerCase();
        if (lower.endsWith(".html") || lower.endsWith(".htm")) return "text/html";
        if (lower.endsWith(".js") || lower.endsWith(".mjs") || lower.endsWith(".cjs")) return "application/javascript";
        if (lower.endsWith(".css")) return "text/css";
        if (lower.endsWith(".json")) return "application/json";
        if (lower.endsWith(".svg")) return "image/svg+xml";
        if (lower.endsWith(".png")) return "image/png";
        if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) return "image/jpeg";
        if (lower.endsWith(".webp")) return "image/webp";
        if (lower.endsWith(".wasm")) return "application/wasm";
        if (lower.endsWith(".woff2")) return "font/woff2";
        if (lower.endsWith(".woff")) return "font/woff";
        return "application/octet-stream";
    }}

    private String buildPreloadBundle() {{
        String userPreload = "";
        if (resolvedPreload != null && !resolvedPreload.isEmpty()) {{
            try {{
                userPreload = new String(readAssetBytes("app/" + resolvedPreload), StandardCharsets.UTF_8);
            }} catch (IOException e) {{
                Log.w(TAG, "Could not load preload script: " + resolvedPreload);
            }}
        }}

        String touchHook = "";
        if (touchFlags.length() != 0) {{
            try {{
                touchHook = new String(readAssetBytes("app/e2a-touch.js"), StandardCharsets.UTF_8)
                        + "\n  const touchOverlay = installE2aTouch(" + touchFlags.toString() + ", sendOverPort);\n";
            }} catch (IOException ignored) {{}}
        }}
        if (touchHook.isEmpty()) touchHook = "  const touchOverlay = null;\n";
        String mobileHook = MOBILE_ADAPT && !touchFlags.optBoolean("gestures") ? (
            "  window.addEventListener('DOMContentLoaded', () => {{\n" +
            "    let lpTimer = null; let sx = 0; let sy = 0;\n" +
            "    document.addEventListener('touchstart', (e) => {{\n" +
            "      if (e.touches.length !== 1) return;\n" +
            "      const t = e.touches[0]; sx = t.clientX; sy = t.clientY;\n" +
            "      const el = document.elementFromPoint(sx, sy);\n" +
            "      if (el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA')) return;\n" +
            "      lpTimer = setTimeout(() => {{\n" +
            "        if (el) el.dispatchEvent(new MouseEvent('contextmenu', {{ bubbles: true, cancelable: true, clientX: sx, clientY: sy, button: 2 }}));\n" +
            "      }}, 550);\n" +
            "    }}, {{ passive: true }});\n" +
            "    document.addEventListener('touchmove', (e) => {{\n" +
            "      if (!lpTimer || e.touches.length !== 1) return;\n" +
            "      const t = e.touches[0];\n" +
            "      if (Math.hypot(t.clientX - sx, t.clientY - sy) > 10) {{ clearTimeout(lpTimer); lpTimer = null; }}\n" +
            "    }}, {{ passive: true }});\n" +
            "    const clearLp = () => {{ if (lpTimer) {{ clearTimeout(lpTimer); lpTimer = null; }} }};\n" +
            "    document.addEventListener('touchend', clearLp, {{ passive: true }});\n" +
            "    document.addEventListener('touchcancel', clearLp, {{ passive: true }});\n" +
            "  }});\n"
        ) : "";

        String prelude =
            "(function() {{\n" +
            "  if (window.__e2aBootstrapped) return;\n" +
            "  window.__e2aBootstrapped = true;\n" +
            "  let port = null;\n" +
            "  const inspectorEnabled = " + inspectorEnabled + ";\n" +
            "  const outbox = [];\n" +
            "  const pending = new Map();\n" +
            "  const telemetryPending = new Map();\n" +
            "  const listeners = new Map();\n" +
            "  let lastTelemetry = null;\n" +
            "  let nextReq = 1;\n" +
            "  function sendOverPort(obj) {{\n" +
            "    const msg = JSON.stringify(obj);\n" +
            "    if (port) port.postMessage(msg);\n" +
            "    else outbox.push(msg);\n" +
            "  }}\n" +
            touchHook +
            "  function onPortMessage(ev) {{\n" +
            "    let pkt;\n" +
            "    try {{ pkt = JSON.parse(ev.data); }} catch (_) {{ return; }}\n" +
            "    if (pkt.type === 'ipcResult') {{\n" +
            "      const entry = pending.get(pkt.reqId);\n" +
            "      if (!entry) return;\n" +
            "      pending.delete(pkt.reqId);\n" +
            "      if (inspectorEnabled) sendOverPort({{type:'ipcTiming', reqId:pkt.reqId, roundTripUs:Math.round((performance.now()-entry.started)*1000)}});\n" +
            "      try {{\n" +
            "        const resp = JSON.parse(pkt.resp);\n" +
            "        if (resp.ok) entry.resolve(resp.data);\n" +
            "        else entry.reject(new Error(resp.error || 'IPC error'));\n" +
            "      }} catch (e) {{ entry.reject(e); }}\n" +
            "      sendOverPort({{ type: 'telemetry', reqId: -1 }});\n" +
            "    }} else if (pkt.type === 'ipcEvent') {{\n" +
            "      const list = [...(listeners.get(pkt.channel) || [])];\n" +
            "      let args = [];\n" +
            "      try {{ args = JSON.parse(pkt.args || '[]'); }} catch (_) {{}}\n" +
            "      for (const fn of list) fn({{}}, ...args);\n" +
            "    }} else if (pkt.type === 'touchMenu' || pkt.type === 'touchBack') {{\n" +
            "      if (touchOverlay) touchOverlay(pkt);\n" +
            "    }} else if (pkt.type === 'telemetryResult') {{\n" +
            "      try {{ lastTelemetry = JSON.parse(pkt.data); }} catch (_) {{}}\n" +
            "      const fn = telemetryPending.get(pkt.reqId);\n" +
            "      if (fn) {{ telemetryPending.delete(pkt.reqId); fn(lastTelemetry); }}\n" +
            "    }}\n" +
            "  }}\n" +
            "  const _initMagic = " + JSONObject.quote(bridgeInitMagic) + ";\n" +
            "  function onInitPort(ev) {{\n" +
            "    const okOrigin = !ev.origin || ev.origin === 'null' || ev.origin === " + JSONObject.quote(ORIGIN_URI_STR) + ";\n" +
            "    if (!okOrigin || ev.source !== null || ev.data !== _initMagic || !ev.ports || !ev.ports[0]) return;\n" +
            "    ev.stopImmediatePropagation();\n" +
            "    window.removeEventListener('message', onInitPort, true);\n" +
            "    port = ev.ports[0];\n" +
            "    port.onmessage = onPortMessage;\n" +
            "    if (port.start) port.start();\n" +
            "    while (outbox.length > 0) port.postMessage(outbox.shift());\n" +
            "    port.postMessage(JSON.stringify({{ type: 'telemetry', reqId: -1 }}));\n" +
            "  }}\n" +
            "  window.addEventListener('message', onInitPort, true);\n" +
            "  const ipcRenderer = Object.freeze({{\n" +
            "    invoke: (channel, ...args) => new Promise((resolve, reject) => {{\n" +
            "      const id = nextReq++;\n" +
            "      pending.set(id, {{ resolve, reject, started: inspectorEnabled ? performance.now() : 0 }});\n" +
            "      sendOverPort({{ type: 'invoke', reqId: id, channel: String(channel), args: JSON.stringify(args) }});\n" +
            "    }}),\n" +
            "    send: (channel, ...args) => sendOverPort({{ type: 'send', channel: String(channel), args: JSON.stringify(args) }}),\n" +
            "    on: (channel, fn) => {{\n" +
            "      const ch = String(channel);\n" +
            "      if (!listeners.has(ch)) listeners.set(ch, []);\n" +
            "      listeners.get(ch).push(fn);\n" +
            "    }},\n" +
            "    once: (channel, fn) => {{\n" +
            "      const wrap = (e, ...a) => {{ ipcRenderer.removeListener(channel, wrap); fn(e, ...a); }};\n" +
            "      ipcRenderer.on(channel, wrap);\n" +
            "    }},\n" +
            "    removeListener: (channel, fn) => {{\n" +
            "      const list = listeners.get(String(channel));\n" +
            "      if (!list) return;\n" +
            "      const i = list.indexOf(fn);\n" +
            "      if (i >= 0) list.splice(i, 1);\n" +
            "    }},\n" +
            "  }});\n" +
            "  const contextBridge = Object.freeze({{\n" +
            "    exposeInMainWorld: (key, api) => {{\n" +
            "      const frozen = (api && typeof api === 'object') ? Object.freeze(api) : api;\n" +
            "      Object.defineProperty(window, String(key), {{ value: frozen, writable: false, configurable: false, enumerable: true }});\n" +
            "    }}\n" +
            "  }});\n" +
            "  const webUtils = Object.freeze({{ getPathForFile: (f) => (f && f.name) || '' }});\n" +
            "  const electronShim = Object.freeze({{ ipcRenderer, contextBridge, webUtils }});\n" +
            "  Object.defineProperty(window, '__electron2apk', {{\n" +
            "    value: Object.freeze({{\n" +
            "      transport: 'WebMessageChannel',\n" +
            "      hasJavascriptInterface: () => ('__e2aNative' in window),\n" +
            "      getTelemetry: () => lastTelemetry,\n" +
            "      getTelemetryAsync: () => new Promise((resolve) => {{\n" +
            "        const id = nextReq++;\n" +
            "        telemetryPending.set(id, resolve);\n" +
            "        sendOverPort({{ type: 'telemetry', reqId: id }});\n" +
            "      }}),\n" +
            "    }}),\n" +
            "    writable: false,\n" +
            "    configurable: false,\n" +
            "    enumerable: true,\n" +
            "  }});\n" +
            "  const requireShim = (id) => {{\n" +
            "    if (id === 'electron') return electronShim;\n" +
            "    throw new Error('Unsupported preload require: ' + id);\n" +
            "  }};\n" +
            "  if (!window.process) window.process = {{ argv: [], type: 'renderer', platform: 'android', arch: 'arm64', versions: {{ electron: '33.0.0-e2a', node: '22.0.0-boa', chrome: 'Android-WebView', rust: '1.99' }} }};\n" +
            mobileHook +
            "  (function(require) {{\n" +
            userPreload + "\n" +
            "  }})(requireShim);\n" +
            "}})();\n";
        return prelude;
    }}

    private void drainRendererEventsToWebView() {{
        final WebMessagePort port = activeJsPort;
        if (port == null) return;
        try {{
            String eventsJson = RustBridge.nativeDrainRendererEvents();
            JSONArray arr = new JSONArray(eventsJson);
            if (arr.length() == 0) return;
            for (int i = 0; i < arr.length(); i++) {{
                JSONObject ev = arr.getJSONObject(i);
                String ch = ev.optString("channel", "");
                String argsStr = ev.opt("args") != null ? ev.get("args").toString() : "[]";
                if ("__e2a:touch-menu".equals(ch) && hasTouchMenu()) {{
                    postPacket(port, new JSONObject().put("type", "touchMenu").put("args", new JSONArray(argsStr)));
                    continue;
                }}
                if ("__e2a:openExternal".equals(ch)) {{
                    JSONArray a = new JSONArray(argsStr);
                    Uri uri = Uri.parse(a.optString(0, ""));
                    if (isExternalWebLink(uri)) {{
                        mainHandler.post(() -> {{
                            if (!isResumed || port != activeJsPort) return;
                            new AlertDialog.Builder(MainActivity.this)
                                    .setMessage("Open " + uri.getHost() + " in your browser?")
                                    .setNegativeButton(android.R.string.cancel, null)
                                    .setPositiveButton("Open", (dialog, which) -> openExternalLink(uri))
                                    .show();
                        }});
                    }}
                    continue;
                }}
                if (!isAllowedAppChannel("receive", ch)) continue;
                recordEvent("emit", "mainToRenderer", ch, argsStr);
                JSONObject pkt = new JSONObject();
                pkt.put("type", "ipcEvent");
                pkt.put("channel", ch);
                pkt.put("args", argsStr);
                final String payload = pkt.toString();
                mainHandler.post(() -> {{
                    if (port != activeJsPort) return;
                    try {{
                        port.postMessage(new WebMessage(payload));
                    }} catch (Exception ignored) {{}}
                }});
            }}
        }} catch (Exception e) {{
            Log.w(TAG, "drainRendererEvents error", e);
        }}
    }}
}}
"##,
        app_name = java_str(app_name),
        pkg_name = java_str(pkg_name),
        app_version = java_str(app_version),
        main_script = java_str(main_script),
        entry_html = java_str(entry_html),
        preload_script = java_str(preload_literal),
        bg_color = java_str(bg_color),
        build_stamp = java_str(build_stamp),
        allowed_caps_json = java_str(allowed_caps_json),
        mobile_flag = mobile_flag,
    )
}

/// Generate a crisp 192x192 RGBA PNG icon with zero external image dependencies.
pub fn generate_default_icon_png() -> Vec<u8> {
    let w = 192u32;
    let h = 192u32;
    let mut raw = Vec::with_capacity((h as usize) * (1 + (w as usize) * 4));

    for y in 0..h {
        raw.push(0);
        for x in 0..w {
            let fx = x as f32 - 96.0;
            let fy = y as f32 - 96.0;
            let corner_x = (fx.abs() - 62.0).max(0.0);
            let corner_y = (fy.abs() - 62.0).max(0.0);
            let dist = (corner_x * corner_x + corner_y * corner_y).sqrt();

            if dist > 26.0 {
                raw.extend_from_slice(&[0, 0, 0, 0]);
                continue;
            }

            let r_center = (fx * fx + fy * fy).sqrt();
            let mut r = 13u8;
            let mut g = 18u8;
            let mut b = 28u8;

            if dist > 21.5 {
                r = 16;
                g = 185;
                b = 129;
            } else {
                if (r_center - 44.0).abs() < 4.5 {
                    r = 34;
                    g = 211;
                    b = 238;
                }
                if r_center < 22.0 {
                    r = 16;
                    g = 185;
                    b = 129;
                }
                if r_center < 11.0 {
                    r = 236;
                    g = 253;
                    b = 245;
                }
            }
            raw.extend_from_slice(&[r, g, b, 255]);
        }
    }

    encode_rgba_png(w, h, &raw)
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in data {
        s1 = (s1 + u32::from(b)) % 65521;
        s2 = (s2 + s1) % 65521;
    }
    (s2 << 16) | s1
}

fn push_chunk(out: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(payload);
    let mut crc_buf = Vec::with_capacity(4 + payload.len());
    crc_buf.extend_from_slice(tag);
    crc_buf.extend_from_slice(payload);
    out.extend_from_slice(&crc32(&crc_buf).to_be_bytes());
}

fn encode_rgba_png(w: u32, h: u32, scanlines: &[u8]) -> Vec<u8> {
    let mut png = Vec::new();
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    push_chunk(&mut png, b"IHDR", &ihdr);

    let mut zlib = Vec::with_capacity(scanlines.len() + 64);
    zlib.extend_from_slice(&[0x78, 0x01]);
    let chunks: Vec<&[u8]> = scanlines.chunks(65535).collect();
    for (i, ch) in chunks.iter().enumerate() {
        let is_last = if i + 1 == chunks.len() { 1u8 } else { 0u8 };
        let len = ch.len() as u16;
        let nlen = !len;
        zlib.push(is_last);
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&nlen.to_le_bytes());
        zlib.extend_from_slice(ch);
    }
    zlib.extend_from_slice(&adler32(scanlines).to_be_bytes());
    push_chunk(&mut png, b"IDAT", &zlib);
    push_chunk(&mut png, b"IEND", &[]);
    png
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_regression_zero_javascript_interface_and_strict_csp() {
        let java = main_activity_java(
            "TestApp",
            "test-app",
            "1.0.0",
            "main.js",
            "index.html",
            Some("preload.js"),
            "#0b0e14",
            "stamp-1",
            "[]",
            true,
        );

        assert!(
            !java.contains("addJavascriptInterface"),
            "WebView must not expose addJavascriptInterface"
        );
        assert!(
            !java.contains("@JavascriptInterface"),
            "MainActivity must not define @JavascriptInterface methods"
        );
        assert!(java.contains("createWebMessageChannel()"));
        assert!(java.contains("postWebMessage"));
        assert!(java.contains("setAllowFileAccess(false)"));
        assert!(java.contains("setAllowContentAccess(false)"));
        assert!(java.contains("Content-Security-Policy"));
        assert!(java.contains("form-action 'none'"));
        assert!(java.contains("object-src 'none'"));
        assert!(java.contains("!request.isForMainFrame()"));
        assert!(java.contains("ev.source !== null"));
        assert!(java.contains("bridgeInitMagic"));

        let adapters = native_adapters_java();
        assert!(adapters.contains("keytarSecurityLevel"));
        assert!(adapters.contains("getSecurityLevel"));
        assert!(adapters.contains("showOpenDialog"));
        assert!(adapters.contains("showSaveDialog"));
        assert!(adapters.contains("public static String syncPathToSafIfMapped(String localPath)"));
        assert!(!adapters.contains("public static void syncPathToSafIfMapped"));
        assert!(!adapters.contains("\"rwt\", \"wt\", \"w\""));
        assert!(adapters.contains("new String[]{\"rwt\", \"wt\"}"));
    }

    // -----------------------------------------------------------------------------------
    // Renderer half of the WebMessageChannel bridge, executed for real.
    //
    // The preload JS is assembled inside MainActivity.java at runtime. These tests extract
    // the exact `prelude` string expression from the generated Java, evaluate its literal
    // concatenation, and run it under Node with a real `MessageChannel`. The Java half
    // (onMessage routing, isAllowedAppChannel) and the Rust worker are not exercised here;
    // they need a device (see the device_smoke test) or the host session tests.
    // -----------------------------------------------------------------------------------

    const TEST_MAGIC: &str = "__e2a_port_init__:test-secret";

    fn parse_java_string(chars: &[char], i: &mut usize) -> String {
        assert_eq!(chars[*i], '"');
        *i += 1;
        let mut out = String::new();
        while chars[*i] != '"' {
            if chars[*i] == '\\' {
                *i += 1;
                match chars[*i] {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    '"' => out.push('"'),
                    '\'' => out.push('\''),
                    '\\' => out.push('\\'),
                    'u' => {
                        let hex: String = chars[*i + 1..*i + 5].iter().collect();
                        out.push(char::from_u32(u32::from_str_radix(&hex, 16).unwrap()).unwrap());
                        *i += 4;
                    }
                    other => panic!("unsupported Java escape \\{other}"),
                }
            } else {
                out.push(chars[*i]);
            }
            *i += 1;
        }
        *i += 1;
        out
    }

    /// Evaluate the Java `prelude` concatenation with the given values for its non-literal parts.
    fn extract_preload(java: &str, inspector: bool, user_preload: &str) -> String {
        let start = java.find("String prelude =").expect("prelude declaration") + "String prelude =".len();
        let end = start + java[start..].find("return prelude;").expect("prelude return");
        let expr = &java[start..end];
        let expr = &expr[..expr.rfind(';').expect("prelude terminator")];
        let chars: Vec<char> = expr.chars().collect();
        let mut i = 0;
        let mut out = String::new();
        while i < chars.len() {
            let c = chars[i];
            if c.is_whitespace() || c == '+' {
                i += 1;
            } else if c == '"' {
                out.push_str(&parse_java_string(&chars, &mut i));
            } else {
                let mut depth = 0i32;
                let begin = i;
                while i < chars.len() && !(depth == 0 && (chars[i] == '+' || chars[i].is_whitespace())) {
                    if chars[i] == '(' { depth += 1; }
                    if chars[i] == ')' { depth -= 1; }
                    i += 1;
                }
                let ident: String = chars[begin..i].iter().collect();
                let value = match ident.as_str() {
                    "inspectorEnabled" => inspector.to_string(),
                    "touchHook" => "  const touchOverlay = null;\n".to_string(),
                    "mobileHook" => String::new(),
                    "userPreload" => user_preload.to_string(),
                    "JSONObject.quote(bridgeInitMagic)" => serde_json::to_string(TEST_MAGIC).unwrap(),
                    "JSONObject.quote(ORIGIN_URI_STR)" => "\"https://appassets.electron2apk.local\"".to_string(),
                    other => panic!("prelude references an unmodelled Java expression `{other}`; update this test"),
                };
                out.push_str(&value);
            }
        }
        out
    }

    /// Node harness: a minimal `window` whose `message` listeners receive synthetic init events,
    /// and a real MessageChannel whose port1 plays the Java side.
    const NODE_HARNESS: &str = r#"
const fs = require('fs');
const [preloadPath, planPath] = process.argv.slice(2);
const plan = JSON.parse(fs.readFileSync(planPath, 'utf8'));
const listeners = [];
const window = {
  addEventListener: (t, fn) => { if (t === 'message') listeners.push(fn); },
  removeEventListener: (t, fn) => { const i = listeners.indexOf(fn); if (i >= 0) listeners.splice(i, 1); },
};
globalThis.window = window;
const preloadSrc = fs.readFileSync(preloadPath, 'utf8');
new Function('window', 'performance', preloadSrc)(window, performance);
const ipc = window.__test_ipc;
const { port1: javaSide, port2: rendererSide } = new MessageChannel();
const wire = [];
const out = { handshakes: [], wire, results: [], strayRepliesIgnored: true };
javaSide.on('message', (raw) => {
  const pkt = JSON.parse(raw);
  if (pkt.type === 'telemetry') return;
  wire.push(pkt);
  if (pkt.type !== 'invoke') return;
  const arg0 = JSON.parse(pkt.args)[0] || {};
  const resp = arg0.fail ? { ok: false, error: 'handler threw: ' + arg0.tag } : { ok: true, data: { echo: JSON.parse(pkt.args) } };
  const reply = JSON.stringify({ type: 'ipcResult', reqId: pkt.reqId, resp: JSON.stringify(resp) });
  javaSide.postMessage(reply);
  if (plan.duplicateReplies) javaSide.postMessage(reply);
  if (plan.strayReply) javaSide.postMessage(JSON.stringify({ type: 'ipcResult', reqId: 999999, resp: '{"ok":true,"data":1}' }));
});
function dispatch(ev) {
  for (const fn of [...listeners]) fn(Object.assign({ stopImmediatePropagation() {} }, ev));
}
(async () => {
  // Hostile or malformed init attempts must never bind the bridge.
  for (const h of plan.hostile) {
    const { port1, port2 } = new MessageChannel();
    let leaked = false;
    port1.on('message', () => { leaked = true; });
    dispatch({ origin: h.origin, source: h.source ? {} : null, data: h.magic ? plan.magic : 'wrong-secret', ports: h.port ? [port2] : [] });
    ipc.send('probe:hostile', h.origin);
    await new Promise((r) => setTimeout(r, 5));
    out.handshakes.push({ ...h, bound: leaked });
    port1.close();
  }
  // A bound hostile port swallows later traffic; report now instead of waiting on the watchdog.
  if (out.handshakes.some((h) => h.bound)) { process.stdout.write(JSON.stringify(out)); process.exit(0); }
  // Calls issued before the genuine handshake are queued, then flushed in order.
  const promises = [];
  for (const op of plan.ops) {
    if (op.kind === 'send') { ipc.send(op.channel, op.payload); promises.push(null); }
    else promises.push(ipc.invoke(op.channel, op.payload).then((d) => ({ ok: true, d }), (e) => ({ ok: false, isError: e instanceof Error, message: e.message })));
  }
  dispatch({ origin: 'https://appassets.electron2apk.local', source: null, data: plan.magic, ports: [rendererSide] });
  for (const p of promises) out.results.push(p ? await p : null);
  await new Promise((r) => setTimeout(r, 20));
  javaSide.close();
  process.stdout.write(JSON.stringify(out));
  process.exit(0);
})();
// A bridge regression can leave ports open; report what was observed instead of hanging.
setTimeout(() => { out.timedOut = true; process.stdout.write(JSON.stringify(out)); process.exit(0); }, 8000);
"#;

    fn node_available() -> bool {
        std::process::Command::new("node").arg("--version").output().is_ok_and(|o| o.status.success())
    }

    fn run_preload_plan(plan: &serde_json::Value) -> serde_json::Value {
        let java = main_activity_java("T", "t", "1.0.0", "main.js", "index.html", Some("preload.js"), "#000000", "s", "[]", false);
        // The user preload exposes the shimmed ipcRenderer to the harness.
        let preload = extract_preload(&java, false, "window.__test_ipc = require('electron').ipcRenderer;");
        let dir = tempfile::tempdir().unwrap();
        let (pre, pl, harness) = (dir.path().join("preload.js"), dir.path().join("plan.json"), dir.path().join("h.cjs"));
        std::fs::write(&pre, preload).unwrap();
        std::fs::write(&pl, plan.to_string()).unwrap();
        std::fs::write(&harness, NODE_HARNESS).unwrap();
        let out = std::process::Command::new("node").arg(&harness).arg(&pre).arg(&pl).output().unwrap();
        assert!(out.status.success(), "node harness failed: {}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_slice(&out.stdout).unwrap()
    }

    #[test]
    fn preload_extraction_matches_generated_java() {
        let java = main_activity_java("T", "t", "1.0.0", "main.js", "index.html", Some("preload.js"), "#000000", "s", "[]", false);
        let js = extract_preload(&java, true, "/*user*/");
        assert!(js.contains("ev.source !== null"));
        assert!(js.contains(&serde_json::to_string(TEST_MAGIC).unwrap()));
        assert!(js.contains("const inspectorEnabled = true;"));
        assert!(js.contains("/*user*/"));
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(12))]

        /// bridge-ipc: request IDs, exactly-once settlement, mixed send/invoke wire order,
        /// thrown-error shape, payload round trip, and handshake denial, all on the real preload.
        #[test]
        fn pbt_webmessage_preload_bridge(
            ops in proptest::collection::vec((proptest::prelude::any::<bool>(), proptest::prelude::any::<bool>(), "[a-z]{1,6}", -1000i64..1000), 1..8),
            duplicate_replies in proptest::prelude::any::<bool>(),
            stray_reply in proptest::prelude::any::<bool>(),
        ) {
            if !node_available() {
                eprintln!("skipping pbt_webmessage_preload_bridge: Node.js not found");
                return Ok(());
            }
            let ops_json: Vec<serde_json::Value> = ops.iter().enumerate().map(|(i, (is_send, fail, tag, n))| serde_json::json!({
                "kind": if *is_send { "send" } else { "invoke" },
                "fail": fail,
                "tag": format!("{tag}{i}"),
                "channel": format!("app:{tag}"),
                "payload": { "n": n, "s": tag, "nested": [i, null, true], "fail": fail, "tag": format!("{tag}{i}") },
            })).collect();
            let hostile = serde_json::json!([
                { "origin": "https://evil.example", "source": false, "magic": true, "port": true },
                { "origin": "https://appassets.electron2apk.local", "source": true, "magic": true, "port": true },
                { "origin": "https://appassets.electron2apk.local", "source": false, "magic": false, "port": true },
                { "origin": "https://appassets.electron2apk.local", "source": false, "magic": true, "port": false },
            ]);
            let plan = serde_json::json!({
                "magic": TEST_MAGIC, "ops": ops_json,
                "duplicateReplies": duplicate_replies, "strayReply": stray_reply, "hostile": hostile,
            });
            let out = run_preload_plan(&plan);

            for h in out["handshakes"].as_array().unwrap() {
                proptest::prop_assert_eq!(&h["bound"], &serde_json::json!(false), "hostile init bound the bridge: {}", h);
            }
            // A watchdog exit means some call never settled; that is a failure, not a partial pass.
            proptest::prop_assert!(out["timedOut"].is_null(), "harness timed out: {}", out);
            proptest::prop_assert_eq!(out["results"].as_array().unwrap().len(), ops.len());
            // Wire order equals call order (sends and invokes interleaved), and nothing else leaks.
            let wire = out["wire"].as_array().unwrap();
            let app_wire: Vec<&serde_json::Value> = wire.iter().filter(|p| p["channel"].as_str().is_some_and(|c| c.starts_with("app:"))).collect();
            proptest::prop_assert_eq!(app_wire.len(), ops.len());
            let mut expected_req = 1u64;
            for ((is_send, _, tag, _), pkt) in ops.iter().zip(&app_wire) {
                proptest::prop_assert_eq!(pkt["type"].as_str(), Some(if *is_send { "send" } else { "invoke" }));
                proptest::prop_assert_eq!(pkt["channel"].as_str().unwrap(), format!("app:{tag}"));
                if !*is_send {
                    proptest::prop_assert_eq!(pkt["reqId"].as_u64(), Some(expected_req));
                    expected_req += 1;
                }
            }
            // The hostile-phase probes were queued, then flushed ahead of the app traffic.
            proptest::prop_assert_eq!(wire.iter().filter(|p| p["channel"] == "probe:hostile").count(), 4);
            // Each invoke settles exactly once with the right shape; duplicate/stray replies are ignored.
            let results = out["results"].as_array().unwrap();
            for ((i, (is_send, fail, tag, n)), r) in ops.iter().enumerate().zip(results) {
                if *is_send {
                    proptest::prop_assert!(r.is_null());
                } else if *fail {
                    proptest::prop_assert_eq!(&r["ok"], &serde_json::json!(false));
                    proptest::prop_assert_eq!(&r["isError"], &serde_json::json!(true));
                    proptest::prop_assert_eq!(r["message"].as_str().unwrap(), format!("handler threw: {tag}{i}"));
                } else {
                    proptest::prop_assert_eq!(&r["d"]["echo"][0]["n"], &serde_json::json!(n));
                    proptest::prop_assert_eq!(&r["d"]["echo"][0]["nested"], &serde_json::json!([i, null, true]));
                }
            }
        }
    }
}
