package com.crisisfire.local;

import android.app.Activity;
import android.content.Context;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Toast;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;

/**
 * Cloud-direct replacement for LocalBootstrap.
 * Preserves all public JNI signatures expected by Unity IL2CPP while
 * skipping the stripped embedded Python runtime and marking startup ready immediately.
 */
public final class LocalBootstrap {
    private static final String TAG = "CFLocal";
    public static final String CLOUD_HOST = "__SERVER_IP__";
    public static final int TARGET_FPS = __TARGET_FPS__;

    private static Context appCtx = null;
    private static volatile String startupFailure = "";
    private static volatile int startupState = 2;

    public LocalBootstrap() {
    }

    public static synchronized void start(Context ctx) {
        if (ctx != null) {
            appCtx = ctx.getApplicationContext();
        }
        startupFailure = "";
        startupState = 2;
        Log.i(TAG, "Cloud mode ready: host=" + CLOUD_HOST + " targetFps=" + TARGET_FPS);
    }

    public static int getStartupState() {
        return startupState;
    }

    public static String getStartupFailure() {
        return startupFailure;
    }

    public static void immersive(final Activity activity) {
        if (activity == null) {
            return;
        }
        try {
            activity.runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    try {
                        Window window = activity.getWindow();
                        if (window == null) {
                            return;
                        }
                        window.addFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN);
                        WindowManager.LayoutParams lp = window.getAttributes();
                        if (lp != null) {
                            lp.preferredRefreshRate = (float) TARGET_FPS;
                            if (Build.VERSION.SDK_INT >= 28) {
                                lp.layoutInDisplayCutoutMode =
                                        WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;
                            }
                            window.setAttributes(lp);
                        }
                        final View decorView = window.getDecorView();
                        if (decorView != null) {
                            final int flags = 0x1706;
                            decorView.setSystemUiVisibility(flags);
                            decorView.setOnSystemUiVisibilityChangeListener(
                                    new View.OnSystemUiVisibilityChangeListener() {
                                        @Override
                                        public void onSystemUiVisibilityChange(int visibility) {
                                            if ((visibility & 6) != 6 && decorView.hasWindowFocus()) {
                                                decorView.postDelayed(new Runnable() {
                                                    @Override
                                                    public void run() {
                                                        try {
                                                            decorView.setSystemUiVisibility(flags);
                                                        } catch (Throwable ignored) {
                                                        }
                                                    }
                                                }, 300L);
                                            }
                                        }
                                    });
                        }
                        Log.i(TAG, "Immersive applied on UI thread");
                    } catch (Throwable t) {
                        Log.w(TAG, "Immersive setup skipped: " + t);
                    }
                }
            });
        } catch (Throwable t) {
            Log.w(TAG, "Failed to post immersive runnable: " + t);
        }
    }

    public static byte[] readBundleAsset(String name) throws IOException {
        Context ctx = appCtx;
        if (ctx == null) {
            throw new IOException("Application context not initialized");
        }
        InputStream in = ctx.getAssets().open(name);
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[32768];
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        } finally {
            in.close();
        }
    }

    public static void setBotDifficulty(int level) throws IOException {
        if (level < 0 || level > 2) {
            throw new IllegalArgumentException("Expected difficulty 0..2");
        }
        Context ctx = appCtx;
        if (ctx == null) {
            throw new IOException("Application context not initialized");
        }
        File dir = new File(ctx.getFilesDir(), "cf_state");
        if (!dir.isDirectory() && !dir.mkdirs()) {
            throw new IOException("Cannot create state directory");
        }
        File tmp = File.createTempFile("bot-level", ".tmp", dir);
        try {
            FileOutputStream fos = new FileOutputStream(tmp);
            try {
                fos.write(48 + level);
            } finally {
                fos.close();
            }
            File dst = new File(dir, "bot-skill.txt");
            if (!tmp.renameTo(dst)) {
                throw new IOException("Cannot save bot difficulty");
            }
        } finally {
            if (tmp.exists()) {
                tmp.delete();
            }
        }
    }

    private static void showToast(Context ctx, String msg) {
        if (ctx != null) {
            new Handler(Looper.getMainLooper()).post(new ToastPoster(ctx, msg));
        }
    }

    private static void showToastNow(Context ctx, String msg) {
        if (ctx != null) {
            Toast.makeText(ctx, msg, Toast.LENGTH_LONG).show();
        }
    }
}
