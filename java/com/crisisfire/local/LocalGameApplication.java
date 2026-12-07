package com.crisisfire.local;

import android.app.Activity;
import android.app.Application;
import android.content.ClipData;
import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Intent;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import android.view.Display;
import android.view.Window;
import android.view.WindowManager;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.UUID;

/**
 * Application subclass and CaptureProvider preserved from original APK,
 * with Husk-safe requestFrameRate() that never throws on missing Display.Mode APIs.
 */
public final class LocalGameApplication extends Application {
    private static final String TAG = "CFLocal";
    private static final int TARGET_FPS = __TARGET_FPS__;

    public LocalGameApplication() {
    }

    @Override
    public void onCreate() {
        super.onCreate();
        LocalBootstrap.start(this);
    }

    public static int requestFrameRate(final Activity activity, int requestedCap) {
        final int target = TARGET_FPS;
        float selectedHz = (float) target;
        if (activity != null) {
            try {
                WindowManager wm = activity.getWindowManager();
                if (wm != null) {
                    Display display = wm.getDefaultDisplay();
                    if (display != null) {
                        Display.Mode current = display.getMode();
                        Display.Mode[] modes = display.getSupportedModes();
                        if (current != null && modes != null) {
                            float bestHz = current.getRefreshRate();
                            for (int i = 0; i < modes.length; i++) {
                                Display.Mode m = modes[i];
                                if (m == null) {
                                    continue;
                                }
                                if (m.getPhysicalWidth() == current.getPhysicalWidth()
                                        && m.getPhysicalHeight() == current.getPhysicalHeight()) {
                                    float hz = m.getRefreshRate();
                                    if (hz >= (float) target && (bestHz < (float) target || hz < bestHz)) {
                                        bestHz = hz;
                                    } else if (bestHz < (float) target && hz > bestHz) {
                                        bestHz = hz;
                                    }
                                }
                            }
                            if (bestHz >= (float) target) {
                                selectedHz = bestHz;
                            }
                        }
                    }
                }
            } catch (Throwable t) {
                Log.w(TAG, "Display.Mode query fallback to " + target + "fps: " + t);
            }

            final float finalHz = selectedHz;
            try {
                activity.runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        try {
                            Window window = activity.getWindow();
                            if (window == null) {
                                return;
                            }
                            WindowManager.LayoutParams lp = window.getAttributes();
                            if (lp != null && lp.preferredRefreshRate != finalHz) {
                                lp.preferredRefreshRate = finalHz;
                                window.setAttributes(lp);
                            }
                        } catch (Throwable t) {
                            Log.w(TAG, "setAttributes preferredRefreshRate skipped: " + t);
                        }
                    }
                });
            } catch (Throwable t) {
                Log.w(TAG, "runOnUiThread refreshRate skipped: " + t);
            }
        }
        return target;
    }

    public static void share(final Activity activity, String text, byte[] pngBytes) throws IOException {
        final Intent send = new Intent(Intent.ACTION_SEND);
        send.setType((pngBytes == null || pngBytes.length == 0) ? "text/plain" : "image/png");
        send.putExtra(Intent.EXTRA_TEXT, text);
        if (pngBytes != null && pngBytes.length != 0) {
            String filename = UUID.randomUUID().toString() + ".png";
            File dir = new File(activity.getCacheDir(), "shared-captures");
            if (!dir.isDirectory() && !dir.mkdir()) {
                throw new IOException("Cannot open capture cache");
            }
            File[] existing = dir.listFiles();
            if (existing != null) {
                long cutoff = System.currentTimeMillis() - 86400000L;
                for (int i = 0; i < existing.length; i++) {
                    if (existing[i].lastModified() < cutoff) {
                        existing[i].delete();
                    }
                }
            }
            File outFile = new File(dir, filename);
            FileOutputStream fos = new FileOutputStream(outFile);
            try {
                fos.write(pngBytes);
            } finally {
                fos.close();
            }
            Uri uri = new Uri.Builder()
                    .scheme("content")
                    .authority(activity.getPackageName() + ".captures")
                    .appendPath(filename)
                    .build();
            send.putExtra(Intent.EXTRA_STREAM, uri);
            send.setClipData(ClipData.newRawUri("capture", uri));
            send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        }
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                activity.startActivity(Intent.createChooser(send, "Share"));
            }
        });
    }

    public static final class CaptureProvider extends ContentProvider {
        public CaptureProvider() {
        }

        private File file(Uri uri) {
            String last = uri.getLastPathSegment();
            if (uri.getPathSegments().size() == 1
                    && last != null
                    && last.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\.png")) {
                return new File(new File(getContext().getCacheDir(), "shared-captures"), last);
            }
            throw new IllegalArgumentException("Not a capture");
        }

        @Override
        public boolean onCreate() {
            return true;
        }

        @Override
        public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
            if ("r".equals(mode)) {
                return ParcelFileDescriptor.open(file(uri), ParcelFileDescriptor.MODE_READ_ONLY);
            }
            throw new FileNotFoundException("Read only");
        }

        @Override
        public String getType(Uri uri) {
            file(uri);
            return "image/png";
        }

        @Override
        public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
            File f = file(uri);
            String[] cols = projection != null ? projection : new String[]{"_display_name", "_size"};
            MatrixCursor cursor = new MatrixCursor(cols);
            if (f.isFile()) {
                MatrixCursor.RowBuilder row = cursor.newRow();
                for (int i = 0; i < cols.length; i++) {
                    if ("_display_name".equals(cols[i])) {
                        row.add("capture.png");
                    } else if ("_size".equals(cols[i])) {
                        row.add(Long.valueOf(f.length()));
                    } else {
                        row.add(null);
                    }
                }
            }
            return cursor;
        }

        @Override
        public Uri insert(Uri uri, ContentValues values) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int delete(Uri uri, String selection, String[] selectionArgs) {
            throw new UnsupportedOperationException();
        }
    }
}
