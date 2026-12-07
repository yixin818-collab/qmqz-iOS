package com.crisisfire.local;

import android.content.Context;
import android.widget.Toast;

public final class ToastPoster implements Runnable {
    private final Context ctx;
    private final String msg;

    public ToastPoster(Context ctx, String msg) {
        this.ctx = ctx;
        this.msg = msg;
    }

    @Override
    public void run() {
        Toast.makeText(this.ctx, this.msg, Toast.LENGTH_LONG).show();
    }
}
