package com.bobsome1.watchdawg.netguardfixture;

import android.app.Activity;
import android.content.Intent;
import android.media.projection.MediaProjectionManager;
import android.os.Bundle;
import android.widget.TextView;

/** Requests Android's consent UI without creating a projection or reading any screen data. */
@SuppressWarnings("deprecation")
public final class FixtureCaptureActivity extends Activity {
    private static final int REQUEST_CAPTURE = 1;
    volatile Integer captureResult;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        TextView label = new TextView(this);
        label.setText("Managed screen-sharing consent fixture");
        setContentView(label);
    }

    void requestCaptureConsent() {
        captureResult = null;
        MediaProjectionManager manager = getSystemService(MediaProjectionManager.class);
        startActivityForResult(manager.createScreenCaptureIntent(), REQUEST_CAPTURE);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQUEST_CAPTURE) captureResult = resultCode;
    }
}
