package com.bobsome1.watchdawg.netguardfixture;

import android.app.Activity;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/** UI for the separately installed peer package on the disposable emulator. */
@SuppressWarnings("deprecation")
public final class ConflictVpnActivity extends Activity {
    private static final int VPN_CONSENT = 1;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private TextView status;
    private final Runnable refresh = new Runnable() {
        @Override public void run() {
            ConnectivityManager manager = getSystemService(ConnectivityManager.class);
            Network active = manager.getActiveNetwork();
            NetworkCapabilities caps = active == null ? null : manager.getNetworkCapabilities(active);
            boolean activeVpn = caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
            boolean tunnelOpen = FixtureVpnService.tunnel != null;
            if (activeVpn && tunnelOpen) status.setText("Peer VPN active");
            else if (!activeVpn && !tunnelOpen) status.setText("Peer VPN stopped");
            else status.setText("Peer VPN changing");
            handler.postDelayed(this, 100);
        }
    };

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (!"ranchu".equals(Build.HARDWARE) && !"goldfish".equals(Build.HARDWARE)) {
            finish();
            return;
        }
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        status = new TextView(this);
        content.addView(status);
        Button request = new Button(this);
        request.setText("Request peer VPN");
        request.setOnClickListener(view -> {
            Intent consent = VpnService.prepare(this);
            if (consent == null) startForegroundService(service());
            else startActivityForResult(consent, VPN_CONSENT);
        });
        content.addView(request);
        Button stop = new Button(this);
        stop.setText("Stop peer VPN");
        stop.setOnClickListener(view -> stopPeer());
        content.addView(stop);
        setContentView(content);
        handler.post(refresh);
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == VPN_CONSENT && resultCode == RESULT_OK) startForegroundService(service());
    }

    @Override protected void onDestroy() {
        handler.removeCallbacks(refresh);
        if (status != null) stopPeer();
        super.onDestroy();
    }

    private Intent service() {
        return new Intent(this, FixtureVpnService.class);
    }

    private void stopPeer() {
        if (FixtureVpnService.tunnel != null) startService(service().setAction(FixtureVpnService.ACTION_STOP));
    }
}
