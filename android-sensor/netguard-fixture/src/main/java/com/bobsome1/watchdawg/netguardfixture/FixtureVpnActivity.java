package com.bobsome1.watchdawg.netguardfixture;

import android.app.Activity;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;

@SuppressWarnings("deprecation")
public final class FixtureVpnActivity extends Activity {
    private static final int REQUEST_VPN = 1;
    volatile Integer lastConsentResult;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        Button start = new Button(this);
        start.setText("Request fixture VPN");
        start.setOnClickListener(view -> requestVpn());
        content.addView(start);
        Button stop = new Button(this);
        stop.setText("Stop fixture VPN");
        stop.setOnClickListener(view -> stopVpn());
        content.addView(stop);
        setContentView(content);
    }

    private void requestVpn() {
        if (!"ranchu".equals(Build.HARDWARE) && !"goldfish".equals(Build.HARDWARE)) {
            return;
        }
        ConnectivityManager manager = getSystemService(ConnectivityManager.class);
        for (Network network : manager.getAllNetworks()) {
            NetworkCapabilities capabilities = manager.getNetworkCapabilities(network);
            if (capabilities != null && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                return;
            }
        }
        lastConsentResult = null;
        Intent consent = VpnService.prepare(this);
        if (consent == null) {
            startForegroundService(serviceIntent());
        } else {
            startActivityForResult(consent, REQUEST_VPN);
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQUEST_VPN) {
            lastConsentResult = resultCode;
            if (resultCode == RESULT_OK) startForegroundService(serviceIntent());
        }
    }

    @Override
    protected void onDestroy() {
        stopVpn();
        super.onDestroy();
    }

    void stopVpn() {
        if (FixtureVpnService.tunnel != null) {
            startService(serviceIntent().setAction(FixtureVpnService.ACTION_STOP));
        } else {
            stopService(serviceIntent());
        }
    }

    private Intent serviceIntent() {
        return new Intent(this, FixtureVpnService.class);
    }
}
