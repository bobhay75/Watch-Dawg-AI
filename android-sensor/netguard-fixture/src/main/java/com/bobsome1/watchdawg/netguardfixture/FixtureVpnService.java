package com.bobsome1.watchdawg.netguardfixture;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.IOException;

public final class FixtureVpnService extends VpnService {
    static final String IPV4_DESTINATION = "198.51.100.7";
    static final String IPV6_DESTINATION = "2001:db8::7";
    static final String ACTION_STOP = "com.bobsome1.watchdawg.netguardfixture.STOP";
    private static final String CHANNEL = "netguard-fixture";
    static volatile ParcelFileDescriptor tunnel;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            closeFixture();
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
            return START_NOT_STICKY;
        }
        NotificationManager notifications = getSystemService(NotificationManager.class);
        notifications.createNotificationChannel(new NotificationChannel(
                CHANNEL, "NetGuard fixture", NotificationManager.IMPORTANCE_LOW));
        startForeground(1, new Notification.Builder(this, CHANNEL)
                .setContentTitle("NetGuard test VPN")
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .build());
        try {
            establishFixture();
            if (tunnel == null) stopSelf();
        } catch (RuntimeException | android.content.pm.PackageManager.NameNotFoundException error) {
            Log.e("FixtureVpnService", "Could not establish test VPN", error);
            stopSelf();
        }
        return START_NOT_STICKY;
    }

    private synchronized void establishFixture() throws android.content.pm.PackageManager.NameNotFoundException {
        if (tunnel == null) {
            tunnel = new Builder()
                    .setSession("NetGuard fixture")
                    .setMtu(1500)
                    .addAddress("198.18.0.1", 32)
                    .addAddress("fd00::1", 128)
                    .addAllowedApplication(getPackageName())
                    .addRoute(IPV4_DESTINATION, 32)
                    .addRoute(IPV6_DESTINATION, 128)
                    .establish();
        }
    }

    @Override
    public void onRevoke() {
        closeFixture();
        stopSelf();
    }

    @Override
    public void onDestroy() {
        closeFixture();
        stopForeground(STOP_FOREGROUND_REMOVE);
        super.onDestroy();
    }

    private synchronized void closeFixture() {
        ParcelFileDescriptor current = tunnel;
        tunnel = null;
        if (current != null) {
            try {
                current.close();
            } catch (IOException error) {
                Log.w("FixtureVpnService", "Could not close fixture descriptor", error);
            }
        }
    }
}
