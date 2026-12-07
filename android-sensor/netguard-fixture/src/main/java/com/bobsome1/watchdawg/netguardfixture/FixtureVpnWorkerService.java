package com.bobsome1.watchdawg.netguardfixture;

import android.app.Application;
import android.content.Intent;
import android.os.Build;
import android.os.Process;

/** Separate process so instrumentation can observe Android after the VPN worker dies. */
public final class FixtureVpnWorkerService extends FixtureVpnService {
    static final String ACTION_KILL_WORKER = "com.bobsome1.watchdawg.netguardfixture.KILL_WORKER";

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if ((!"ranchu".equals(Build.HARDWARE) && !"goldfish".equals(Build.HARDWARE))
                || !Application.getProcessName().equals(getPackageName() + ":vpn_lifecycle_fixture")) {
            stopSelf(startId);
            return START_NOT_STICKY;
        }
        if (intent != null && ACTION_KILL_WORKER.equals(intent.getAction())) {
            if (tunnel != null) Process.killProcess(Process.myPid());
            stopSelf(startId);
            return START_NOT_STICKY;
        }
        return super.onStartCommand(intent, flags, startId);
    }
}
