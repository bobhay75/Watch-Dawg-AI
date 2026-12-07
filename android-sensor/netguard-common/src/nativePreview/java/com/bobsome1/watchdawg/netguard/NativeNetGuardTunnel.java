package com.bobsome1.watchdawg.netguard;

import android.os.ParcelFileDescriptor;

import hev.htproxy.TProxyService;

import java.io.File;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/** Owns the native worker, its borrowed descriptor, and its private configuration file. */
public final class NativeNetGuardTunnel implements AutoCloseable {
    // The JNI library owns one process-wide worker. Keep ownership until its descriptor is released.
    private static NativeNetGuardTunnel active;
    private final File config;
    private final ParcelFileDescriptor descriptor;

    private NativeNetGuardTunnel(File config, ParcelFileDescriptor descriptor) {
        this.config = config;
        this.descriptor = descriptor;
    }

    public static synchronized NativeNetGuardTunnel start(
            File cache, FileDescriptor packets, int proxyPort, byte[] password) throws IOException {
        if (active != null) throw new IOException("The previous native TCP session still owns the worker");
        if (proxyPort < 1 || proxyPort > 65535 || password.length != 32) {
            throw new IllegalArgumentException("Invalid native TCP proxy configuration");
        }
        for (byte value : password) {
            if (!(value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z'
                    || value >= '0' && value <= '9' || value == '_' || value == '-')) {
                throw new IllegalArgumentException("Invalid native TCP proxy credential");
            }
        }
        File config = File.createTempFile("netguard-tcp-", ".yml", cache);
        try {
            writeConfig(config, proxyPort, password);
            ParcelFileDescriptor descriptor = ParcelFileDescriptor.dup(packets);
            try {
                if (!TProxyService.TProxyStartService(config.getAbsolutePath(), descriptor.getFd())) {
                    throw new IOException("Native TCP worker could not start");
                }
                active = new NativeNetGuardTunnel(config, descriptor);
                return active;
            } catch (IOException | RuntimeException | LinkageError failure) {
                try {
                    descriptor.close();
                } catch (IOException closing) {
                    failure.addSuppressed(closing);
                }
                throw failure;
            }
        } catch (IOException | RuntimeException | LinkageError failure) {
            try {
                Files.deleteIfExists(config.toPath());
            } catch (IOException cleanup) {
                failure.addSuppressed(cleanup);
            }
            throw failure;
        }
    }

    private static void writeConfig(File config, int port, byte[] password) throws IOException {
        try (OutputStream output = Files.newOutputStream(config.toPath())) {
            output.write(("tunnel:\n  mtu: 1500\n  ipv4: 198.18.0.1\n  ipv6: 'fd00::1'\n"
                    + "socks5:\n  address: 127.0.0.1\n  port: " + port
                    + "\n  username: '" + AuthenticatedSocksPeer.USERNAME + "'\n  password: '")
                    .getBytes(StandardCharsets.US_ASCII));
            output.write(password);
            output.write("'\nmisc:\n  log-level: error\n  connect-timeout: 3000\n"
                    .getBytes(StandardCharsets.US_ASCII));
        }
    }

    public boolean isRunning() {
        synchronized (NativeNetGuardTunnel.class) {
            return active == this && TProxyService.TProxyIsRunning();
        }
    }

    @Override
    public void close() throws IOException {
        synchronized (NativeNetGuardTunnel.class) {
            if (active != this) return;
            try (ParcelFileDescriptor workerDescriptor = descriptor) {
                if (!TProxyService.TProxyStopService()) {
                    throw new IOException("Native TCP worker did not stop cleanly");
                }
            } finally {
                active = null;
                Files.deleteIfExists(config.toPath());
            }
        }
    }
}
