package com.bobsome1.watchdawg.netguard;

import android.os.ParcelFileDescriptor;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;

import hev.htproxy.TProxyService;

import java.io.Closeable;
import java.io.File;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/** Owns the native worker, its packet socket pair, and its private configuration file. */
public final class NativeNetGuardTunnel implements AutoCloseable {
    // The JNI library owns one process-wide worker. Keep ownership until its descriptor is released.
    private static NativeNetGuardTunnel active;
    private final File config;
    private final ParcelFileDescriptor descriptor;
    private final FileDescriptor nativeEnd;
    private final FileDescriptor packetEnd;

    private NativeNetGuardTunnel(File config, ParcelFileDescriptor descriptor,
            FileDescriptor nativeEnd, FileDescriptor packetEnd) {
        this.config = config;
        this.descriptor = descriptor;
        this.nativeEnd = nativeEnd;
        this.packetEnd = packetEnd;
    }

    public static synchronized NativeNetGuardTunnel start(File cache, int proxyPort, byte[] password)
            throws IOException {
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
        FileDescriptor nativeEnd = new FileDescriptor();
        FileDescriptor packetEnd = new FileDescriptor();
        try {
            try {
                Os.socketpair(OsConstants.AF_UNIX, OsConstants.SOCK_DGRAM | OsConstants.SOCK_NONBLOCK,
                        0, nativeEnd, packetEnd);
            } catch (ErrnoException failure) {
                throw new IOException("Could not create native TCP packet channel", failure);
            }
            writeConfig(config, proxyPort, password);
            ParcelFileDescriptor descriptor = ParcelFileDescriptor.dup(nativeEnd);
            try {
                if (!TProxyService.TProxyStartService(config.getAbsolutePath(), descriptor.getFd())) {
                    throw new IOException("Native TCP worker could not start");
                }
                active = new NativeNetGuardTunnel(config, descriptor, nativeEnd, packetEnd);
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
            try (Closeable configuration = () -> Files.deleteIfExists(config.toPath());
                    Closeable nativeSocket = () -> closeDescriptor(nativeEnd);
                    Closeable packetSocket = () -> closeDescriptor(packetEnd)) {
                throw failure;
            }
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

    /** The caller pumps complete IP packets through this nonblocking endpoint while the worker lives. */
    public FileDescriptor packetEndpoint() {
        return packetEnd;
    }

    private static void closeDescriptor(FileDescriptor descriptor) throws IOException {
        if (!descriptor.valid()) return;
        try {
            Os.close(descriptor);
        } catch (ErrnoException failure) {
            throw new IOException("Could not close native TCP packet channel", failure);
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
            try (Closeable configuration = () -> Files.deleteIfExists(config.toPath());
                    Closeable nativeSocket = () -> closeDescriptor(nativeEnd);
                    Closeable packetSocket = () -> closeDescriptor(packetEnd);
                    ParcelFileDescriptor workerDescriptor = descriptor) {
                if (!TProxyService.TProxyStopService()) {
                    throw new IOException("Native TCP worker did not stop cleanly");
                }
            } finally {
                active = null;
            }
        }
    }
}
