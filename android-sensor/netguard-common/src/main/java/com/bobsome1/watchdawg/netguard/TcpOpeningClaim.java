package com.bobsome1.watchdawg.netguard;

import java.net.InetSocketAddress;

/** Binds a one-connection relay to the endpoints and initial sequence authorized by its packet gate. */
public final class TcpOpeningClaim {
    public static final class Opening {
        public final InetSocketAddress client;
        public final InetSocketAddress peer;
        private final int sequence;

        private Opening(InetSocketAddress client, InetSocketAddress peer, int sequence) {
            this.client = client;
            this.peer = peer;
            this.sequence = sequence;
        }
    }

    private Opening opening;
    private boolean claimed;

    /** Called only after the packet gate verifies ownership and policy. */
    public synchronized boolean acceptsPacket(InetSocketAddress client, InetSocketAddress peer,
            boolean openingSyn, int sequence) {
        if (opening == null) {
            if (!openingSyn || client.isUnresolved() || peer.isUnresolved()
                    || client.getPort() == 0 || peer.getPort() == 0) return false;
            opening = new Opening(client, peer, sequence);
            return true;
        }
        return opening.client.equals(client) && opening.peer.equals(peer)
                && (!openingSyn || opening.sequence == sequence);
    }

    public synchronized Opening current() {
        return opening;
    }

    /** An authenticated proxy request consumes the opening only when its peer matches. */
    public synchronized Opening claim(InetSocketAddress peer) {
        if (claimed || opening == null || !opening.peer.equals(peer)) return null;
        claimed = true;
        return opening;
    }
}
