# Independent peer credentials and revocation

Mekrov has a one-to-one pairing model: one named tunnel is one paired
server/client relationship. The four parallel TCP carriers belong to the same
peer, not four separate clients. New server tunnels automatically generate an
independent 32-byte random pairing secret, a TLS identity and (where used) a
Noise identity. Share each pair only with the intended peer.

To connect several independent peers, create a separate server tunnel for each
peer, with separate control and published/listener ports where applicable.
Import each distinct link on the corresponding client. Multiple reverse
instances may forward to the same local backend port; each has its own secret,
service, state, and independent lifecycle. New instances cannot reuse the same
pairing secret for another local instance of the same role.

For revocation on the server:

1. Open **Manage Tunnels → Edit Configuration → Revoke and reissue client
   credential** for the selected tunnel.
2. Confirm replacing that credential and restarting only that tunnel. The old
   peer link becomes invalid upon successful activation. The operation retains
   the selected server's certificate and Noise identity, its ports, profile,
   and other settings. Other named tunnels are unchanged.
3. Import the new pairing in the intended client's existing instance via
   **Edit Configuration → Import new pairing link**. Compare the fingerprint
   directly with its server over a separate trusted channel, and confirm the
   credential change. Existing local port customization is retained unless
   expressly changed. Re-importing may restart that selected client.

If the server's private identity key itself may have been exposed, use
**Rotate pairing credentials** instead to replace both the pairing secret and
server private identities. The replacement link must be independently verified.
A retained backup of revoked credentials is sensitive and intentionally restoring
that backup would re-enable the old credential.

A common address or tunnel name alone does not establish peer identity; a
changed secret or pinned certificate/Noise public key requires explicit
confirmation when refreshing an existing client pairing. A legitimate port or
routing change with unchanged credentials uses the normal update workflow.

This is independent revocation across named tunnels, not shared-port multi-peer
routing. Accepting multiple independently authorized clients into one listener
would require new endpoint selection, per-peer routing and TUN address
allocation, capacity/failover and wire credential selection semantics. Reusing
one pair for several clients on different machines is intentionally unsupported:
a later authenticated carrier can replace the earlier carrier of that one peer.
