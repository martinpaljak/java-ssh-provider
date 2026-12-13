// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh.agent.messages;

import pro.javacard.ssh.SSHIdentity;
import pro.javacard.ssh.SSHIdentityWithComment;
import pro.javacard.ssh.utils.SSHWireFormat;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.logging.Logger;

public final class IdentitiesAnswer extends AgentMessage<IdentitiesAnswer> {
    private static final Logger log = Logger.getLogger(IdentitiesAnswer.class.getName());

    private static final int MAX_IDENTITIES = 100;
    private final List<SSHIdentityWithComment> identities;

    public IdentitiesAnswer(Collection<SSHIdentityWithComment> identities) {
        super(SSH_AGENT_IDENTITIES_ANSWER);
        this.identities = List.copyOf(identities);
    }

    public List<SSHIdentityWithComment> getIdentities() {
        return identities;
    }

    public static IdentitiesAnswer fromByteBuffer(ByteBuffer buffer) {
        var identities = new ArrayList<SSHIdentityWithComment>();
        var nkeys = SSHWireFormat.get_uint32(buffer);
        if (nkeys < 0 || nkeys > MAX_IDENTITIES) {
            throw new IllegalArgumentException("Invalid number of keys: " + nkeys);
        }
        for (var i = 0; i < nkeys; i++) {
            var key = SSHWireFormat.get_bytes(buffer);
            var comment = SSHWireFormat.get_string(buffer);

            try {
                identities.add(SSHIdentity.fromByteBuffer(ByteBuffer.wrap(key)).withComment(comment));
            } catch (IllegalArgumentException e) {
                log.warning("Skipping identity: " + e.getMessage());
            }
        }
        return new IdentitiesAnswer(identities);
    }

    @Override
    public byte[] toBytes() {
        var bin = SSHWireFormat.create();
        bin.ssh_uint32(identities.size());
        for (var entry : identities) {
            bin.ssh_bytes(entry.identity().toBytes());
            bin.ssh_string(entry.comment());
        }
        return bin.bytes();
    }
}
