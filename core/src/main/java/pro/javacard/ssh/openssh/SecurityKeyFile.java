// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh.openssh;

import pro.javacard.ssh.SSHPublicKey;
import pro.javacard.ssh.utils.Helpers;
import pro.javacard.ssh.utils.SSHWireFormat;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;

// The "private key" file of a security key, as "ssh-keygen -t ed25519-sk" writes it (PROTOCOL.key).
// It holds no secret: the public key with its application, the flags the key asks for, and the
// key handle (credential ID) the authenticator needs to find the credential. Files encrypted with
// a passphrase are refused.
public record SecurityKeyFile(SSHPublicKey key, int flags, byte[] handle, String comment) {
    // Flags of the key: the authenticator must ask for touch, or for PIN or biometrics
    public static final int PRESENCE_REQUIRED = 0x01;
    public static final int VERIFICATION_REQUIRED = 0x04;

    private static final byte[] MAGIC = "openssh-key-v1\0".getBytes(StandardCharsets.US_ASCII);
    private static final String BEGIN = "-----BEGIN OPENSSH PRIVATE KEY-----";
    private static final String END = "-----END OPENSSH PRIVATE KEY-----";
    private static final int BLOCK = 8;

    public SecurityKeyFile {
        Objects.requireNonNull(comment);
        if ((flags & ~0xFF) != 0) {
            throw new IllegalArgumentException("Flags must be one byte: " + flags);
        }
        handle = handle.clone();
        if (!(key.getContainer() instanceof SSHPublicKey.SSHFIDOPublicKey)) {
            throw new IllegalArgumentException("Not a security key: " + key.getSSHType());
        }
    }

    @Override
    public byte[] handle() {
        return handle.clone();
    }

    public byte[] application() {
        return ((SSHPublicKey.SSHFIDOPublicKey) key.getContainer()).appdata();
    }

    public boolean presenceRequired() {
        return (flags & PRESENCE_REQUIRED) != 0;
    }

    public boolean verificationRequired() {
        return (flags & VERIFICATION_REQUIRED) != 0;
    }

    public static SecurityKeyFile parse(String armored) {
        var text = armored.strip();
        if (!text.startsWith(BEGIN) || !text.endsWith(END)) {
            throw new IllegalArgumentException("Not an OpenSSH private key file");
        }
        var body = text.substring(BEGIN.length(), text.length() - END.length());
        var file = ByteBuffer.wrap(Base64.getMimeDecoder().decode(body));
        var magic = SSHWireFormat.get_fixed(file, MAGIC.length);
        if (!Arrays.equals(magic, MAGIC)) {
            throw new IllegalArgumentException("Not an OpenSSH private key file");
        }
        var cipher = SSHWireFormat.get_safe_string(file);
        SSHWireFormat.get_safe_string(file); // KDF name
        SSHWireFormat.get_bytes(file); // KDF options
        if (!"none".equals(cipher)) {
            throw new IllegalArgumentException("Key file is encrypted with a passphrase (%s), which is not supported".formatted(cipher));
        }
        if (SSHWireFormat.get_uint32(file) != 1) {
            throw new IllegalArgumentException("Key file must hold exactly one key");
        }
        var pub = SSHWireFormat.get_bytes(file);
        var priv = ByteBuffer.wrap(Helpers.unpad_esp(SSHWireFormat.get_bytes(file), BLOCK));
        if (SSHWireFormat.get_int32(priv) != SSHWireFormat.get_int32(priv)) {
            throw new IllegalArgumentException("Key file is damaged: check values differ");
        }
        // An unknown key type fails here
        var key = SSHPublicKey.PARSER.fromByteBuffer(priv);
        if (!(key.getContainer() instanceof SSHPublicKey.SSHFIDOPublicKey)) {
            throw new IllegalArgumentException("Not a security key: " + key.getSSHType());
        }
        if (!Arrays.equals(key.toBytes(), pub)) {
            throw new IllegalArgumentException("Key file is damaged: public and private parts differ");
        }
        var flags = SSHWireFormat.get_byte(priv) & 0xFF;
        var handle = SSHWireFormat.get_bytes(priv);
        SSHWireFormat.get_bytes(priv); // reserved
        var comment = SSHWireFormat.get_string(priv);
        if (priv.hasRemaining()) {
            throw new IllegalArgumentException("Key file is damaged: wrong padding");
        }
        return new SecurityKeyFile(key, flags, handle, comment);
    }

    public String toArmored() {
        var file = SSHWireFormat.create();
        var priv = SSHWireFormat.create();
        var check = Integer.toUnsignedLong(ByteBuffer.wrap(Helpers.random(4)).getInt());
        priv.ssh_uint32(check);
        priv.ssh_uint32(check);
        priv.write(key.toBytes());
        priv.write(flags);
        priv.ssh_bytes(handle);
        priv.ssh_bytes(new byte[0]); // reserved
        priv.ssh_string(comment);

        file.write(MAGIC);
        file.ssh_string("none");
        file.ssh_string("none");
        file.ssh_bytes(new byte[0]);
        file.ssh_uint32(1);
        file.ssh_bytes(key.toBytes());
        file.ssh_bytes(Helpers.pad_esp(priv.bytes(), BLOCK));
        return Helpers.armor(BEGIN, file.bytes(), END);
    }

    @Override
    public String toString() {
        return "SecurityKeyFile[%s %s flags=0x%02x]".formatted(key, comment, flags);
    }
}
