// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh;

import pro.javacard.ssh.utils.Helpers;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.util.Arrays;
import java.util.concurrent.CompletableFuture;
import java.util.function.Function;

public interface SSHSigner {
    // Some payloads embed the signer identity in the signed data
    SSHIdentity identity();

    CompletableFuture<SSHSignature> sign(byte[] data);

    static SSHSigner softsign(KeyPair kp) {

        var k = KeyConf.forKey(kp.getPrivate());
        var s = switch (k) {
            case RSA -> SSHSignature.SigConf.RSA512;
            case SECP256R1 -> SSHSignature.SigConf.ECDSA256;
            case SECP384R1 -> SSHSignature.SigConf.ECDSA384;
            case SECP521R1 -> SSHSignature.SigConf.ECDSA521;
            case ED25519 -> SSHSignature.SigConf.ED25519;
            case MLDSA44 -> SSHSignature.SigConf.MLDSA44;
            case MLDSA65 -> SSHSignature.SigConf.MLDSA65;
            case MLDSA87 -> SSHSignature.SigConf.MLDSA87;
            default -> throw new IllegalArgumentException("Unsupported key type: " + k);
        };

        return signer(SSHPublicKey.fromJavaKey(kp.getPublic()), data -> softsigner(kp.getPrivate(), s, data));
    }

    // One assertion of a FIDO authenticator. The signature is in the native format of the key
    // (DER for ECDSA). Extensions are the bytes after the counter in the authenticator data: empty,
    // or CBOR when the ED flag is set.
    record Assertion(int flags, long counter, byte[] signature, byte[] extensions) {
        public Assertion {
            SSHSignature.check_fido(flags, counter);
            signature = signature.clone();
            extensions = extensions.clone();
        }

        @Override
        public byte[] signature() {
            return signature.clone();
        }

        @Override
        public byte[] extensions() {
            return extensions.clone();
        }

        // Splits authenticator data (rpIdHash, flags, counter, extensions) as returned by
        // getAssertion. The rpIdHash is not checked and the flags are kept as they are.
        public static Assertion fromAuthenticatorData(byte[] authenticatorData, byte[] signature) {
            if (authenticatorData.length < SSHSignature.AUTHDATA_HEADER) {
                throw new IllegalArgumentException("Authenticator data too short: " + authenticatorData.length + " bytes");
            }
            var header = ByteBuffer.wrap(authenticatorData, SSHSignature.AUTHDATA_RPIDHASH, SSHSignature.AUTHDATA_HEADER - SSHSignature.AUTHDATA_RPIDHASH);
            var flags = header.get() & 0xFF;
            var counter = Integer.toUnsignedLong(header.getInt());
            return new Assertion(flags, counter, signature, Arrays.copyOfRange(authenticatorData, SSHSignature.AUTHDATA_HEADER, authenticatorData.length));
        }
    }

    // Makes sk-* signatures with an authenticator. The authenticator gets the client data hash and
    // signs with the credential of the identity, for the RP ID in the appdata of the identity.
    // Signing fails if the assertion has extensions: this form has no place for them.
    static SSHSigner fido(SSHPublicKey identity, Function<byte[], Assertion> authenticator) {
        var s = SSHSignature.SigConf.of(SSHSignature.SigConf.Form.FIDO, fidokey(identity));
        return signer(identity, data -> {
            var a = authenticator.apply(Helpers.sha256(data));
            if (a.extensions().length > 0 || FIDOFlag.EXTENSION_DATA.in(a.flags())) {
                throw new IllegalStateException("Assertion has extensions, which only a webauthn signature can carry");
            }
            return new SSHSignature(s.sshsig, new SSHSignature.FIDOPayload(payload(s, a.signature()), a.flags(), a.counter()));
        });
    }

    // Makes webauthn-sk-* signatures with an authenticator, as fido() does, but over the client
    // data a browser at the origin would make for the message. Extensions pass through.
    static SSHSigner webauthn(SSHPublicKey identity, String origin, Function<byte[], Assertion> authenticator) {
        var s = SSHSignature.SigConf.of(SSHSignature.SigConf.Form.WEBAUTHN, fidokey(identity));
        return signer(identity, data -> {
            var clientdata = SSHSignature.webauthn_clientdata(data, origin);
            var a = authenticator.apply(Helpers.sha256(clientdata.getBytes(StandardCharsets.UTF_8)));
            return new SSHSignature(s.sshsig, new SSHSignature.WebAuthnPayload(payload(s, a.signature()), a.flags(), a.counter(), origin, clientdata, a.extensions()));
        });
    }

    static SSHSigner softsign_fido(KeyPair kp, byte[] appdata, int flags, long counter) {
        var identity = SSHPublicKey.fromJavaKey(kp.getPublic()).toFIDO(appdata);
        return fido(identity, hash -> softassert(kp.getPrivate(), identity, flags, counter, hash));
    }

    static SSHSigner softsign_webauthn(KeyPair kp, String origin, int flags, long counter) {
        var identity = SSHPublicKey.fromJavaKey(kp.getPublic()).toFIDO(SSHSignature.webauthn_appdata(origin));
        return webauthn(identity, origin, hash -> softassert(kp.getPrivate(), identity, flags, counter, hash));
    }

    private static KeyConf fidokey(SSHPublicKey identity) {
        if (!(identity.getContainer() instanceof SSHPublicKey.SSHFIDOPublicKey)) {
            throw new IllegalArgumentException("Not a FIDO key: " + identity.getSSHType());
        }
        return KeyConf.fromSSH(identity.getSSHType());
    }

    // What an authenticator holding the private key answers
    private static Assertion softassert(PrivateKey key, SSHPublicKey identity, int flags, long counter, byte[] hash) {
        var appdata = ((SSHPublicKey.SSHFIDOPublicKey) identity.getContainer()).appdata();
        try {
            var sig = Helpers.signature(SSHSignature.SigConf.of(SSHSignature.SigConf.Form.FIDO, fidokey(identity)).javasig, key);
            sig.update(SSHSignature.authdata(appdata, flags, counter, new byte[0]));
            sig.update(hash);
            return new Assertion(flags, counter, sig.sign(), new byte[0]);
        } catch (GeneralSecurityException e) {
            throw new RuntimeException(e);
        }
    }

    // The SSH payload of a signature in the native format of the key
    private static SSHSignature.SSHSignaturePayload<?> payload(SSHSignature.SigConf s, byte[] signature) {
        var ssh = SSHSignature.java2ssh(signature, s.plain.sshsig);
        return SSHSignature.PARSER.fromByteBuffer(ByteBuffer.wrap(ssh)).payload();
    }

    static SSHSigner signer(SSHIdentity identity, Function<byte[], SSHSignature> f) {
        return new SSHSigner() {
            @Override
            public SSHIdentity identity() {
                return identity;
            }

            @Override
            public CompletableFuture<SSHSignature> sign(byte[] data) {
                return CompletableFuture.completedFuture(f.apply(data));
            }
        };
    }

    private static SSHSignature softsigner(PrivateKey key, SSHSignature.SigConf s, byte[] data) {
        try {
            var sig = Helpers.signature(s.javasig, key);
            sig.update(data);
            return new SSHSignature(s.sshsig, payload(s, sig.sign()));
        } catch (GeneralSecurityException e) {
            throw new RuntimeException(e);
        }
    }
}
