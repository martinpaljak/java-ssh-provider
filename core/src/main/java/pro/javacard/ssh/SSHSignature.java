// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh;

import pro.javacard.ssh.utils.Helpers;
import pro.javacard.ssh.utils.SSHSerializable;
import pro.javacard.ssh.utils.SSHWireFormat;

import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.logging.Logger;

@SuppressWarnings("ArrayRecordComponent")
public record SSHSignature(String type, SSHSignaturePayload<?> payload) implements SSHSerializable<SSHSignature> {

    private static final Logger log = Logger.getLogger(SSHSignature.class.getName());

    @SuppressWarnings("ImmutableEnumChecker")
    public enum SigConf {
        ED25519("ssh-ed25519", RawPayload.PARSER, "Ed25519", KeyConf.ED25519),
        ED448("ssh-ed448", RawPayload.PARSER, "Ed448", KeyConf.ED448),
        ECDSA256("ecdsa-sha2-nistp256", ECDSAPayload.PARSER, "SHA256withECDSA", KeyConf.SECP256R1),
        ECDSA384("ecdsa-sha2-nistp384", ECDSAPayload.PARSER, "SHA384withECDSA", KeyConf.SECP384R1),
        ECDSA521("ecdsa-sha2-nistp521", ECDSAPayload.PARSER, "SHA512withECDSA", KeyConf.SECP521R1),
        RSA256("rsa-sha2-256", RawPayload.PARSER, "SHA256withRSA", KeyConf.RSA),
        RSA512("rsa-sha2-512", RawPayload.PARSER, "SHA512withRSA", KeyConf.RSA),
        MLDSA44("ssh-mldsa-44", RawPayload.PARSER, "ML-DSA-44", KeyConf.MLDSA44),
        MLDSA65("ssh-mldsa-65", RawPayload.PARSER, "ML-DSA-65", KeyConf.MLDSA65),
        MLDSA87("ssh-mldsa-87", RawPayload.PARSER, "ML-DSA-87", KeyConf.MLDSA87),
        // FIDO signature types overlay the SSH signature types
        FIDOED25519("sk-ssh-ed25519@openssh.com", Form.FIDO, ED25519),
        FIDOECDSA256("sk-ecdsa-sha2-nistp256@openssh.com", Form.FIDO, ECDSA256),
        FIDOECDSA384("sk-ecdsa-sha2-nistp384@openssh.com", Form.FIDO, ECDSA384),
        FIDOECDSA521("sk-ecdsa-sha2-nistp521@hardssh.com", Form.FIDO, ECDSA521),
        FIDOED448("sk-ssh-ed448@hardssh.com", Form.FIDO, ED448),
        FIDOMLDSA44("sk-ssh-mldsa-44@hardssh.com", Form.FIDO, MLDSA44),
        FIDOMLDSA65("sk-ssh-mldsa-65@hardssh.com", Form.FIDO, MLDSA65),
        FIDOMLDSA87("sk-ssh-mldsa-87@hardssh.com", Form.FIDO, MLDSA87),
        WEBAUTHNECDSA256("webauthn-sk-ecdsa-sha2-nistp256@openssh.com", Form.WEBAUTHN, ECDSA256),
        WEBAUTHNECDSA384("webauthn-sk-ecdsa-sha2-nistp384@openssh.com", Form.WEBAUTHN, ECDSA384),
        WEBAUTHNECDSA521("webauthn-sk-ecdsa-sha2-nistp521@hardssh.com", Form.WEBAUTHN, ECDSA521),
        WEBAUTHNED25519("webauthn-sk-ssh-ed25519@openssh.com", Form.WEBAUTHN, ED25519),
        WEBAUTHNED448("webauthn-sk-ssh-ed448@hardssh.com", Form.WEBAUTHN, ED448),
        WEBAUTHNMLDSA44("webauthn-sk-ssh-mldsa-44@hardssh.com", Form.WEBAUTHN, MLDSA44),
        WEBAUTHNMLDSA65("webauthn-sk-ssh-mldsa-65@hardssh.com", Form.WEBAUTHN, MLDSA65),
        WEBAUTHNMLDSA87("webauthn-sk-ssh-mldsa-87@hardssh.com", Form.WEBAUTHN, MLDSA87);

        // How a security key signature wraps the plain signature of its key type
        public enum Form {PLAIN, FIDO, WEBAUTHN}

        public final String javasig;
        public final Parser<? extends SSHSignaturePayload<?>> parser;
        public final String sshsig;
        public final KeyConf key;
        public final Form form;
        public final SigConf plain;

        SigConf(String sshsig, Parser<? extends SSHSignaturePayload<?>> parser, String javasig, KeyConf key) {
            this.javasig = javasig;
            this.parser = parser;
            this.sshsig = sshsig;
            this.key = key;
            this.form = Form.PLAIN;
            this.plain = this;
        }

        SigConf(String sshsig, Form form, SigConf plain) {
            this.javasig = plain.javasig;
            this.parser = form == Form.FIDO ? FIDOPayload.parser(plain.parser) : WebAuthnPayload.parser(plain.parser);
            this.sshsig = sshsig;
            this.key = plain.key.fido();
            this.form = form;
            this.plain = plain;
        }

        public static SigConf of(Form form, KeyConf key) {
            for (SigConf sc : SigConf.values()) {
                if (sc.form == form && sc.key == key) {
                    return sc;
                }
            }
            throw new IllegalArgumentException("No %s signature type for %s".formatted(form, key.sshType));
        }

        public static SigConf fromSSH(String sshsig) {
            for (SigConf sc : SigConf.values()) {
                if (sc.sshsig.equals(sshsig)) {
                    return sc;
                }
            }
            throw new IllegalArgumentException("Unknown SSH signature type: " + sshsig);
        }

        public static boolean isFIDO(String sshsig) {
            return fromSSH(sshsig).form != Form.PLAIN;
        }

        public static boolean isNative(String javasig) {
            return Set.of(ED25519.javasig, ED448.javasig, ECDSA256.javasig, ECDSA384.javasig, ECDSA521.javasig, RSA256.javasig, RSA512.javasig, MLDSA44.javasig, MLDSA65.javasig, MLDSA87.javasig).contains(javasig);
        }
    }

    public static final Parser<SSHSignature> PARSER = src -> {
        var type = SSHWireFormat.get_safe_string(src);
        var conf = SigConf.fromSSH(type);
        return new SSHSignature(type, conf.parser.fromByteBuffer(src));
    };

    @Override
    public byte[] toBytes() {
        try (var bin = SSHWireFormat.create()) {
            bin.ssh_string(type);
            bin.write(payload.toBytes());
            return bin.bytes();
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    public sealed interface SSHSignaturePayload<T> extends SSHSerializable<T> permits ECDSAPayload, FIDOPayload, RawPayload, WebAuthnPayload {
        byte[] toNative();
    }

    /** A signature that SSH carries as is: EdDSA, RSA, ML-DSA. */
    public record RawPayload(byte[] bytes) implements SSHSignaturePayload<RawPayload> {
        public static final Parser<RawPayload> PARSER = src -> new RawPayload(SSHWireFormat.get_bytes(src));

        @Override
        public byte[] toBytes() {
            return SSHWireFormat.bytes(bytes);
        }

        @Override
        public byte[] toNative() {
            return bytes.clone();
        }
    }

    public record ECDSAPayload(byte[] r, byte[] s) implements SSHSignaturePayload<ECDSAPayload> {
        public static final Parser<ECDSAPayload> PARSER = src -> {
            byte[] rsbytes = SSHWireFormat.get_bytes(src);
            ByteBuffer rs = ByteBuffer.wrap(rsbytes);
            byte[] r = SSHWireFormat.get_bytes(rs);
            byte[] s = SSHWireFormat.get_bytes(rs);
            return new ECDSAPayload(r, s);
        };

        @Override
        public byte[] toBytes() {
            try (var bin = SSHWireFormat.create()) {
                bin.ssh_bytes(r);
                bin.ssh_bytes(s);
                return SSHWireFormat.bytes(bin.bytes());
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
        }

        @Override
        public byte[] toNative() {
            return Helpers.rs2der(r, s);
        }
    }

    public record FIDOPayload(SSHSignaturePayload<?> signature, int flags,
                              long counter) implements SSHSignaturePayload<FIDOPayload>, FIDOAssertion {

        public FIDOPayload {
            if ((flags & ~0xFF) != 0) {
                throw new IllegalArgumentException("Flags must be one byte: " + flags);
            }
            if (counter < 0 || counter > 0xFFFFFFFFL) {
                throw new IllegalArgumentException("Counter must be a 32-bit unsigned integer: " + counter);
            }
        }

        public static Parser<FIDOPayload> parser(Parser<? extends SSHSignaturePayload<?>> signatureParser) {
            return src -> {
                var signature = signatureParser.fromByteBuffer(src);
                var flags = src.get() & 0xFF;
                var counter = Integer.toUnsignedLong(src.getInt());
                return new FIDOPayload(signature, flags, counter);
            };
        }

        @Override
        public byte[] toBytes() {
            try (var bin = SSHWireFormat.create()) {
                bin.write(signature.toBytes());
                bin.write(flags);
                bin.ssh_uint32(counter);
                return bin.bytes();
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
        }

        @Override
        public byte[] toNative() {
            return signature.toNative();
        }
    }

    // NOTE: no re-use of FIDOPayload because records can not be extended
    public record WebAuthnPayload(SSHSignaturePayload<?> signature, int flags,
                                  long counter,
                                  String origin,
                                  String clientdata,
                                  byte[] extensions) implements SSHSignaturePayload<WebAuthnPayload>, FIDOAssertion {
        public WebAuthnPayload {
            if ((flags & ~0xFF) != 0) {
                throw new IllegalArgumentException("Flags must be one byte: " + flags);
            }
            if (counter < 0 || counter > 0xFFFFFFFFL) {
                throw new IllegalArgumentException("Counter must be a 32-bit unsigned integer: " + counter);
            }
            if (!origin.chars().allMatch(c -> c >= 0x20 && c <= 0x7E && c != '"' && c != '\\')) {
                throw new IllegalArgumentException("Origin must be printable ASCII without quotes and backslashes");
            }
        }

        public static Parser<WebAuthnPayload> parser(Parser<? extends SSHSignaturePayload<?>> signatureParser) {
            return src -> {
                var signature = signatureParser.fromByteBuffer(src);
                var flags = src.get() & 0xFF;
                var counter = Integer.toUnsignedLong(src.getInt());
                var origin = SSHWireFormat.get_safe_string(src);
                var clientDataJSON = SSHWireFormat.get_string(src);
                var extensions = SSHWireFormat.get_bytes(src);
                return new WebAuthnPayload(signature, flags, counter, origin, clientDataJSON, extensions);
            };
        }

        @Override
        public byte[] toBytes() {
            try (var bin = SSHWireFormat.create()) {
                bin.write(signature.toBytes());
                bin.write(flags);
                bin.ssh_uint32(counter);
                bin.ssh_string(origin);
                bin.ssh_string(clientdata);
                bin.ssh_bytes(extensions);
                return bin.bytes();
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
        }

        @Override
        public byte[] toNative() {
            return signature.toNative();
        }
    }

    @Override
    public String toString() {
        return "SSHSignature[" + type + "=" + Helpers.toHex(payload.toNative()) + "]";
    }

    public static byte[] dtbs_fido(byte[] message, byte[] appdata, int flags, long counter) {
        if ((flags & 0x80) != 0) {
            throw new IllegalArgumentException("ED bit is set in flags (implies extensions, which are not supported): 0x%02x".formatted(flags));
        }
        return Helpers.concatenate(authdata(appdata, flags, counter, new byte[0]), Helpers.sha256(message));
    }

    // Authenticator data starts with rpIdHash, flags and counter; extensions follow
    static final int AUTHDATA_RPIDHASH = 32;
    static final int AUTHDATA_HEADER = AUTHDATA_RPIDHASH + 1 + 4;

    // Authenticator data of an assertion: what the authenticator signs before the client data hash
    public static byte[] authdata(byte[] appdata, int flags, long counter, byte[] extensions) {
        if (counter < 0 || counter > 0xFFFFFFFFL) {
            throw new IllegalArgumentException("Counter must be a 32-bit unsigned integer: " + counter);
        }
        return Helpers.concatenate(Helpers.sha256(appdata), new byte[]{(byte) flags}, ByteBuffer.allocate(4).putInt((int) counter).array(), extensions);
    }

    // The FIDO appdata of a WebAuthn credential is the host of its origin
    public static byte[] webauthn_appdata(String origin) {
        return Objects.requireNonNull(URI.create(origin).getHost(), "Could not parse origin for host").getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] dtbs_webauthn(byte[] message, String origin, int flags, long counter) {
        var clientdata = webauthn_clientdata(message, origin).getBytes(StandardCharsets.UTF_8);
        return dtbs_fido(clientdata, webauthn_appdata(origin), flags, counter);
    }

    // Generates webauthn clientdata _prefix_ usable for checking the client data
    private static String webauthn_clientdata_(byte[] message, String origin) {
        var prefix = "{\"type\":\"webauthn.get\",\"challenge\":\"";
        var suffix = "\",\"origin\":\"";
        // NOTE: no closing bracket
        return prefix + Helpers.base64url(message) + suffix + origin + "\"";
    }

    // Generates webauthn clientdata in a simple format without additional fields
    public static String webauthn_clientdata(byte[] message, String origin) {
        return webauthn_clientdata_(message, origin) + "}"; // Add the closing bracket
    }

    private static boolean webauthn_clientdata_check(String clientdata, byte[] message, String origin) {
        return clientdata.startsWith(webauthn_clientdata_(message, origin));
    }

    /** Flags, counter and origin of a security key signature; empty for other key types. */
    public Optional<FIDOAssertion> fido() {
        return payload instanceof FIDOAssertion assertion ? Optional.of(assertion) : Optional.empty();
    }

    /** Verifies with {@link FIDOPolicy#DEFAULT}. */
    public boolean verify(byte[] message, PublicKey key) throws NoSuchAlgorithmException, InvalidKeyException, SignatureException {
        return verify(message, key, FIDOPolicy.DEFAULT);
    }

    /**
     * @return false for a bad signature
     * @throws SignatureException for a good security key signature that the policy does not accept
     */
    public boolean verify(byte[] message, PublicKey key, FIDOPolicy policy) throws NoSuchAlgorithmException, InvalidKeyException, SignatureException {
        final SSHPublicKey sshkey;
        try {
            sshkey = SSHPublicKey.fromJavaKey(key);
        } catch (IllegalArgumentException e) {
            throw new InvalidKeyException("Unsupported key type: " + key);
        }
        if (SigConf.fromSSH(type).key != KeyConf.fromSSH(sshkey.getSSHType())) {
            throw new InvalidKeyException("%s signature with %s key".formatted(type, sshkey.getSSHType()));
        }
        log.info("Verifying %s with %s".formatted(type, sshkey));

        var dtbv = switch (payload) {
            case FIDOPayload fidosig -> {
                switch (sshkey.getContainer()) {
                    case SSHPublicKey.SSHFIDOPublicKey fidopub -> {
                        if (fidosig.has(FIDOFlag.EXTENSION_DATA)) {
                            throw new SignatureException("Signed with extensions, which only a webauthn signature carries");
                        }
                        yield dtbs_fido(message, fidopub.appdata(), fidosig.flags(), fidosig.counter());
                    }
                    default -> throw new InvalidKeyException("FIDO signatures require a FIDO public key");
                }
            }
            case WebAuthnPayload webauthsig -> {
                switch (sshkey.getContainer()) {
                    case SSHPublicKey.SSHFIDOPublicKey fidopub -> {
                        if (!webauthn_clientdata_check(webauthsig.clientdata(), message, webauthsig.origin())) {
                            throw new SignatureException("Client data does not match message!");
                        }
                        yield Helpers.concatenate(authdata(fidopub.appdata(), webauthsig.flags(), webauthsig.counter(), webauthsig.extensions()), Helpers.sha256(webauthsig.clientdata().getBytes(StandardCharsets.UTF_8)));
                    }
                    default -> throw new InvalidKeyException("WebAuthn signatures require a FIDO public key");
                }
            }
            default -> message;
        };

        // This avoids the otherwise given warning of lossy FIDO conversion
        var sig = Helpers.signature(SigConf.fromSSH(type).javasig, sshkey.getContainer().pub());
        sig.update(dtbv);
        if (!sig.verify(payload.toNative())) {
            return false;
        }
        if (payload instanceof FIDOAssertion assertion && !policy.accepts(assertion)) {
            var origin = assertion instanceof WebAuthnPayload webauthn ? " from " + webauthn.origin() : "";
            throw new SignatureException("Security key signature with %s, counter %d%s does not satisfy %s".formatted(assertion.flagSet(), assertion.counter(), origin, policy));
        }
        return true;
    }

    // Convert the Java format to SSH format. Called from SSHSignatureSpi.engineSign
    public static byte[] java2ssh(byte[] signature, String type) {
        try (var bin = SSHWireFormat.create()) {
            bin.ssh_string(type);
            var sig = SigConf.fromSSH(type);
            switch (sig) {
                case ED25519, ED448, RSA256, RSA512, MLDSA44, MLDSA65, MLDSA87 -> bin.ssh_bytes(signature);
                case ECDSA256, ECDSA384, ECDSA521 -> {
                    try (var tmp = SSHWireFormat.create()) {
                        var clen = sig.key.curvelen;
                        byte[] rs = Helpers.der2rs(signature, sig.key.curvelen);
                        byte[] r = Arrays.copyOfRange(rs, 0, clen);
                        byte[] s = Arrays.copyOfRange(rs, clen, rs.length);
                        tmp.ssh_bytes(new BigInteger(1, r).toByteArray());
                        tmp.ssh_bytes(new BigInteger(1, s).toByteArray());
                        bin.ssh_bytes(tmp.bytes());
                    }
                }
                default -> throw new IllegalStateException("Can not convert signature from Java to SSH: " + type);
            }
            return bin.bytes();
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }
}
