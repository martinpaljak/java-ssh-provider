// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh;

import pro.javacard.ssh.utils.SSHSerializable;

import java.security.Key;
import java.security.interfaces.ECKey;
import java.security.interfaces.EdECKey;
import java.security.interfaces.RSAKey;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

// Utility class for various key and certificate type mappings and lookups
@SuppressWarnings("ImmutableEnumChecker")
public enum KeyConf {
    SECP256R1("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256-cert-v01@openssh.com", "secp256r1", "nistp256", 32),
    SECP384R1("ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384-cert-v01@openssh.com", "secp384r1", "nistp384", 48),
    SECP521R1("ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521-cert-v01@openssh.com", "secp521r1", "nistp521", 66),
    ED25519("ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com", "Ed25519", 32),
    ED448("ssh-ed448", null, "Ed448", 57),
    RSA("ssh-rsa", "ssh-rsa-cert-v01@openssh.com"),
    FIDO_SECP256R1("sk-ecdsa-sha2-nistp256@openssh.com", "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", SECP256R1),
    FIDO_ED25519("sk-ssh-ed25519@openssh.com", "sk-ssh-ed25519-cert-v01@openssh.com", ED25519);

    // The key type inside a security key type; null for the others
    public final KeyConf plain;
    public final String sshType;
    public final String certType;
    public final List<String> certTypes;

    public final SSHSerializable.Parser<? extends SSHPublicKey.PublicKeyContainer<?>> parser;
    public final String javaCurve;
    public final String sshCurve;
    public final int curvelen;

    private KeyConf(KeyConf plain, String sshType, List<String> certTypes, Function<KeyConf, SSHSerializable.Parser<? extends SSHPublicKey.PublicKeyContainer<?>>> parser,
                    String javaCurve, String sshCurve, int curvelen) {
        this.plain = plain;
        this.sshType = sshType;
        this.certTypes = certTypes;
        this.certType = certTypes.isEmpty() ? null : certTypes.getFirst();
        this.parser = parser.apply(this);
        this.javaCurve = javaCurve;
        this.sshCurve = sshCurve;
        this.curvelen = curvelen;
    }

    // RSA.
    KeyConf(String sshType, String certType) {
        this(null, sshType, List.of(certType), c -> SSHPublicKey.SSHRSAPublicKey.PARSER, null, null, -1);
    }

    // ECDSA.
    KeyConf(String sshType, String certType, String javaCurve, String sshCurve, int curvelen) {
        this(null, sshType, List.of(certType), c -> SSHPublicKey.SSHECPublicKey.PARSER, javaCurve, sshCurve, curvelen);
    }

    // EdDSA.
    KeyConf(String sshType, String certType, String javaCurve, int curvelen) {
        this(null, sshType, certType == null ? List.of() : List.of(certType), SSHPublicKey.SSHEdECPublicKey::parser, javaCurve, null, curvelen);
    }

    // The security key form of a key type.
    KeyConf(String sshType, String certType, KeyConf key) {
        this(key, sshType, List.of(certType), c -> SSHPublicKey.SSHFIDOPublicKey.parser(key.parser), key.javaCurve, key.sshCurve, key.curvelen);
    }

    // The security key form of this key type
    public KeyConf fido() {
        return Arrays.stream(values()).filter(c -> c.plain == this).findFirst().orElseThrow(() -> new IllegalArgumentException("No security key type for " + sshType));
    }

    private static <T> T require(T value, String message) {
        if (value == null) {
            throw new IllegalArgumentException(message);
        }
        return value;
    }

    public static final Map<String, KeyConf> sshcurve;
    public static final Map<String, KeyConf> sshtype;
    public static final Map<String, KeyConf> cert;


    // Construct lookup maps
    static {
        sshcurve = Arrays.stream(values())
                .filter(c -> c.plain == null && c.sshCurve != null)
                .collect(Collectors.toUnmodifiableMap(conf -> conf.sshCurve,
                        conf -> conf,
                        (existing, replacement) -> existing  // Handle duplicates by keeping existing value
                ));
        sshtype = Arrays.stream(values())
                .collect(Collectors.toUnmodifiableMap(conf -> conf.sshType,
                        conf -> conf,
                        (existing, replacement) -> existing  // Handle duplicates by keeping existing value
                ));

        cert = Arrays.stream(values())
                .flatMap(conf -> conf.certTypes.stream().map(type -> Map.entry(type, conf)))
                .collect(Collectors.toUnmodifiableMap(Map.Entry::getKey,
                        Map.Entry::getValue,
                        (existing, replacement) -> existing  // Handle duplicates by keeping existing value
                ));
    }

    public static KeyConf forKey(Key key) {
        return switch (key) {
            case RSAKey rsa -> RSA;
            case EdECKey ed -> fromCurve(ed.getParams().getName());
            case ECKey ecKey -> SSHPublicKey.detect_curve(ecKey);
            default -> throw new IllegalArgumentException("Unsupported key type: " + key.getClass().getName());
        };
    }

    public static KeyConf fromSSH(String type) {
        return require(sshtype.get(type), "Unknown SSH public key type: " + type);
    }

    public static KeyConf fromCurve(String curve) {
        return Arrays.stream(values()).filter(c -> c.plain == null && curve.equals(c.javaCurve)).findFirst().orElseThrow(() -> new IllegalArgumentException("Unknown curve: " + curve));
    }

    public static KeyConf fromSSHCurve(String curve) {
        return require(sshcurve.get(curve), "Unknown SSH EC curve: " + curve);
    }

    public static KeyConf fromCert(String type) {
        return require(cert.get(type), "Unknown SSH certificate type: " + type);
    }
}
