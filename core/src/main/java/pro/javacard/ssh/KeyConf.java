// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh;

import pro.javacard.ssh.utils.Helpers;
import pro.javacard.ssh.utils.SSHSerializable;

import java.io.ByteArrayOutputStream;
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
public enum KeyConf {
    SECP256R1("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256-cert-v01@openssh.com", "secp256r1", "nistp256", 32),
    SECP384R1("ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384-cert-v01@openssh.com", "secp384r1", "nistp384", 48),
    SECP521R1("ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521-cert-v01@openssh.com", "secp521r1", "nistp521", 66),
    ED25519("ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com", "Ed25519", 32),
    MLDSA44("ssh-mldsa-44", List.of("ssh-mldsa-44-cert-v01@golang.org"), "ML-DSA-44", "2.16.840.1.101.3.4.3.17", 1312),
    MLDSA65("ssh-mldsa-65", List.of("ssh-mldsa-65-cert-v01@golang.org"), "ML-DSA-65", "2.16.840.1.101.3.4.3.18", 1952),
    MLDSA87("ssh-mldsa-87", List.of("ssh-mldsa-87-cert-v01@golang.org"), "ML-DSA-87", "2.16.840.1.101.3.4.3.19", 2592),
    RSA("ssh-rsa", "ssh-rsa-cert-v01@openssh.com"),
    FIDO_SECP256R1("sk-ecdsa-sha2-nistp256@openssh.com", "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", SECP256R1),
    FIDO_SECP384R1("sk-ecdsa-sha2-nistp384@openssh.com", "sk-ecdsa-sha2-nistp384-cert-v01@openssh.com", SECP384R1),
    FIDO_SECP521R1("sk-ecdsa-sha2-nistp521@hardssh.com", "sk-ecdsa-sha2-nistp521-cert-v01@hardssh.com", SECP521R1),
    FIDO_ED25519("sk-ssh-ed25519@openssh.com", "sk-ssh-ed25519-cert-v01@openssh.com", ED25519),
    FIDO_MLDSA44("sk-ssh-mldsa-44@hardssh.com", "sk-ssh-mldsa-44-cert-v01@hardssh.com", MLDSA44),
    FIDO_MLDSA65("sk-ssh-mldsa-65@hardssh.com", "sk-ssh-mldsa-65-cert-v01@hardssh.com", MLDSA65),
    FIDO_MLDSA87("sk-ssh-mldsa-87@hardssh.com", "sk-ssh-mldsa-87-cert-v01@hardssh.com", MLDSA87);

    // The key type inside a security key type; null for the others
    public final KeyConf plain;
    public final String sshType;
    public final String certType;
    public final List<String> certTypes;

    public final SSHSerializable.Parser<? extends SSHPublicKey.PublicKeyContainer<?>> parser;
    public final String javaCurve;
    public final String sshCurve;
    public final int curvelen;
    public final String pqc;
    public final int pqclen;
    // DER of the AlgorithmIdentifier
    final byte[] pqcoid;

    private KeyConf(KeyConf plain, String sshType, List<String> certTypes, Function<KeyConf, SSHSerializable.Parser<? extends SSHPublicKey.PublicKeyContainer<?>>> parser,
                    String javaCurve, String sshCurve, int curvelen, String pqc, byte[] pqcoid, int pqclen) {
        this.plain = plain;
        this.sshType = sshType;
        this.certTypes = certTypes;
        this.certType = certTypes.isEmpty() ? null : certTypes.getFirst();
        this.parser = parser.apply(this);
        this.javaCurve = javaCurve;
        this.sshCurve = sshCurve;
        this.curvelen = curvelen;
        this.pqc = pqc;
        this.pqcoid = pqcoid;
        this.pqclen = pqclen;
    }

    // RSA.
    KeyConf(String sshType, String certType) {
        this(null, sshType, List.of(certType), c -> SSHPublicKey.SSHRSAPublicKey.PARSER, null, null, -1, null, null, -1);
    }

    // ECDSA.
    KeyConf(String sshType, String certType, String javaCurve, String sshCurve, int curvelen) {
        this(null, sshType, List.of(certType), c -> SSHPublicKey.SSHECPublicKey.PARSER, javaCurve, sshCurve, curvelen, null, null, -1);
    }

    // EdDSA.
    KeyConf(String sshType, String certType, String javaCurve, int curvelen) {
        this(null, sshType, List.of(certType), SSHPublicKey.SSHEdECPublicKey::parser, javaCurve, null, curvelen, null, null, -1);
    }

    // ML-DSA.
    KeyConf(String sshType, List<String> certTypes, String pqc, String oid, int pqclen) {
        this(null, sshType, certTypes, SSHPublicKey.SSHMLDSAPublicKey::parser, null, null, -1, pqc, Helpers.der(0x30, der_oid(oid)), pqclen);
    }

    // The security key form of a key type.
    KeyConf(String sshType, String certType, KeyConf key) {
        this(key, sshType, List.of(certType), c -> SSHPublicKey.SSHFIDOPublicKey.parser(key.parser), key.javaCurve, key.sshCurve, key.curvelen, key.pqc, key.pqcoid, key.pqclen);
    }

    // DER of an object identifier given as dotted numbers
    private static byte[] der_oid(String oid) {
        var arcs = Arrays.stream(oid.split("\\.")).mapToLong(Long::parseLong).toArray();
        var out = new ByteArrayOutputStream();
        out.write((int) (arcs[0] * 40 + arcs[1]));
        for (var i = 2; i < arcs.length; i++) {
            var started = false;
            for (var shift = 63; shift >= 0; shift -= 7) {
                var group = (int) (arcs[i] >> shift & 0x7F);
                if (group != 0 || started || shift == 0) {
                    out.write(shift == 0 ? group : group | 0x80);
                    started = true;
                }
            }
        }
        return Helpers.der(0x06, out.toByteArray());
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
            default -> {
                var algorithm = Helpers.der_algorithm(key);
                yield Arrays.stream(values())
                        .filter(c -> c.plain == null && Arrays.equals(c.pqcoid, algorithm))
                        .findFirst()
                        .orElseThrow(() -> new IllegalArgumentException("Unsupported key type: " + key.getClass().getName()));
            }
        };
    }

    public static KeyConf fromSSH(String type) {
        var conf = sshtype.get(type);
        if (conf == null) {
            throw new SSHUnknownTypeException("public key", type);
        }
        return conf;
    }

    public static KeyConf fromCurve(String curve) {
        return Arrays.stream(values()).filter(c -> c.plain == null && curve.equals(c.javaCurve)).findFirst().orElseThrow(() -> new IllegalArgumentException("Unknown curve: " + curve));
    }

    public static KeyConf fromSSHCurve(String curve) {
        return require(sshcurve.get(curve), "Unknown SSH EC curve: " + curve);
    }

    public static KeyConf fromCert(String type) {
        var conf = cert.get(type);
        if (conf == null) {
            throw new SSHUnknownTypeException("certificate", type);
        }
        return conf;
    }
}
