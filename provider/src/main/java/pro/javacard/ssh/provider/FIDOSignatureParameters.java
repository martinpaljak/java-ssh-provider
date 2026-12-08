// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh.provider;

import pro.javacard.ssh.SSHSignature;

import java.nio.charset.StandardCharsets;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Objects;

/**
 * @param appdata the FIDO application of the key
 * @param counter counter of an emulated authenticator
 * @param flags   flags of an emulated authenticator, 0 to 255; no flag is set unless given
 */
public record FIDOSignatureParameters(byte[] appdata, long counter, int flags) implements AlgorithmParameterSpec {

    public FIDOSignatureParameters {
        Objects.requireNonNull(appdata);
        if (appdata.length == 0) {
            throw new IllegalArgumentException("%s requires non-empty appdata".formatted(getClass().getSimpleName()));
        }
        SSHSignature.check_fido(flags, counter);
    }

    public FIDOSignatureParameters(byte[] appdata) {
        this(appdata, 0, 0);
    }

    public FIDOSignatureParameters(String app) {
        this(Objects.requireNonNull(app.getBytes(StandardCharsets.US_ASCII)), 0, 0);
    }
}
