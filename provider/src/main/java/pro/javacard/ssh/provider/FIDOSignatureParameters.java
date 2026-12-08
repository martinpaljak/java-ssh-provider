// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh.provider;

import java.nio.charset.StandardCharsets;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Objects;

/**
 * @param appdata the FIDO application of the key
 * @param counter counter of an emulated authenticator
 * @param flags   flags of an emulated authenticator, 0 to 255; no flag is set unless given
 */
@SuppressWarnings("ArrayRecordComponent")
public record FIDOSignatureParameters(byte[] appdata, int counter, int flags) implements AlgorithmParameterSpec {

    public FIDOSignatureParameters {
        Objects.requireNonNull(appdata);
        if (appdata.length == 0) {
            throw new IllegalArgumentException("%s requires non-empty appdata".formatted(getClass().getSimpleName()));
        }
        if ((flags & ~0xFF) != 0) {
            throw new IllegalArgumentException("Flags must be one byte: " + flags);
        }
    }

    public FIDOSignatureParameters(byte[] appdata) {
        this(appdata, -1, 0);
    }

    public FIDOSignatureParameters(String app) {
        this(Objects.requireNonNull(app.getBytes(StandardCharsets.US_ASCII)), -1, 0);
    }
}
