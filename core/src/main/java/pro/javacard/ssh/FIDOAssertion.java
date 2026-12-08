// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh;

import java.util.Set;

/**
 * What a security key signature ({@code sk-*}, {@code webauthn-sk-*}) says about how it was made.
 * The values are part of the signed data: trust them only after the signature has verified.
 * A {@link SSHSignature.WebAuthnPayload} also has the origin.
 */
public sealed interface FIDOAssertion permits SSHSignature.FIDOPayload, SSHSignature.WebAuthnPayload {
    /** The flags byte, as 0 to 255. */
    int flags();

    long counter();

    default boolean has(FIDOFlag flag) {
        return flag.in(flags());
    }

    default Set<FIDOFlag> flagSet() {
        return FIDOFlag.of(flags());
    }
}
