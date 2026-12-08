// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh.provider;

import pro.javacard.ssh.FIDOPolicy;
import pro.javacard.ssh.openssh.SSHSIG;

import java.util.Objects;

/**
 * @param policy what is asked of a security key signature; {@link FIDOPolicy#DEFAULT} if not given
 */
public record SSHSIGVerificationParameters(String namespace, String hash, FIDOPolicy policy) implements SSHSIGAlgorithmParameterSpec {

    public SSHSIGVerificationParameters(String namespace) {
        this(namespace, "SHA-512");
    }

    public SSHSIGVerificationParameters(String namespace, String hash) {
        this(namespace, hash, FIDOPolicy.DEFAULT);
    }

    public SSHSIGVerificationParameters {
        Objects.requireNonNull(hash, "hash can not be null");
        Objects.requireNonNull(policy, "policy can not be null");
        SSHSIG.Hash.fromJava(hash);
    }
}
