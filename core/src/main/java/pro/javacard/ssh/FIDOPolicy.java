// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh;

import java.security.spec.AlgorithmParameterSpec;
import java.util.Collection;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * What a verifier asks of a security key signature ({@code sk-*}, {@code webauthn-sk-*}).
 * Signatures of other key types are not asked.
 *
 * @param required  flags that must be set
 * @param forbidden flags that must be clear
 * @param origins   accepted origins; empty accepts every signature, otherwise only a
 *                  {@code webauthn-sk-*} signature from one of them
 * @param counter   the last counter seen from the key; a signature must have a higher one.
 *                  0 accepts every counter
 */
public record FIDOPolicy(Set<FIDOFlag> required, Set<FIDOFlag> forbidden, Set<String> origins, long counter) implements AlgorithmParameterSpec {
    public static final FIDOPolicy NONE = new FIDOPolicy(Set.of(), Set.of(), Set.of(), 0);

    public static final FIDOPolicy TOUCH = NONE.require(FIDOFlag.USER_PRESENT);

    /** User presence and user verification, as {@code verify-required} in OpenSSH. */
    public static final FIDOPolicy VERIFY = TOUCH.require(FIDOFlag.USER_VERIFIED);

    /** Applies when verification is given no policy. */
    public static final FIDOPolicy DEFAULT = TOUCH;

    public FIDOPolicy {
        required = Collections.unmodifiableSet(flags(required));
        forbidden = Collections.unmodifiableSet(flags(forbidden));
        origins = Collections.unmodifiableSet(new TreeSet<>(origins));
        if (!Collections.disjoint(required, forbidden)) {
            throw new IllegalArgumentException("A flag is both required and forbidden: " + required + " " + forbidden);
        }
        if (counter < 0 || counter > 0xFFFFFFFFL) {
            throw new IllegalArgumentException("Counter must be a 32-bit unsigned integer: " + counter);
        }
    }

    /** Also requires the flags. A flag that was forbidden is now required. */
    public FIDOPolicy require(FIDOFlag... flags) {
        var r = flags(required);
        var f = flags(forbidden);
        r.addAll(List.of(flags));
        List.of(flags).forEach(f::remove);
        return new FIDOPolicy(r, f, origins, counter);
    }

    /** Also forbids the flags. A flag that was required is now forbidden. */
    public FIDOPolicy forbid(FIDOFlag... flags) {
        var r = flags(required);
        var f = flags(forbidden);
        f.addAll(List.of(flags));
        List.of(flags).forEach(r::remove);
        return new FIDOPolicy(r, f, origins, counter);
    }

    /** Also accepts the origins, compared as exact strings. */
    public FIDOPolicy origin(String... origins) {
        var o = new TreeSet<>(this.origins);
        o.addAll(List.of(origins));
        return new FIDOPolicy(required, forbidden, o, counter);
    }

    /** Sets the last counter seen from the key. */
    public FIDOPolicy counter(long counter) {
        return new FIDOPolicy(required, forbidden, origins, counter);
    }

    public boolean accepts(FIDOAssertion assertion) {
        var flags = assertion.flags();
        return required.stream().allMatch(f -> f.in(flags))
                && forbidden.stream().noneMatch(f -> f.in(flags))
                && (counter == 0 || assertion.counter() > counter)
                && (origins.isEmpty()
                || assertion instanceof SSHSignature.WebAuthnPayload webauthn && origins.contains(webauthn.origin()));
    }

    private static EnumSet<FIDOFlag> flags(Collection<FIDOFlag> flags) {
        var set = EnumSet.noneOf(FIDOFlag.class);
        set.addAll(flags);
        return set;
    }
}
