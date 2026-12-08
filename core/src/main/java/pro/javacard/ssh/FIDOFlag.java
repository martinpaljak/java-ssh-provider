// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh;

import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;

/** Authenticator data flags of <a href="https://www.w3.org/TR/webauthn-3/#authdata-flags">WebAuthn</a>. */
public enum FIDOFlag {
    USER_PRESENT(0x01), USER_VERIFIED(0x04), BACKUP_ELIGIBLE(0x08), BACKED_UP(0x10), EXTENSION_DATA(0x80);

    private final int mask;

    FIDOFlag(int mask) {
        this.mask = mask;
    }

    public boolean in(int flags) {
        return (flags & mask) != 0;
    }

    public static Set<FIDOFlag> of(int flags) {
        var set = EnumSet.noneOf(FIDOFlag.class);
        for (var flag : values()) {
            if (flag.in(flags)) {
                set.add(flag);
            }
        }
        return Collections.unmodifiableSet(set);
    }
}
