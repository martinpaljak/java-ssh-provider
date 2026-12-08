// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: MIT
package pro.javacard.ssh.openssh;

// FROM: https://github.com/aflr/CodinGame/blob/main/Easy/Ascii-art-the-drunken-bishop-algorithm/Ascii-art-the-drunken-bishop-algorithm.java
public final class Visalizer {
    private static final int H = 9;
    private static final int W = 17;
    private static final char[] SYMBOLS = {' ', '.', 'o', '+', '=', '*', 'B', 'O', 'X', '@', '%', '&', '#', '/', '^'};

    private Visalizer() {
    }

    /** The drunken bishop picture of the bytes: 11 lines, each ending with a newline. */
    public static String visualize(byte[] data) {
        var board = new int[H][W];
        var y = H / 2;
        var x = W / 2;
        for (var b : data) {
            for (var i = 0; i < 4; i++) {
                var move = b >> (2 * i) & 0b11;
                y = Math.clamp(y + ((move & 0b10) == 0 ? -1 : 1), 0, H - 1);
                x = Math.clamp(x + ((move & 0b01) == 0 ? -1 : 1), 0, W - 1);
                board[y][x]++;
            }
        }

        var out = new StringBuilder("+---[CODINGAME]---+\n");
        for (var i = 0; i < H; i++) {
            out.append('|');
            for (var j = 0; j < W; j++) {
                if (i == H / 2 && j == W / 2) {
                    out.append('S');
                } else if (i == y && j == x) {
                    out.append('E');
                } else {
                    out.append(SYMBOLS[board[i][j] % SYMBOLS.length]);
                }
            }
            out.append("|\n");
        }
        return out.append("+-----------------+\n").toString();
    }
}
