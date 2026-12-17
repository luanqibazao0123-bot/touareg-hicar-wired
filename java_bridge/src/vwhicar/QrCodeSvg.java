package vwhicar;

import java.io.UnsupportedEncodingException;

/**
 * Compact ISO/IEC 18004 QR Code encoder & SVG renderer (pure Java 1.4 / IBM J9 -jcl:foun11).
 * Zero external dependencies, zero Java 5+ APIs (StringBuffer only, no generics/autoboxing).
 *
 * Supports Byte mode (0100), Versions 1..9 (21x21 .. 53x53 modules), ECC Levels L & M,
 * Reed-Solomon over GF(256) (poly 0x11D), Golay version info (V7..V9), BCH format info,
 * and full 8-mask N1..N4 penalty optimization.
 *
 * Typical HiCar wireless pairing URL (~100-120 bytes) encodes cleanly into Version 6 (41x41)
 * at Level M (<=106 B) or Level L (<=134 B), scannable directly from the :6036/qr page.
 */
final class QrCodeSvg {
    static final int ECC_L = 0;
    static final int ECC_M = 1;

    static final int MIN_VERSION = 1;
    static final int MAX_VERSION = 9;

    // ISO/IEC 18004 format indicator bits: L = 01 (1), M = 00 (0)
    private static final int[] ECC_FORMAT_BITS = new int[] { 1, 0 };

    // Total codewords per version (index = version, 1..9)
    private static final int[] TOTAL_CODEWORDS = new int[] {
        0, 26, 44, 70, 100, 134, 172, 196, 242, 292
    };

    // EC codewords per block [eccLevel][version]
    private static final int[][] EC_CODEWORDS_PER_BLOCK = new int[][] {
        // Level L
        new int[] { 0,  7, 10, 15, 20, 26, 18, 20, 24, 30 },
        // Level M
        new int[] { 0, 10, 16, 26, 18, 24, 16, 18, 22, 22 }
    };

    // Number of RS blocks [eccLevel][version]
    private static final int[][] NUM_EC_BLOCKS = new int[][] {
        // Level L
        new int[] { 0, 1, 1, 1, 1, 1, 2, 2, 2, 2 },
        // Level M
        new int[] { 0, 1, 1, 1, 2, 2, 4, 4, 4, 5 }
    };

    // Alignment pattern center coordinates per version (ISO/IEC 18004 Annex E)
    private static final int[][] ALIGN_POS = new int[][] {
        new int[0],             // unused 0
        new int[0],             // V1
        new int[] { 6, 18 },    // V2
        new int[] { 6, 22 },    // V3
        new int[] { 6, 26 },    // V4
        new int[] { 6, 30 },    // V5
        new int[] { 6, 34 },    // V6
        new int[] { 6, 22, 38 },// V7
        new int[] { 6, 24, 42 },// V8
        new int[] { 6, 26, 46 } // V9
    };

    private static final int PENALTY_N1 = 3;
    private static final int PENALTY_N2 = 3;
    private static final int PENALTY_N3 = 40;
    private static final int PENALTY_N4 = 10;

    private final int version;
    private final int eccLevel;
    private final int size;
    private final int mask;
    private final boolean[][] modules;

    private QrCodeSvg(int version, int eccLevel, int mask, boolean[][] modules) {
        this.version = version;
        this.eccLevel = eccLevel;
        this.size = version * 4 + 17;
        this.mask = mask;
        this.modules = modules;
    }

    int getVersion() { return version; }
    int getEccLevel() { return eccLevel; }
    int getSize() { return size; }
    int getMask() { return mask; }

    boolean getModule(int x, int y) {
        if (x < 0 || y < 0 || x >= size || y >= size) return false;
        return modules[y][x];
    }

    /**
     * Auto-selects optimal version & ECC (prefers V1..V6 Level M, then V6 Level L for 107..134 B
     * HiCar URLs to keep modules crisp at 41x41, then V7..V9 Level M/L up to 230 B).
     */
    static QrCodeSvg encode(String text) {
        byte[] data = toUtf8Bytes(text);
        int len = data.length;
        for (int v = MIN_VERSION; v <= 6; v++) {
            if (len <= byteCapacity(v, ECC_M)) {
                return encodeBytes(data, v, ECC_M);
            }
        }
        if (len <= byteCapacity(6, ECC_L)) {
            return encodeBytes(data, 6, ECC_L);
        }
        for (int v = 7; v <= MAX_VERSION; v++) {
            if (len <= byteCapacity(v, ECC_M)) {
                return encodeBytes(data, v, ECC_M);
            }
        }
        for (int v = 7; v <= MAX_VERSION; v++) {
            if (len <= byteCapacity(v, ECC_L)) {
                return encodeBytes(data, v, ECC_L);
            }
        }
        throw new IllegalArgumentException("QR payload too long: " + len + " bytes (max 230)");
    }

    static QrCodeSvg encode(String text, int eccLevel) {
        if (eccLevel != ECC_L && eccLevel != ECC_M) {
            throw new IllegalArgumentException("Unsupported ECC level: " + eccLevel);
        }
        byte[] data = toUtf8Bytes(text);
        int len = data.length;
        for (int v = MIN_VERSION; v <= MAX_VERSION; v++) {
            if (len <= byteCapacity(v, eccLevel)) {
                return encodeBytes(data, v, eccLevel);
            }
        }
        throw new IllegalArgumentException("QR payload too long for ECC " + eccLevel + ": " + len);
    }

    static int byteCapacity(int version, int eccLevel) {
        int dataCodewords = totalDataCodewords(version, eccLevel);
        // Byte mode header for V1..V9 is 4-bit mode + 8-bit count = 12 bits;
        // floor((dataCodewords * 8 - 12) / 8) == dataCodewords - 2.
        return dataCodewords - 2;
    }

    private static int totalDataCodewords(int version, int eccLevel) {
        return TOTAL_CODEWORDS[version]
            - EC_CODEWORDS_PER_BLOCK[eccLevel][version] * NUM_EC_BLOCKS[eccLevel][version];
    }

    private static byte[] toUtf8Bytes(String text) {
        String s = (text != null) ? text : "";
        try {
            return s.getBytes("UTF-8");
        } catch (UnsupportedEncodingException e) {
            return s.getBytes();
        }
    }

    private static QrCodeSvg encodeBytes(byte[] data, int version, int eccLevel) {
        int dataCwCount = totalDataCodewords(version, eccLevel);
        byte[] dataCodewords = buildByteModeDataCodewords(data, dataCwCount);
        byte[] allCodewords = addEccAndInterleave(dataCodewords, version, eccLevel);

        int sz = version * 4 + 17;
        boolean[][] mods = new boolean[sz][sz];
        boolean[][] isFunc = new boolean[sz][sz];

        drawFunctionPatterns(mods, isFunc, version, eccLevel);
        drawCodewords(mods, isFunc, sz, allCodewords);

        int bestMask = 0;
        int bestPenalty = Integer.MAX_VALUE;
        for (int m = 0; m < 8; m++) {
            applyMask(mods, isFunc, sz, m);
            drawFormatBits(mods, isFunc, sz, eccLevel, m);
            int penalty = computePenaltyScore(mods, sz);
            if (penalty < bestPenalty) {
                bestPenalty = penalty;
                bestMask = m;
            }
            applyMask(mods, isFunc, sz, m); // XOR un-apply
        }

        applyMask(mods, isFunc, sz, bestMask);
        drawFormatBits(mods, isFunc, sz, eccLevel, bestMask);
        return new QrCodeSvg(version, eccLevel, bestMask, mods);
    }

    private static byte[] buildByteModeDataCodewords(byte[] data, int dataCwCount) {
        int maxBits = dataCwCount * 8;
        byte[] out = new byte[dataCwCount];
        int bitPos = 0;

        bitPos = appendBits(out, bitPos, 0x4, 4);        // Byte mode indicator 0100
        bitPos = appendBits(out, bitPos, data.length, 8);// 8-bit char count (V1..V9)
        for (int i = 0; i < data.length; i++) {
            bitPos = appendBits(out, bitPos, data[i] & 0xFF, 8);
        }

        // Terminator: up to 4 zero bits
        int termLen = maxBits - bitPos;
        if (termLen > 4) termLen = 4;
        if (termLen > 0) {
            bitPos = appendBits(out, bitPos, 0, termLen);
        }

        // Pad to byte boundary with 0 bits
        int rem = bitPos & 7;
        if (rem != 0) {
            bitPos += (8 - rem);
        }

        // Pad remaining codewords with alternating 0xEC, 0x11
        int bytePos = bitPos >>> 3;
        int padToggle = 0;
        while (bytePos < dataCwCount) {
            out[bytePos++] = (byte) ((padToggle == 0) ? 0xEC : 0x11);
            padToggle ^= 1;
        }
        return out;
    }

    private static int appendBits(byte[] buf, int bitPos, int val, int bitLen) {
        for (int i = bitLen - 1; i >= 0; i--) {
            if (((val >>> i) & 1) != 0) {
                buf[bitPos >>> 3] |= (byte) (1 << (7 - (bitPos & 7)));
            }
            bitPos++;
        }
        return bitPos;
    }

    private static byte[] addEccAndInterleave(byte[] data, int version, int eccLevel) {
        int numBlocks = NUM_EC_BLOCKS[eccLevel][version];
        int totalCw = TOTAL_CODEWORDS[version];
        int ecLen = EC_CODEWORDS_PER_BLOCK[eccLevel][version];
        int numShortBlocks = numBlocks - (totalCw % numBlocks);
        int shortBlockLen = totalCw / numBlocks;
        int shortDataLen = shortBlockLen - ecLen;

        byte[] rsDiv = rsComputeDivisor(ecLen);
        byte[][] blockData = new byte[numBlocks][];
        byte[][] blockEcc = new byte[numBlocks][];

        int off = 0;
        for (int b = 0; b < numBlocks; b++) {
            int dLen = shortDataLen + ((b < numShortBlocks) ? 0 : 1);
            byte[] bd = new byte[dLen];
            System.arraycopy(data, off, bd, 0, dLen);
            off += dLen;
            blockData[b] = bd;
            blockEcc[b] = rsComputeRemainder(bd, rsDiv);
        }

        byte[] result = new byte[totalCw];
        int outPos = 0;
        int maxDataLen = shortDataLen + ((numShortBlocks < numBlocks) ? 1 : 0);
        for (int i = 0; i < maxDataLen; i++) {
            for (int b = 0; b < numBlocks; b++) {
                if (i < blockData[b].length) {
                    result[outPos++] = blockData[b][i];
                }
            }
        }
        for (int i = 0; i < ecLen; i++) {
            for (int b = 0; b < numBlocks; b++) {
                result[outPos++] = blockEcc[b][i];
            }
        }
        return result;
    }

    private static byte[] rsComputeDivisor(int degree) {
        byte[] result = new byte[degree];
        result[degree - 1] = 1;
        int root = 1;
        for (int i = 0; i < degree; i++) {
            for (int j = 0; j < result.length; j++) {
                result[j] = (byte) gfMul(result[j] & 0xFF, root);
                if (j + 1 < result.length) {
                    result[j] ^= result[j + 1];
                }
            }
            root = gfMul(root, 0x02);
        }
        return result;
    }

    private static byte[] rsComputeRemainder(byte[] data, byte[] divisor) {
        int deg = divisor.length;
        byte[] rem = new byte[deg];
        for (int i = 0; i < data.length; i++) {
            int factor = (data[i] ^ rem[0]) & 0xFF;
            System.arraycopy(rem, 1, rem, 0, deg - 1);
            rem[deg - 1] = 0;
            for (int j = 0; j < deg; j++) {
                rem[j] ^= (byte) gfMul(divisor[j] & 0xFF, factor);
            }
        }
        return rem;
    }

    private static int gfMul(int x, int y) {
        int z = 0;
        for (int i = 7; i >= 0; i--) {
            z = (z << 1) ^ ((z >>> 7) * 0x11D);
            z ^= ((y >>> i) & 1) * x;
        }
        return z;
    }

    private static void setFunc(boolean[][] mods, boolean[][] isFunc, int x, int y, boolean dark) {
        mods[y][x] = dark;
        isFunc[y][x] = true;
    }

    private static void drawFunctionPatterns(boolean[][] mods, boolean[][] isFunc, int version, int eccLevel) {
        int sz = version * 4 + 17;

        // Timing patterns
        for (int i = 0; i < sz; i++) {
            boolean dark = ((i & 1) == 0);
            setFunc(mods, isFunc, 6, i, dark);
            setFunc(mods, isFunc, i, 6, dark);
        }

        // 3 Finder patterns + 1-module separators
        drawFinderPattern(mods, isFunc, sz, 3, 3);
        drawFinderPattern(mods, isFunc, sz, sz - 4, 3);
        drawFinderPattern(mods, isFunc, sz, 3, sz - 4);

        // Alignment patterns
        int[] ap = ALIGN_POS[version];
        int nAp = ap.length;
        for (int i = 0; i < nAp; i++) {
            for (int j = 0; j < nAp; j++) {
                if ((i == 0 && j == 0) || (i == 0 && j == nAp - 1) || (i == nAp - 1 && j == 0)) {
                    continue;
                }
                drawAlignmentPattern(mods, isFunc, ap[i], ap[j]);
            }
        }

        // Format bits (placeholder mask 0 marks all format cells & dark module as function)
        drawFormatBits(mods, isFunc, sz, eccLevel, 0);

        // Version information (Versions 7..9)
        if (version >= 7) {
            drawVersionBits(mods, isFunc, sz, version);
        }
    }

    private static void drawFinderPattern(boolean[][] mods, boolean[][] isFunc, int sz, int cx, int cy) {
        for (int dy = -4; dy <= 4; dy++) {
            for (int dx = -4; dx <= 4; dx++) {
                int x = cx + dx;
                int y = cy + dy;
                if (x >= 0 && x < sz && y >= 0 && y < sz) {
                    int adx = (dx < 0) ? -dx : dx;
                    int ady = (dy < 0) ? -dy : dy;
                    int dist = (adx > ady) ? adx : ady;
                    setFunc(mods, isFunc, x, y, dist != 2 && dist != 4);
                }
            }
        }
    }

    private static void drawAlignmentPattern(boolean[][] mods, boolean[][] isFunc, int cx, int cy) {
        for (int dy = -2; dy <= 2; dy++) {
            for (int dx = -2; dx <= 2; dx++) {
                int adx = (dx < 0) ? -dx : dx;
                int ady = (dy < 0) ? -dy : dy;
                int dist = (adx > ady) ? adx : ady;
                setFunc(mods, isFunc, cx + dx, cy + dy, dist != 1);
            }
        }
    }

    private static void drawFormatBits(boolean[][] mods, boolean[][] isFunc, int sz, int eccLevel, int mask) {
        int data = (ECC_FORMAT_BITS[eccLevel] << 3) | mask;
        int rem = data;
        for (int i = 0; i < 10; i++) {
            rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
        }
        int bits = ((data << 10) | rem) ^ 0x5412;

        // First copy around top-left finder
        for (int i = 0; i <= 5; i++) {
            setFunc(mods, isFunc, 8, i, ((bits >>> i) & 1) != 0);
        }
        setFunc(mods, isFunc, 8, 7, ((bits >>> 6) & 1) != 0);
        setFunc(mods, isFunc, 8, 8, ((bits >>> 7) & 1) != 0);
        setFunc(mods, isFunc, 7, 8, ((bits >>> 8) & 1) != 0);
        for (int i = 9; i < 15; i++) {
            setFunc(mods, isFunc, 14 - i, 8, ((bits >>> i) & 1) != 0);
        }

        // Second copy (top-right & bottom-left)
        for (int i = 0; i < 8; i++) {
            setFunc(mods, isFunc, sz - 1 - i, 8, ((bits >>> i) & 1) != 0);
        }
        for (int i = 8; i < 15; i++) {
            setFunc(mods, isFunc, 8, sz - 15 + i, ((bits >>> i) & 1) != 0);
        }
        // Always-dark module
        setFunc(mods, isFunc, 8, sz - 8, true);
    }

    private static void drawVersionBits(boolean[][] mods, boolean[][] isFunc, int sz, int version) {
        int rem = version;
        for (int i = 0; i < 12; i++) {
            rem = (rem << 1) ^ ((rem >>> 11) * 0x1F25);
        }
        int bits = (version << 12) | rem;
        for (int i = 0; i < 18; i++) {
            boolean bit = ((bits >>> i) & 1) != 0;
            int a = sz - 11 + (i % 3);
            int b = i / 3;
            setFunc(mods, isFunc, a, b, bit);
            setFunc(mods, isFunc, b, a, bit);
        }
    }

    private static void drawCodewords(boolean[][] mods, boolean[][] isFunc, int sz, byte[] data) {
        int bitIdx = 0;
        int totalBits = data.length * 8;
        for (int right = sz - 1; right >= 1; right -= 2) {
            if (right == 6) {
                right = 5;
            }
            for (int vert = 0; vert < sz; vert++) {
                for (int j = 0; j < 2; j++) {
                    int x = right - j;
                    boolean upward = (((right + 1) & 2) == 0);
                    int y = upward ? (sz - 1 - vert) : vert;
                    if (!isFunc[y][x]) {
                        boolean dark = false;
                        if (bitIdx < totalBits) {
                            dark = (((data[bitIdx >>> 3] & 0xFF) >>> (7 - (bitIdx & 7))) & 1) != 0;
                            bitIdx++;
                        }
                        mods[y][x] = dark;
                    }
                }
            }
        }
    }

    private static void applyMask(boolean[][] mods, boolean[][] isFunc, int sz, int mask) {
        for (int y = 0; y < sz; y++) {
            for (int x = 0; x < sz; x++) {
                if (isFunc[y][x]) continue;
                boolean invert;
                switch (mask) {
                    case 0: invert = ((x + y) % 2) == 0; break;
                    case 1: invert = (y % 2) == 0; break;
                    case 2: invert = (x % 3) == 0; break;
                    case 3: invert = ((x + y) % 3) == 0; break;
                    case 4: invert = (((x / 3) + (y / 2)) % 2) == 0; break;
                    case 5: invert = (((x * y) % 2) + ((x * y) % 3)) == 0; break;
                    case 6: invert = ((((x * y) % 2) + ((x * y) % 3)) % 2) == 0; break;
                    default: invert = ((((x + y) % 2) + ((x * y) % 3)) % 2) == 0; break;
                }
                if (invert) {
                    mods[y][x] = !mods[y][x];
                }
            }
        }
    }

    private static int computePenaltyScore(boolean[][] mods, int sz) {
        int score = 0;
        int[] runHist = new int[7];

        // N1 + N3 on rows
        for (int y = 0; y < sz; y++) {
            boolean runColor = false;
            int runX = 0;
            for (int k = 0; k < 7; k++) runHist[k] = 0;
            for (int x = 0; x < sz; x++) {
                if (mods[y][x] == runColor) {
                    runX++;
                    if (runX == 5) {
                        score += PENALTY_N1;
                    } else if (runX > 5) {
                        score++;
                    }
                } else {
                    finderPenaltyAddHistory(runX, runHist, sz);
                    if (!runColor) {
                        score += finderPenaltyCountPatterns(runHist) * PENALTY_N3;
                    }
                    runColor = mods[y][x];
                    runX = 1;
                }
            }
            score += finderPenaltyTerminateAndCount(runColor, runX, runHist, sz) * PENALTY_N3;
        }

        // N1 + N3 on columns
        for (int x = 0; x < sz; x++) {
            boolean runColor = false;
            int runY = 0;
            for (int k = 0; k < 7; k++) runHist[k] = 0;
            for (int y = 0; y < sz; y++) {
                if (mods[y][x] == runColor) {
                    runY++;
                    if (runY == 5) {
                        score += PENALTY_N1;
                    } else if (runY > 5) {
                        score++;
                    }
                } else {
                    finderPenaltyAddHistory(runY, runHist, sz);
                    if (!runColor) {
                        score += finderPenaltyCountPatterns(runHist) * PENALTY_N3;
                    }
                    runColor = mods[y][x];
                    runY = 1;
                }
            }
            score += finderPenaltyTerminateAndCount(runColor, runY, runHist, sz) * PENALTY_N3;
        }

        // N2: 2x2 blocks of same color
        for (int y = 0; y < sz - 1; y++) {
            for (int x = 0; x < sz - 1; x++) {
                boolean c = mods[y][x];
                if (c == mods[y][x + 1] && c == mods[y + 1][x] && c == mods[y + 1][x + 1]) {
                    score += PENALTY_N2;
                }
            }
        }

        // N4: balance of dark vs light modules
        int dark = 0;
        for (int y = 0; y < sz; y++) {
            for (int x = 0; x < sz; x++) {
                if (mods[y][x]) dark++;
            }
        }
        int total = sz * sz;
        int diff = dark * 20 - total * 10;
        if (diff < 0) diff = -diff;
        int k = ((diff + total - 1) / total) - 1;
        if (k > 0) {
            score += k * PENALTY_N4;
        }
        return score;
    }

    private static void finderPenaltyAddHistory(int curRunLen, int[] hist, int sz) {
        if (hist[0] == 0) {
            curRunLen += sz;
        }
        for (int i = 6; i >= 1; i--) {
            hist[i] = hist[i - 1];
        }
        hist[0] = curRunLen;
    }

    private static int finderPenaltyCountPatterns(int[] hist) {
        int n = hist[1];
        if (n <= 0) return 0;
        boolean core = (hist[2] == n && hist[3] == n * 3 && hist[4] == n && hist[5] == n);
        if (!core) return 0;
        int cnt = 0;
        if (hist[0] >= n * 4 && hist[6] >= n) cnt++;
        if (hist[6] >= n * 4 && hist[0] >= n) cnt++;
        return cnt;
    }

    private static int finderPenaltyTerminateAndCount(boolean curRunColor, int curRunLen, int[] hist, int sz) {
        if (curRunColor) {
            finderPenaltyAddHistory(curRunLen, hist, sz);
            curRunLen = 0;
        }
        curRunLen += sz;
        finderPenaltyAddHistory(curRunLen, hist, sz);
        return finderPenaltyCountPatterns(hist);
    }

    /**
     * Renders a compact, crisp inline SVG using horizontal run-length merged path segments.
     */
    String toSvg(int border, int pixelSize) {
        int b = (border >= 0) ? border : 4;
        int viewSize = size + b * 2;
        StringBuffer sb = new StringBuffer(4096);
        sb.append("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 ");
        sb.append(viewSize).append(' ').append(viewSize).append('"');
        if (pixelSize > 0) {
            sb.append(" width=\"").append(pixelSize).append("\" height=\"").append(pixelSize).append('"');
        }
        sb.append(" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"Huawei HiCar Pairing QR Code\">");
        sb.append("<rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/>");
        sb.append("<path fill=\"#000000\" d=\"");
        for (int y = 0; y < size; y++) {
            int x = 0;
            while (x < size) {
                if (!modules[y][x]) {
                    x++;
                    continue;
                }
                int run = 1;
                while (x + run < size && modules[y][x + run]) {
                    run++;
                }
                sb.append('M').append(x + b).append(',').append(y + b)
                  .append('h').append(run).append("v1h-").append(run).append('z');
                x += run;
            }
        }
        sb.append("\"/></svg>");
        return sb.toString();
    }
}
