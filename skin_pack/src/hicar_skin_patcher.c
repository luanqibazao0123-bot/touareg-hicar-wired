/*
 * hicar_skin_patcher.c - Incremental In-Place P2878 skin3 MCF & i18n Patcher
 *
 * Target: VW Touareg CR7 (MH2p_CN_VWG36_P2878 / QNX 6.6 ARMv7 softfp) & Host C11.
 * Zero external library dependencies (links ONLY libc.so.3 on QNX 6.6).
 *
 * Guarantees:
 *   1. Hard-coded allowlist of strictly the 11 MirrorLink-exclusive physical MCF IDs:
 *      {1492, 2269, 2273, 2397, 2401, 2402, 2652, 2674, 2675, 2933, 2934}.
 *      All other 3,430 MCF blocks (including ICCOA CarLink's 11 CarLife blocks,
 *      Apple CarPlay's 14 blocks, Android Auto's 12 blocks, and MirrorLink's
 *      logo-free glow rings 2932/2673) are streamed 100% byte-for-byte verbatim!
 *   2. Low-memory streaming (< 512 KB RAM on 37 MB images.mcf).
 *   3. Full 5-CRC32 integrity verification (hdr, toc_hdr, toc_tail, and all 3,441
 *      blocks' img_hdr & img_tail) on BOTH input and output MCF files.
 *   4. Equal-length incremental UTF-16LE i18n (.res) apply & restore with exact
 *      file-size & per-offset pre-check (100% preserves ICCOA CarLink text edits!).
 */

#ifdef _WIN32
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#endif

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PATCHER_VERSION "1.0.0"

/* QNX 6.6 ARMv7 softfp EABI memory shims (zero undefined __aeabi_mem* symbols) */
#if defined(__QNX__) || defined(__QNXNTO__)
#define SKIN_EABI __attribute__((visibility("hidden"), used))
static void *(*volatile skin_mc_)(void *, const void *, size_t) = memcpy;
static void *(*volatile skin_mm_)(void *, const void *, size_t) = memmove;
static void *(*volatile skin_ms_)(void *, int, size_t) = memset;
SKIN_EABI void __aeabi_memcpy(void *d, const void *s, size_t n)  { skin_mc_(d, s, n); }
SKIN_EABI void __aeabi_memcpy4(void *d, const void *s, size_t n) { skin_mc_(d, s, n); }
SKIN_EABI void __aeabi_memcpy8(void *d, const void *s, size_t n) { skin_mc_(d, s, n); }
SKIN_EABI void __aeabi_memmove(void *d, const void *s, size_t n)  { skin_mm_(d, s, n); }
SKIN_EABI void __aeabi_memmove4(void *d, const void *s, size_t n) { skin_mm_(d, s, n); }
SKIN_EABI void __aeabi_memmove8(void *d, const void *s, size_t n) { skin_mm_(d, s, n); }
SKIN_EABI void __aeabi_memset(void *d, size_t n, int c)  { skin_ms_(d, c, n); }
SKIN_EABI void __aeabi_memset4(void *d, size_t n, int c) { skin_ms_(d, c, n); }
SKIN_EABI void __aeabi_memset8(void *d, size_t n, int c) { skin_ms_(d, c, n); }
SKIN_EABI void __aeabi_memclr(void *d, size_t n)  { skin_ms_(d, 0, n); }
SKIN_EABI void __aeabi_memclr4(void *d, size_t n) { skin_ms_(d, 0, n); }
SKIN_EABI void __aeabi_memclr8(void *d, size_t n) { skin_ms_(d, 0, n); }
#endif

static const uint8_t MCF_MAGIC[8] = { 0x89u, 'M', 'C', 'F', '\r', '\n', 0x1Au, '\n' };
static const uint8_t HMCF_MAGIC[4] = { 'H', 'M', 'C', 'F' };
static const uint8_t HRES_MAGIC[4] = { 'H', 'R', 'E', 'S' };

#define MCF_EXPECTED_ENTRIES 3441u
#define ML_TARGET_COUNT      11u
#define MAX_BLOCK_SIZE       (4u * 1024u * 1024u)
#define MAX_RES_FILE_SIZE    (4u * 1024u * 1024u)

/* Strictly audited 11 MirrorLink-exclusive logo physical MCF IDs (sorted). */
static const uint32_t ALLOWED_ML_IDS[ML_TARGET_COUNT] = {
    1492u, 2269u, 2273u, 2397u, 2401u, 2402u, 2652u, 2674u, 2675u, 2933u, 2934u
};

/* ------------------------------------------------------------------------- */
/* IEEE 802.3 CRC32 (matches zlib.crc32)                                     */
/* ------------------------------------------------------------------------- */

static uint32_t g_crc_table[256];
static int g_crc_ready = 0;

static void crc32_init(void) {
    if (g_crc_ready) return;
    for (uint32_t i = 0u; i < 256u; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++) {
            c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        }
        g_crc_table[i] = c;
    }
    g_crc_ready = 1;
}

static uint32_t crc32_update(uint32_t crc, const uint8_t *buf, size_t len) {
    crc32_init();
    uint32_t c = crc ^ 0xFFFFFFFFu;
    for (size_t i = 0u; i < len; i++) {
        c = g_crc_table[(c ^ buf[i]) & 0xFFu] ^ (c >> 8);
    }
    return c ^ 0xFFFFFFFFu;
}

static uint32_t crc32_buf(const uint8_t *buf, size_t len) {
    return crc32_update(0u, buf, len);
}

/* ------------------------------------------------------------------------- */
/* Unaligned-safe Little-Endian Helpers                                      */
/* ------------------------------------------------------------------------- */

static uint16_t rd_u16le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_u32le(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static void wr_u32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static int allowed_ml_index(uint32_t eid) {
    for (uint32_t i = 0u; i < ML_TARGET_COUNT; i++) {
        if (ALLOWED_ML_IDS[i] == eid) return (int)i;
    }
    return -1;
}

static int read_exact(FILE *fp, uint8_t *buf, size_t len) {
    size_t got = 0u;
    while (got < len) {
        size_t r = fread(buf + got, 1u, len - got, fp);
        if (r == 0u) return -1;
        got += r;
    }
    return 0;
}

static int write_exact(FILE *fp, const uint8_t *buf, size_t len) {
    size_t sent = 0u;
    while (sent < len) {
        size_t w = fwrite(buf + sent, 1u, len - sent, fp);
        if (w == 0u) return -1;
        sent += w;
    }
    return 0;
}

static int file_size_u32(FILE *fp, uint32_t *out_sz) {
    if (fseek(fp, 0, SEEK_END) != 0) return -1;
    long sz = ftell(fp);
    if (sz < 0 || (unsigned long)sz > 0x7FFFFFFFUL) return -1;
    if (fseek(fp, 0, SEEK_SET) != 0) return -1;
    *out_sz = (uint32_t)sz;
    return 0;
}

/* ------------------------------------------------------------------------- */
/* MCF Block & Header Verification                                           */
/* ------------------------------------------------------------------------- */

typedef struct {
    uint8_t  tag[4];
    uint32_t eid;
    uint32_t off;
    uint32_t sz;
} mcf_toc_entry_t;

typedef struct {
    uint8_t          hdr[0x34];
    uint32_t         num_entries;
    uint32_t         toc_end;
    uint32_t         file_size;
    mcf_toc_entry_t *entries;
} mcf_index_t;

static void mcf_index_free(mcf_index_t *idx) {
    if (idx && idx->entries) {
        free(idx->entries);
        idx->entries = NULL;
    }
}

static int validate_mcf_block(const uint8_t *blk, uint32_t sz, uint32_t expected_eid) {
    if (sz < 44u || (sz % 4u) != 0u) {
        fprintf(stderr, "ERROR: MCF block id=%u invalid size=%u\n", expected_eid, sz);
        return -1;
    }
    if (memcmp(blk, "IMG ", 4u) != 0) {
        fprintf(stderr, "ERROR: MCF block id=%u bad magic\n", expected_eid);
        return -1;
    }
    uint32_t bid = rd_u32le(blk + 4u);
    uint32_t f3  = rd_u32le(blk + 12u);
    if (bid != expected_eid) {
        fprintf(stderr, "ERROR: MCF block id mismatch (blk=%u != toc=%u)\n", bid, expected_eid);
        return -1;
    }
    if (sz != f3 + 40u) {
        fprintf(stderr, "ERROR: MCF block id=%u size=%u != f3(%u)+40\n", expected_eid, sz, f3);
        return -1;
    }
    uint32_t ih = rd_u32le(blk + 0x18u);
    uint32_t calc_ih = crc32_buf(blk, 0x18u);
    if (ih != calc_ih) {
        fprintf(stderr, "ERROR: MCF block id=%u img_hdr_crc mismatch (file=0x%08x calc=0x%08x)\n",
                expected_eid, ih, calc_ih);
        return -1;
    }
    uint32_t it = rd_u32le(blk + sz - 4u);
    uint32_t calc_it = crc32_buf(blk + 0x1Cu, sz - 0x20u);
    if (it != calc_it) {
        fprintf(stderr, "ERROR: MCF block id=%u img_tail_crc mismatch (file=0x%08x calc=0x%08x)\n",
                expected_eid, it, calc_it);
        return -1;
    }
    return 0;
}

static int mcf_parse_index(FILE *fp, mcf_index_t *idx) {
    memset(idx, 0, sizeof(*idx));
    if (file_size_u32(fp, &idx->file_size) != 0 || idx->file_size < 0x40u) {
        fprintf(stderr, "ERROR: cannot stat MCF file or file too small\n");
        return -1;
    }
    if (read_exact(fp, idx->hdr, 0x34u) != 0) {
        fprintf(stderr, "ERROR: failed reading MCF header\n");
        return -1;
    }
    if (memcmp(idx->hdr, MCF_MAGIC, 8u) != 0) {
        fprintf(stderr, "ERROR: invalid MCF magic\n");
        return -1;
    }
    uint32_t hdr_crc = rd_u32le(idx->hdr + 0x10u);
    uint32_t calc_hdr_crc = crc32_buf(idx->hdr, 0x10u);
    if (hdr_crc != calc_hdr_crc) {
        fprintf(stderr, "ERROR: hdr_crc mismatch (file=0x%08x calc=0x%08x)\n", hdr_crc, calc_hdr_crc);
        return -1;
    }
    if (memcmp(idx->hdr + 0x14u, "TOC ", 4u) != 0) {
        fprintf(stderr, "ERROR: invalid TOC magic\n");
        return -1;
    }
    uint32_t toc_hdr_crc = rd_u32le(idx->hdr + 0x2Cu);
    uint32_t calc_toc_hdr_crc = crc32_buf(idx->hdr + 0x14u, 0x18u);
    if (toc_hdr_crc != calc_toc_hdr_crc) {
        fprintf(stderr, "ERROR: toc_hdr_crc mismatch (file=0x%08x calc=0x%08x)\n",
                toc_hdr_crc, calc_toc_hdr_crc);
        return -1;
    }

    idx->num_entries = rd_u32le(idx->hdr + 0x30u);
    if (idx->num_entries != MCF_EXPECTED_ENTRIES) {
        fprintf(stderr, "ERROR: unexpected MCF entry count %u (expected %u for P2878 skin3)\n",
                idx->num_entries, MCF_EXPECTED_ENTRIES);
        return -1;
    }
    uint32_t toc_bytes = idx->num_entries * 16u;
    idx->toc_end = 0x34u + toc_bytes;
    if (idx->toc_end + 4u > idx->file_size) {
        fprintf(stderr, "ERROR: MCF truncated inside TOC\n");
        return -1;
    }

    uint8_t *raw_toc = (uint8_t *)malloc(toc_bytes + 4u);
    if (!raw_toc) {
        fprintf(stderr, "ERROR: OOM allocating TOC (%u B)\n", toc_bytes + 4u);
        return -1;
    }
    if (read_exact(fp, raw_toc, toc_bytes + 4u) != 0) {
        free(raw_toc);
        fprintf(stderr, "ERROR: failed reading MCF TOC\n");
        return -1;
    }

    uint32_t crc = crc32_update(0u, idx->hdr + 0x30u, 4u);
    crc = crc32_update(crc, raw_toc, toc_bytes);
    uint32_t file_toc_tail_crc = rd_u32le(raw_toc + toc_bytes);
    if (crc != file_toc_tail_crc) {
        free(raw_toc);
        fprintf(stderr, "ERROR: toc_tail_crc mismatch (file=0x%08x calc=0x%08x)\n",
                file_toc_tail_crc, crc);
        return -1;
    }

    idx->entries = (mcf_toc_entry_t *)malloc(idx->num_entries * sizeof(mcf_toc_entry_t));
    if (!idx->entries) {
        free(raw_toc);
        fprintf(stderr, "ERROR: OOM allocating TOC index\n");
        return -1;
    }

    uint32_t expected_off = idx->toc_end + 4u;
    for (uint32_t i = 0u; i < idx->num_entries; i++) {
        const uint8_t *p = raw_toc + i * 16u;
        memcpy(idx->entries[i].tag, p, 4u);
        idx->entries[i].eid = rd_u32le(p + 4u);
        idx->entries[i].off = rd_u32le(p + 8u);
        idx->entries[i].sz  = rd_u32le(p + 12u);

        if (memcmp(idx->entries[i].tag, "IMG ", 4u) != 0) {
            fprintf(stderr, "ERROR: TOC[%u] bad tag\n", i);
            free(raw_toc);
            mcf_index_free(idx);
            return -1;
        }
        if (idx->entries[i].off != expected_off ||
            (idx->entries[i].off % 4u) != 0u ||
            (idx->entries[i].sz % 4u) != 0u ||
            idx->entries[i].sz < 44u ||
            idx->entries[i].sz > MAX_BLOCK_SIZE ||
            idx->entries[i].off + idx->entries[i].sz > idx->file_size) {
            fprintf(stderr, "ERROR: TOC[%u] (id=%u) invalid layout off=0x%x sz=%u expected=0x%x\n",
                    i, idx->entries[i].eid, idx->entries[i].off, idx->entries[i].sz, expected_off);
            free(raw_toc);
            mcf_index_free(idx);
            return -1;
        }
        expected_off += idx->entries[i].sz;
    }
    free(raw_toc);

    if (expected_off != idx->file_size) {
        fprintf(stderr, "ERROR: MCF trailing garbage (expected_end=%u != file_size=%u)\n",
                expected_off, idx->file_size);
        mcf_index_free(idx);
        return -1;
    }
    return 0;
}

static int verify_mcf_file(const char *path, int quiet) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open MCF '%s': %s\n", path, strerror(errno));
        return -1;
    }
    mcf_index_t idx;
    if (mcf_parse_index(fp, &idx) != 0) {
        fclose(fp);
        return -1;
    }

    uint32_t max_sz = 0u;
    for (uint32_t i = 0u; i < idx.num_entries; i++) {
        if (idx.entries[i].sz > max_sz) max_sz = idx.entries[i].sz;
    }
    uint8_t *buf = (uint8_t *)malloc(max_sz);
    if (!buf) {
        fprintf(stderr, "ERROR: OOM allocating verify block buffer (%u B)\n", max_sz);
        mcf_index_free(&idx);
        fclose(fp);
        return -1;
    }

    uint32_t found_ml = 0u;
    for (uint32_t i = 0u; i < idx.num_entries; i++) {
        if (read_exact(fp, buf, idx.entries[i].sz) != 0) {
            fprintf(stderr, "ERROR: read failure at block %u (id=%u)\n", i, idx.entries[i].eid);
            free(buf);
            mcf_index_free(&idx);
            fclose(fp);
            return -1;
        }
        if (validate_mcf_block(buf, idx.entries[i].sz, idx.entries[i].eid) != 0) {
            free(buf);
            mcf_index_free(&idx);
            fclose(fp);
            return -1;
        }
        if (allowed_ml_index(idx.entries[i].eid) >= 0) {
            found_ml++;
        }
    }

    free(buf);
    if (found_ml != ML_TARGET_COUNT) {
        fprintf(stderr, "ERROR: expected %u MirrorLink MCF targets, found %u\n",
                ML_TARGET_COUNT, found_ml);
        mcf_index_free(&idx);
        fclose(fp);
        return -1;
    }

    if (!quiet) {
        printf("[MCF VERIFY OK] %s size=%u B entries=%u ml_targets=%u/11 all 5x CRC32 PASS\n",
               path, idx.file_size, idx.num_entries, found_ml);
    }
    mcf_index_free(&idx);
    fclose(fp);
    return 0;
}

/* ------------------------------------------------------------------------- */
/* HMCF Block Bundle Load / Extract / Incremental Apply                      */
/* ------------------------------------------------------------------------- */

typedef struct {
    uint32_t eid;
    uint32_t sz;
    uint8_t *data;
} patch_block_t;

typedef struct {
    patch_block_t blocks[ML_TARGET_COUNT];
    int           present[ML_TARGET_COUNT];
} hmcf_bundle_t;

static void hmcf_free(hmcf_bundle_t *b) {
    if (!b) return;
    for (uint32_t i = 0u; i < ML_TARGET_COUNT; i++) {
        if (b->blocks[i].data) {
            free(b->blocks[i].data);
            b->blocks[i].data = NULL;
        }
        b->present[i] = 0;
    }
}

static int hmcf_load(const char *path, hmcf_bundle_t *out) {
    memset(out, 0, sizeof(*out));
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open HMCF bundle '%s': %s\n", path, strerror(errno));
        return -1;
    }
    uint32_t fsz = 0u;
    if (file_size_u32(fp, &fsz) != 0 || fsz < 16u || fsz > 16u * 1024u * 1024u) {
        fprintf(stderr, "ERROR: invalid HMCF bundle size (%u B)\n", fsz);
        fclose(fp);
        return -1;
    }
    uint8_t *raw = (uint8_t *)malloc(fsz);
    if (!raw) {
        fprintf(stderr, "ERROR: OOM reading HMCF bundle (%u B)\n", fsz);
        fclose(fp);
        return -1;
    }
    if (read_exact(fp, raw, fsz) != 0) {
        free(raw);
        fclose(fp);
        fprintf(stderr, "ERROR: failed reading HMCF bundle\n");
        return -1;
    }
    fclose(fp);

    if (memcmp(raw, HMCF_MAGIC, 4u) != 0) {
        free(raw);
        fprintf(stderr, "ERROR: bad HMCF magic\n");
        return -1;
    }
    uint32_t ver   = rd_u32le(raw + 4u);
    uint32_t cnt   = rd_u32le(raw + 8u);
    uint32_t pcrc  = rd_u32le(raw + 12u);
    uint32_t calc  = crc32_buf(raw + 16u, fsz - 16u);
    if (ver != 1u || cnt != ML_TARGET_COUNT || pcrc != calc) {
        free(raw);
        fprintf(stderr, "ERROR: HMCF header/CRC check failed (ver=%u cnt=%u crc=0x%08x calc=0x%08x)\n",
                ver, cnt, pcrc, calc);
        return -1;
    }

    uint32_t pos = 16u;
    for (uint32_t i = 0u; i < cnt; i++) {
        if (pos + 8u > fsz) {
            free(raw);
            hmcf_free(out);
            fprintf(stderr, "ERROR: HMCF truncated at record %u\n", i);
            return -1;
        }
        uint32_t eid = rd_u32le(raw + pos);
        uint32_t bsz = rd_u32le(raw + pos + 4u);
        pos += 8u;
        int slot = allowed_ml_index(eid);
        if (slot < 0) {
            free(raw);
            hmcf_free(out);
            fprintf(stderr, "SAFETY ABORT: HMCF contains forbidden non-MirrorLink MCF ID=%u!\n", eid);
            return -1;
        }
        if (out->present[slot]) {
            free(raw);
            hmcf_free(out);
            fprintf(stderr, "ERROR: HMCF duplicate MCF ID=%u\n", eid);
            return -1;
        }
        if (bsz < 44u || (bsz % 4u) != 0u || pos + bsz > fsz) {
            free(raw);
            hmcf_free(out);
            fprintf(stderr, "ERROR: HMCF invalid block size=%u for id=%u\n", bsz, eid);
            return -1;
        }
        if (validate_mcf_block(raw + pos, bsz, eid) != 0) {
            free(raw);
            hmcf_free(out);
            return -1;
        }
        out->blocks[slot].eid = eid;
        out->blocks[slot].sz  = bsz;
        out->blocks[slot].data = (uint8_t *)malloc(bsz);
        if (!out->blocks[slot].data) {
            free(raw);
            hmcf_free(out);
            fprintf(stderr, "ERROR: OOM allocating patch block\n");
            return -1;
        }
        memcpy(out->blocks[slot].data, raw + pos, bsz);
        out->present[slot] = 1;
        pos += bsz;
    }
    free(raw);

    if (pos != fsz) {
        hmcf_free(out);
        fprintf(stderr, "ERROR: HMCF trailing bytes (%u != %u)\n", pos, fsz);
        return -1;
    }
    for (uint32_t i = 0u; i < ML_TARGET_COUNT; i++) {
        if (!out->present[i]) {
            hmcf_free(out);
            fprintf(stderr, "ERROR: HMCF missing MirrorLink MCF ID=%u\n", ALLOWED_ML_IDS[i]);
            return -1;
        }
    }
    return 0;
}

static int cmd_extract_mcf(const char *src_mcf, const char *out_hmcf) {
    FILE *fp = fopen(src_mcf, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open '%s': %s\n", src_mcf, strerror(errno));
        return -1;
    }
    mcf_index_t idx;
    if (mcf_parse_index(fp, &idx) != 0) {
        fclose(fp);
        return -1;
    }

    hmcf_bundle_t bun;
    memset(&bun, 0, sizeof(bun));
    uint32_t payload_sz = 0u;

    for (uint32_t i = 0u; i < idx.num_entries; i++) {
        int slot = allowed_ml_index(idx.entries[i].eid);
        if (slot < 0) continue;
        if (fseek(fp, (long)idx.entries[i].off, SEEK_SET) != 0) {
            fprintf(stderr, "ERROR: fseek failed on id=%u\n", idx.entries[i].eid);
            hmcf_free(&bun);
            mcf_index_free(&idx);
            fclose(fp);
            return -1;
        }
        uint32_t bsz = idx.entries[i].sz;
        uint8_t *data = (uint8_t *)malloc(bsz);
        if (!data || read_exact(fp, data, bsz) != 0 ||
            validate_mcf_block(data, bsz, idx.entries[i].eid) != 0) {
            free(data);
            hmcf_free(&bun);
            mcf_index_free(&idx);
            fclose(fp);
            return -1;
        }
        bun.blocks[slot].eid  = idx.entries[i].eid;
        bun.blocks[slot].sz   = bsz;
        bun.blocks[slot].data = data;
        bun.present[slot] = 1;
        payload_sz += 8u + bsz;
    }
    mcf_index_free(&idx);
    fclose(fp);

    for (uint32_t i = 0u; i < ML_TARGET_COUNT; i++) {
        if (!bun.present[i]) {
            fprintf(stderr, "ERROR: source MCF missing MirrorLink ID=%u\n", ALLOWED_ML_IDS[i]);
            hmcf_free(&bun);
            return -1;
        }
    }

    uint8_t *payload = (uint8_t *)malloc(payload_sz);
    if (!payload) {
        hmcf_free(&bun);
        fprintf(stderr, "ERROR: OOM building HMCF payload\n");
        return -1;
    }
    uint32_t pos = 0u;
    for (uint32_t i = 0u; i < ML_TARGET_COUNT; i++) {
        wr_u32le(payload + pos, bun.blocks[i].eid);
        wr_u32le(payload + pos + 4u, bun.blocks[i].sz);
        memcpy(payload + pos + 8u, bun.blocks[i].data, bun.blocks[i].sz);
        pos += 8u + bun.blocks[i].sz;
    }
    uint32_t pcrc = crc32_buf(payload, payload_sz);

    uint8_t hdr[16];
    memcpy(hdr, HMCF_MAGIC, 4u);
    wr_u32le(hdr + 4u, 1u);
    wr_u32le(hdr + 8u, ML_TARGET_COUNT);
    wr_u32le(hdr + 12u, pcrc);

    FILE *ofp = fopen(out_hmcf, "wb");
    if (!ofp) {
        free(payload);
        hmcf_free(&bun);
        fprintf(stderr, "ERROR: cannot write '%s': %s\n", out_hmcf, strerror(errno));
        return -1;
    }
    int werr = (write_exact(ofp, hdr, 16u) != 0 || write_exact(ofp, payload, payload_sz) != 0);
    if (fclose(ofp) != 0) werr = 1;
    free(payload);
    hmcf_free(&bun);
    if (werr) {
        (void)remove(out_hmcf);
        fprintf(stderr, "ERROR: failed writing HMCF '%s'\n", out_hmcf);
        return -1;
    }

    printf("[HMCF EXTRACT OK] %s -> %s (%u blocks, %u B, crc=0x%08x)\n",
           src_mcf, out_hmcf, ML_TARGET_COUNT, 16u + payload_sz, pcrc);
    return 0;
}

static int cmd_apply_mcf(const char *in_mcf, const char *in_hmcf, const char *out_mcf) {
    hmcf_bundle_t bun;
    if (hmcf_load(in_hmcf, &bun) != 0) {
        return -1;
    }

    FILE *ifp = fopen(in_mcf, "rb");
    if (!ifp) {
        hmcf_free(&bun);
        fprintf(stderr, "ERROR: cannot open input MCF '%s': %s\n", in_mcf, strerror(errno));
        return -1;
    }
    mcf_index_t idx;
    if (mcf_parse_index(ifp, &idx) != 0) {
        fclose(ifp);
        hmcf_free(&bun);
        return -1;
    }

    /* Build new TOC with recomputed contiguous 4-byte-aligned offsets */
    uint32_t toc_bytes = idx.num_entries * 16u;
    uint8_t *new_toc = (uint8_t *)malloc(toc_bytes);
    if (!new_toc) {
        mcf_index_free(&idx);
        fclose(ifp);
        hmcf_free(&bun);
        fprintf(stderr, "ERROR: OOM allocating new TOC\n");
        return -1;
    }

    uint32_t cur_off = idx.toc_end + 4u;
    uint32_t max_blk_sz = 0u;
    uint32_t replaced_count = 0u;
    for (uint32_t i = 0u; i < idx.num_entries; i++) {
        uint32_t eid = idx.entries[i].eid;
        uint32_t bsz = idx.entries[i].sz;
        if (bsz > max_blk_sz) max_blk_sz = bsz;
        int slot = allowed_ml_index(eid);
        uint32_t out_sz = (slot >= 0) ? bun.blocks[slot].sz : bsz;
        if (slot >= 0) replaced_count++;

        uint8_t *p = new_toc + i * 16u;
        memcpy(p, idx.entries[i].tag, 4u);
        wr_u32le(p + 4u, eid);
        wr_u32le(p + 8u, cur_off);
        wr_u32le(p + 12u, out_sz);
        cur_off += out_sz;
    }

    if (replaced_count != ML_TARGET_COUNT) {
        fprintf(stderr, "ERROR: expected %u target blocks in input MCF, found %u\n",
                ML_TARGET_COUNT, replaced_count);
        free(new_toc);
        mcf_index_free(&idx);
        fclose(ifp);
        hmcf_free(&bun);
        return -1;
    }

    uint8_t out_hdr[0x34];
    memcpy(out_hdr, idx.hdr, 0x34u);
    wr_u32le(out_hdr + 0x10u, crc32_buf(out_hdr, 0x10u));
    wr_u32le(out_hdr + 0x2Cu, crc32_buf(out_hdr + 0x14u, 0x18u));

    uint32_t toc_tail_crc = crc32_update(0u, out_hdr + 0x30u, 4u);
    toc_tail_crc = crc32_update(toc_tail_crc, new_toc, toc_bytes);
    uint8_t toc_tail_buf[4];
    wr_u32le(toc_tail_buf, toc_tail_crc);

    uint8_t *blk_buf = (uint8_t *)malloc(max_blk_sz);
    if (!blk_buf) {
        free(new_toc);
        mcf_index_free(&idx);
        fclose(ifp);
        hmcf_free(&bun);
        fprintf(stderr, "ERROR: OOM allocating stream buffer (%u B)\n", max_blk_sz);
        return -1;
    }

    FILE *ofp = fopen(out_mcf, "wb");
    if (!ofp) {
        free(blk_buf);
        free(new_toc);
        mcf_index_free(&idx);
        fclose(ifp);
        hmcf_free(&bun);
        fprintf(stderr, "ERROR: cannot create output MCF '%s': %s\n", out_mcf, strerror(errno));
        return -1;
    }

    int err = 0;
    if (write_exact(ofp, out_hdr, 0x34u) != 0 ||
        write_exact(ofp, new_toc, toc_bytes) != 0 ||
        write_exact(ofp, toc_tail_buf, 4u) != 0) {
        err = 1;
    }

    for (uint32_t i = 0u; !err && i < idx.num_entries; i++) {
        uint32_t eid = idx.entries[i].eid;
        uint32_t bsz = idx.entries[i].sz;
        if (read_exact(ifp, blk_buf, bsz) != 0) {
            fprintf(stderr, "ERROR: input MCF read failed at id=%u\n", eid);
            err = 1;
            break;
        }
        if (validate_mcf_block(blk_buf, bsz, eid) != 0) {
            err = 1;
            break;
        }

        int slot = allowed_ml_index(eid);
        if (slot >= 0) {
            /* Assert exact pixel metadata (w, h, fmt, flg) identity before replacing! */
            const uint8_t *nb = bun.blocks[slot].data;
            uint16_t ow = rd_u16le(blk_buf + 0x1Cu), nw = rd_u16le(nb + 0x1Cu);
            uint16_t oh = rd_u16le(blk_buf + 0x1Eu), nh = rd_u16le(nb + 0x1Eu);
            uint16_t of = rd_u16le(blk_buf + 0x20u), nf = rd_u16le(nb + 0x20u);
            uint16_t og = rd_u16le(blk_buf + 0x22u), ng = rd_u16le(nb + 0x22u);
            if (ow != nw || oh != nh || of != nf || og != ng) {
                fprintf(stderr,
                        "SAFETY ABORT: MCF[%u] metadata mismatch live=(%ux%u fmt=0x%04x flg=0x%04x) "
                        "vs patch=(%ux%u fmt=0x%04x flg=0x%04x)\n",
                        eid, ow, oh, of, og, nw, nh, nf, ng);
                err = 1;
                break;
            }
            if (write_exact(ofp, nb, bun.blocks[slot].sz) != 0) {
                fprintf(stderr, "ERROR: write failed on patched block id=%u\n", eid);
                err = 1;
                break;
            }
        } else {
            /* Stream all 3,430 non-MirrorLink blocks 100% byte-for-byte verbatim! */
            if (write_exact(ofp, blk_buf, bsz) != 0) {
                fprintf(stderr, "ERROR: write failed on verbatim block id=%u\n", eid);
                err = 1;
                break;
            }
        }
    }

    if (fclose(ofp) != 0) err = 1;
    free(blk_buf);
    free(new_toc);
    mcf_index_free(&idx);
    fclose(ifp);
    hmcf_free(&bun);

    if (err) {
        (void)remove(out_mcf);
        return -1;
    }

    /* Post-write independent full 3,441-block 5-CRC32 verification! */
    if (verify_mcf_file(out_mcf, 1) != 0) {
        fprintf(stderr, "FATAL: post-write verification failed on '%s' -> deleting output\n", out_mcf);
        (void)remove(out_mcf);
        return -1;
    }

    printf("[MCF APPLY OK] %s -> %s (11/11 MirrorLink blocks updated, 3430/3430 other blocks untouched, size=%u B, 5x CRC32 PASS)\n",
           in_mcf, out_mcf, cur_off);
    return 0;
}

/* ------------------------------------------------------------------------- */
/* HRES Incremental Equal-Length UTF-16LE i18n (.res) Apply / Restore        */
/* ------------------------------------------------------------------------- */

static int cmd_patch_res(const char *in_res, const char *patch_bin, const char *lang_name,
                         const char *out_res, int restore_mode) {
    FILE *pfp = fopen(patch_bin, "rb");
    if (!pfp) {
        fprintf(stderr, "ERROR: cannot open HRES table '%s': %s\n", patch_bin, strerror(errno));
        return -1;
    }
    uint32_t psz = 0u;
    if (file_size_u32(pfp, &psz) != 0 || psz < 16u || psz > 1024u * 1024u) {
        fclose(pfp);
        fprintf(stderr, "ERROR: invalid HRES file size\n");
        return -1;
    }
    uint8_t *praw = (uint8_t *)malloc(psz);
    if (!praw || read_exact(pfp, praw, psz) != 0) {
        free(praw);
        fclose(pfp);
        fprintf(stderr, "ERROR: failed reading HRES table\n");
        return -1;
    }
    fclose(pfp);

    if (memcmp(praw, HRES_MAGIC, 4u) != 0 ||
        rd_u32le(praw + 4u) != 1u ||
        rd_u32le(praw + 12u) != crc32_buf(praw + 16u, psz - 16u)) {
        free(praw);
        fprintf(stderr, "ERROR: HRES header or CRC32 mismatch\n");
        return -1;
    }

    uint32_t num_langs = rd_u32le(praw + 8u);
    uint32_t pos = 16u;
    int found = 0;
    uint32_t exp_res_sz = 0u;
    uint32_t num_edits = 0u;
    uint32_t edits_pos = 0u;

    for (uint32_t l = 0u; l < num_langs; l++) {
        if (pos + 24u > psz) {
            free(praw);
            fprintf(stderr, "ERROR: HRES truncated in language header\n");
            return -1;
        }
        char lname[17];
        memcpy(lname, praw + pos, 16u);
        lname[16] = '\0';
        uint32_t l_exp_sz = rd_u32le(praw + pos + 16u);
        uint32_t l_nedits = rd_u32le(praw + pos + 20u);
        pos += 24u;
        uint32_t cur_edits_pos = pos;
        for (uint32_t e = 0u; e < l_nedits; e++) {
            if (pos + 8u > psz) {
                free(praw);
                fprintf(stderr, "ERROR: HRES truncated in edit header\n");
                return -1;
            }
            uint32_t blen = rd_u32le(praw + pos + 4u);
            pos += 8u;
            if (blen == 0u || blen > 256u || pos + blen * 2u > psz) {
                free(praw);
                fprintf(stderr, "ERROR: HRES invalid edit length %u\n", blen);
                return -1;
            }
            pos += blen * 2u;
        }
        if (strcmp(lname, lang_name) == 0) {
            found = 1;
            exp_res_sz = l_exp_sz;
            num_edits = l_nedits;
            edits_pos = cur_edits_pos;
            break;
        }
    }

    if (!found) {
        free(praw);
        fprintf(stderr, "ERROR: language '%s' not found in HRES table\n", lang_name);
        return -1;
    }

    FILE *rfp = fopen(in_res, "rb");
    if (!rfp) {
        free(praw);
        fprintf(stderr, "ERROR: cannot open input res '%s': %s\n", in_res, strerror(errno));
        return -1;
    }
    uint32_t rsz = 0u;
    if (file_size_u32(rfp, &rsz) != 0 || rsz != exp_res_sz || rsz > MAX_RES_FILE_SIZE) {
        fclose(rfp);
        free(praw);
        fprintf(stderr, "SAFETY ABORT: %s size=%u != expected P2878 size=%u\n", lang_name, rsz, exp_res_sz);
        return -1;
    }
    uint8_t *rbuf = (uint8_t *)malloc(rsz);
    if (!rbuf || read_exact(rfp, rbuf, rsz) != 0) {
        free(rbuf);
        fclose(rfp);
        free(praw);
        fprintf(stderr, "ERROR: failed reading '%s'\n", in_res);
        return -1;
    }
    fclose(rfp);

    /* Pass 1: Verify EVERY edit offset matches either OEM or HiCar bytes BEFORE mutating */
    uint32_t epos = edits_pos;
    for (uint32_t e = 0u; e < num_edits; e++) {
        uint32_t off  = rd_u32le(praw + epos);
        uint32_t blen = rd_u32le(praw + epos + 4u);
        const uint8_t *oem_b   = praw + epos + 8u;
        const uint8_t *hicar_b = praw + epos + 8u + blen;
        epos += 8u + blen * 2u;

        if (off + blen > rsz) {
            fprintf(stderr, "SAFETY ABORT: %s edit #%u offset 0x%x+%u out of range\n",
                    lang_name, e, off, blen);
            free(rbuf);
            free(praw);
            return -1;
        }
        int is_oem   = (memcmp(rbuf + off, oem_b, blen) == 0);
        int is_hicar = (memcmp(rbuf + off, hicar_b, blen) == 0);
        if (!is_oem && !is_hicar) {
            fprintf(stderr, "SAFETY ABORT: %s @ 0x%05x neither OEM MirrorLink nor HiCar bytes!\n",
                    lang_name, off);
            free(rbuf);
            free(praw);
            return -1;
        }
    }

    /* Pass 2: Apply or Restore ONLY MirrorLink slices (all ICCOA/CarPlay/AA bytes untouched!) */
    uint32_t changed = 0u;
    epos = edits_pos;
    for (uint32_t e = 0u; e < num_edits; e++) {
        uint32_t off  = rd_u32le(praw + epos);
        uint32_t blen = rd_u32le(praw + epos + 4u);
        const uint8_t *oem_b   = praw + epos + 8u;
        const uint8_t *hicar_b = praw + epos + 8u + blen;
        const uint8_t *target  = restore_mode ? oem_b : hicar_b;
        epos += 8u + blen * 2u;
        if (memcmp(rbuf + off, target, blen) != 0) {
            memcpy(rbuf + off, target, blen);
            changed++;
        }
    }

    FILE *ofp = fopen(out_res, "wb");
    if (!ofp) {
        free(rbuf);
        free(praw);
        fprintf(stderr, "ERROR: cannot write '%s': %s\n", out_res, strerror(errno));
        return -1;
    }
    int werr = (write_exact(ofp, rbuf, rsz) != 0);
    if (fclose(ofp) != 0) werr = 1;
    free(rbuf);
    free(praw);
    if (werr) {
        (void)remove(out_res);
        fprintf(stderr, "ERROR: failed writing '%s'\n", out_res);
        return -1;
    }

    printf("[RES %s OK] %s -> %s (%u B, %u/%u MirrorLink edits updated, ICCOA/CarPlay/AA untouched)\n",
           restore_mode ? "RESTORE" : "APPLY", lang_name, out_res, rsz, changed, num_edits);
    return 0;
}

static void print_usage(void) {
    fprintf(stderr,
            "hicar_skin_patcher v" PATCHER_VERSION " (Touareg CR7 P2878 incremental MirrorLink->HiCar patcher)\n"
            "Usage:\n"
            "  hicar_skin_patcher --version\n"
            "  hicar_skin_patcher verify-mcf  <images.mcf>\n"
            "  hicar_skin_patcher extract-mcf <images.mcf> <out_hmcf.bin>\n"
            "  hicar_skin_patcher apply-mcf   <in_images.mcf> <in_hmcf.bin> <out_images.mcf>\n"
            "  hicar_skin_patcher apply-res   <in.res> <hicar_res_patches.bin> <lang_name> <out.res>\n"
            "  hicar_skin_patcher restore-res <in.res> <hicar_res_patches.bin> <lang_name> <out.res>\n");
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage();
        return 2;
    }
    if (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-v") == 0) {
        printf("hicar_skin_patcher %s\n", PATCHER_VERSION);
        return 0;
    }
    if (strcmp(argv[1], "verify-mcf") == 0 && argc == 3) {
        return (verify_mcf_file(argv[2], 0) == 0) ? 0 : 1;
    }
    if (strcmp(argv[1], "extract-mcf") == 0 && argc == 4) {
        return (cmd_extract_mcf(argv[2], argv[3]) == 0) ? 0 : 1;
    }
    if (strcmp(argv[1], "apply-mcf") == 0 && argc == 5) {
        return (cmd_apply_mcf(argv[2], argv[3], argv[4]) == 0) ? 0 : 1;
    }
    if (strcmp(argv[1], "apply-res") == 0 && argc == 6) {
        return (cmd_patch_res(argv[2], argv[3], argv[4], argv[5], 0) == 0) ? 0 : 1;
    }
    if (strcmp(argv[1], "restore-res") == 0 && argc == 6) {
        return (cmd_patch_res(argv[2], argv[3], argv[4], argv[5], 1) == 0) ? 0 : 1;
    }
    print_usage();
    return 2;
}
