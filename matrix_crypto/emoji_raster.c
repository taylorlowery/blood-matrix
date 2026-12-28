#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

#include <ft2build.h>
#include FT_FREETYPE_H
#include <fontconfig/fontconfig.h>

static pthread_mutex_t g_emoji_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_emoji_inited = 0;
static FT_Library g_ft_lib = NULL;
static FT_Face g_emoji_face = NULL;

static int emoji_init_locked(void) {
    if (g_emoji_inited) {
        return g_emoji_face != NULL;
    }
    g_emoji_inited = 1;

    if (FT_Init_FreeType(&g_ft_lib) != 0) {
        g_ft_lib = NULL;
        return 0;
    }

    char *font_path = NULL;
    FcConfig *cfg = FcInitLoadConfigAndFonts();
    if (cfg) {
        FcPattern *pat = FcNameParse((const FcChar8 *)"emoji");
        if (pat) {
            FcConfigSubstitute(cfg, pat, FcMatchPattern);
            FcDefaultSubstitute(pat);
            FcResult res = FcResultNoMatch;
            FcPattern *match = FcFontMatch(cfg, pat, &res);
            if (match && res == FcResultMatch) {
                FcChar8 *file = NULL;
                if (FcPatternGetString(match, FC_FILE, 0, &file) == FcResultMatch && file) {
                    size_t n = strlen((const char *)file);
                    font_path = (char *)malloc(n + 1);
                    if (font_path) {
                        memcpy(font_path, file, n + 1);
                    }
                }
            }
            if (match) {
                FcPatternDestroy(match);
            }
            FcPatternDestroy(pat);
        }
        FcConfigDestroy(cfg);
    }

    const char *path = font_path ? font_path : "/usr/share/fonts/noto/NotoColorEmoji.ttf";
    if (FT_New_Face(g_ft_lib, path, 0, &g_emoji_face) != 0) {
        g_emoji_face = NULL;
        if (font_path) {
            free(font_path);
            if (FT_New_Face(g_ft_lib, "/usr/share/fonts/noto/NotoColorEmoji.ttf", 0, &g_emoji_face) != 0) {
                g_emoji_face = NULL;
            }
        }
    } else if (font_path) {
        free(font_path);
    }

    if (g_emoji_face && g_emoji_face->num_fixed_sizes > 0) {
        FT_Select_Size(g_emoji_face, 0);
    }
    return g_emoji_face != NULL;
}

static uint32_t decode_first_utf8(const uint8_t *p, size_t len) {
    if (!p || len == 0) {
        return 0;
    }
    uint8_t b0 = p[0];
    if (b0 < 0x80) {
        return b0;
    }
    if ((b0 & 0xE0) == 0xC0 && len >= 2) {
        return ((uint32_t)(b0 & 0x1F) << 6) | (uint32_t)(p[1] & 0x3F);
    }
    if ((b0 & 0xF0) == 0xE0 && len >= 3) {
        return ((uint32_t)(b0 & 0x0F) << 12) |
               ((uint32_t)(p[1] & 0x3F) << 6) |
               (uint32_t)(p[2] & 0x3F);
    }
    if ((b0 & 0xF8) == 0xF0 && len >= 4) {
        return ((uint32_t)(b0 & 0x07) << 18) |
               ((uint32_t)(p[1] & 0x3F) << 12) |
               ((uint32_t)(p[2] & 0x3F) << 6) |
               (uint32_t)(p[3] & 0x3F);
    }
    return 0;
}

static uint8_t clamp_u8(double v) {
    if (v <= 0.0) return 0;
    if (v >= 255.0) return 255;
    return (uint8_t)(v + 0.5);
}

int64_t bm_crypto_raster_emoji_utf8(
    const uint8_t *utf8_ptr,
    size_t utf8_len,
    uint32_t target_size,
    uint8_t *out_rgba,
    size_t out_cap
) {
    if (target_size == 0 || target_size > 256) {
        return -1;
    }
    size_t need = (size_t)target_size * (size_t)target_size * 4;
    if (!out_rgba || out_cap < need) {
        return -1;
    }

    uint32_t cp = decode_first_utf8(utf8_ptr, utf8_len);
    if (cp == 0) {
        return 0;
    }

    int64_t result = 0;
    pthread_mutex_lock(&g_emoji_mu);
    if (!emoji_init_locked()) {
        pthread_mutex_unlock(&g_emoji_mu);
        return 0;
    }

    FT_UInt idx = FT_Get_Char_Index(g_emoji_face, cp);
    if (idx == 0) {
        pthread_mutex_unlock(&g_emoji_mu);
        return 0;
    }

    if (g_emoji_face->num_fixed_sizes == 0) {
        FT_Set_Pixel_Sizes(g_emoji_face, 0, target_size);
    }

    if (FT_Load_Glyph(g_emoji_face, idx, FT_LOAD_COLOR | FT_LOAD_RENDER) != 0) {
        pthread_mutex_unlock(&g_emoji_mu);
        return 0;
    }

    FT_Bitmap *bmp = &g_emoji_face->glyph->bitmap;
    if (bmp->width == 0 || bmp->rows == 0 || !bmp->buffer) {
        pthread_mutex_unlock(&g_emoji_mu);
        return 0;
    }

    memset(out_rgba, 0, need);

    uint32_t src_w = bmp->width;
    uint32_t src_h = bmp->rows;
    double scale = (src_w > src_h)
        ? ((double)target_size / (double)src_w)
        : ((double)target_size / (double)src_h);
    uint32_t dst_w = (uint32_t)((double)src_w * scale + 0.5);
    uint32_t dst_h = (uint32_t)((double)src_h * scale + 0.5);
    if (dst_w == 0) dst_w = 1;
    if (dst_h == 0) dst_h = 1;
    if (dst_w > target_size) dst_w = target_size;
    if (dst_h > target_size) dst_h = target_size;

    uint32_t off_x = (target_size - dst_w) / 2;
    uint32_t off_y = (target_size - dst_h) / 2;

    if (bmp->pixel_mode == FT_PIXEL_MODE_BGRA) {
        for (uint32_t dy = 0; dy < dst_h; dy++) {
            double sy0 = ((double)dy * (double)src_h) / (double)dst_h;
            double sy1 = ((double)(dy + 1) * (double)src_h) / (double)dst_h;
            uint32_t iy0 = (uint32_t)sy0;
            uint32_t iy1 = (uint32_t)sy1;
            if (iy1 <= iy0) iy1 = iy0 + 1;
            if (iy1 > src_h) iy1 = src_h;

            for (uint32_t dx = 0; dx < dst_w; dx++) {
                double sx0 = ((double)dx * (double)src_w) / (double)dst_w;
                double sx1 = ((double)(dx + 1) * (double)src_w) / (double)dst_w;
                uint32_t ix0 = (uint32_t)sx0;
                uint32_t ix1 = (uint32_t)sx1;
                if (ix1 <= ix0) ix1 = ix0 + 1;
                if (ix1 > src_w) ix1 = src_w;

                double sum_r = 0.0, sum_g = 0.0, sum_b = 0.0, sum_a = 0.0;
                double count = 0.0;
                for (uint32_t sy = iy0; sy < iy1; sy++) {
                    const uint8_t *row = (bmp->pitch >= 0)
                        ? (bmp->buffer + (size_t)sy * (size_t)bmp->pitch)
                        : (bmp->buffer + (size_t)(src_h - 1 - sy) * (size_t)(-bmp->pitch));
                    for (uint32_t sx = ix0; sx < ix1; sx++) {
                        sum_b += (double)row[sx * 4 + 0];
                        sum_g += (double)row[sx * 4 + 1];
                        sum_r += (double)row[sx * 4 + 2];
                        sum_a += (double)row[sx * 4 + 3];
                        count += 1.0;
                    }
                }
                if (count > 0.0) {
                    double pm_a = sum_a / count;
                    double pm_r = sum_r / count;
                    double pm_g = sum_g / count;
                    double pm_b = sum_b / count;
                    size_t di = (((size_t)(dy + off_y) * (size_t)target_size) + (size_t)(dx + off_x)) * 4;
                    if (pm_a > 0.5) {
                        double inv = 255.0 / pm_a;
                        out_rgba[di + 0] = clamp_u8(pm_r * inv);
                        out_rgba[di + 1] = clamp_u8(pm_g * inv);
                        out_rgba[di + 2] = clamp_u8(pm_b * inv);
                        out_rgba[di + 3] = clamp_u8(pm_a);
                    }
                }
            }
        }
        result = (int64_t)need;
    } else if (bmp->pixel_mode == FT_PIXEL_MODE_GRAY) {
        for (uint32_t dy = 0; dy < dst_h; dy++) {
            uint32_t iy0 = (uint32_t)(((double)dy * (double)src_h) / (double)dst_h);
            uint32_t iy1 = (uint32_t)(((double)(dy + 1) * (double)src_h) / (double)dst_h);
            if (iy1 <= iy0) iy1 = iy0 + 1;
            if (iy1 > src_h) iy1 = src_h;

            for (uint32_t dx = 0; dx < dst_w; dx++) {
                uint32_t ix0 = (uint32_t)(((double)dx * (double)src_w) / (double)dst_w);
                uint32_t ix1 = (uint32_t)(((double)(dx + 1) * (double)src_w) / (double)dst_w);
                if (ix1 <= ix0) ix1 = ix0 + 1;
                if (ix1 > src_w) ix1 = src_w;

                double sum_a = 0.0;
                double count = 0.0;
                for (uint32_t sy = iy0; sy < iy1; sy++) {
                    const uint8_t *row = (bmp->pitch >= 0)
                        ? (bmp->buffer + (size_t)sy * (size_t)bmp->pitch)
                        : (bmp->buffer + (size_t)(src_h - 1 - sy) * (size_t)(-bmp->pitch));
                    for (uint32_t sx = ix0; sx < ix1; sx++) {
                        sum_a += (double)row[sx];
                        count += 1.0;
                    }
                }
                if (count > 0.0) {
                    uint8_t a = clamp_u8(sum_a / count);
                    if (a > 0) {
                        size_t di = (((size_t)(dy + off_y) * (size_t)target_size) + (size_t)(dx + off_x)) * 4;
                        out_rgba[di + 0] = 0xF2;
                        out_rgba[di + 1] = 0xE9;
                        out_rgba[di + 2] = 0xE4;
                        out_rgba[di + 3] = a;
                    }
                }
            }
        }
        result = (int64_t)need;
    }

    pthread_mutex_unlock(&g_emoji_mu);
    return result;
}
