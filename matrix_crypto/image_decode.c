#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <setjmp.h>
#include <time.h>
#include <math.h>

#include <jpeglib.h>
#include <png.h>
#include <webp/decode.h>

typedef struct {
    struct jpeg_error_mgr pub;
    jmp_buf setjmp_buf;
} bm_jpeg_err_mgr;

static void bm_jpeg_error_exit(j_common_ptr cinfo) {
    bm_jpeg_err_mgr *err = (bm_jpeg_err_mgr *)cinfo->err;
    longjmp(err->setjmp_buf, 1);
}

static uint8_t clamp_u8(double v) {
    if (v <= 0.0) return 0;
    if (v >= 255.0) return 255;
    return (uint8_t)(v + 0.5);
}

static uint8_t *decode_png_rgba(const uint8_t *data, size_t len, uint32_t *out_w, uint32_t *out_h) {
    png_image image;
    memset(&image, 0, sizeof(image));
    image.version = PNG_IMAGE_VERSION;
    if (!png_image_begin_read_from_memory(&image, data, len)) {
        return NULL;
    }
    if (image.width == 0 || image.height == 0 || image.width > 16384 || image.height > 16384) {
        png_image_free(&image);
        return NULL;
    }
    image.format = PNG_FORMAT_RGBA;
    size_t sz = PNG_IMAGE_SIZE(image);
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (!buf) {
        png_image_free(&image);
        return NULL;
    }
    if (!png_image_finish_read(&image, NULL, buf, 0, NULL)) {
        free(buf);
        png_image_free(&image);
        return NULL;
    }
    *out_w = image.width;
    *out_h = image.height;
    png_image_free(&image);
    return buf;
}

static uint8_t *decode_jpeg_rgba(const uint8_t *data, size_t len, uint32_t *out_w, uint32_t *out_h) {
    struct jpeg_decompress_struct cinfo;
    bm_jpeg_err_mgr jerr;
    uint8_t *rgba = NULL;
    uint8_t *row_rgb = NULL;

    cinfo.err = jpeg_std_error(&jerr.pub);
    jerr.pub.error_exit = bm_jpeg_error_exit;
    if (setjmp(jerr.setjmp_buf)) {
        free(row_rgb);
        free(rgba);
        jpeg_destroy_decompress(&cinfo);
        return NULL;
    }

    jpeg_create_decompress(&cinfo);
    jpeg_mem_src(&cinfo, data, (unsigned long)len);
    if (jpeg_read_header(&cinfo, TRUE) != JPEG_HEADER_OK) {
        jpeg_destroy_decompress(&cinfo);
        return NULL;
    }
    cinfo.out_color_space = JCS_RGB;
    jpeg_start_decompress(&cinfo);

    uint32_t w = cinfo.output_width;
    uint32_t h = cinfo.output_height;
    if (w == 0 || h == 0 || w > 16384 || h > 16384 || cinfo.output_components != 3) {
        jpeg_destroy_decompress(&cinfo);
        return NULL;
    }

    size_t row_stride = (size_t)w * 3;
    row_rgb = (uint8_t *)malloc(row_stride);
    rgba = (uint8_t *)malloc((size_t)w * (size_t)h * 4);
    if (!row_rgb || !rgba) {
        free(row_rgb);
        free(rgba);
        jpeg_destroy_decompress(&cinfo);
        return NULL;
    }

    while (cinfo.output_scanline < h) {
        uint32_t y = cinfo.output_scanline;
        JSAMPROW rowptr[1] = { row_rgb };
        jpeg_read_scanlines(&cinfo, rowptr, 1);
        uint8_t *dst = rgba + (size_t)y * (size_t)w * 4;
        for (uint32_t x = 0; x < w; x++) {
            dst[x * 4 + 0] = row_rgb[x * 3 + 0];
            dst[x * 4 + 1] = row_rgb[x * 3 + 1];
            dst[x * 4 + 2] = row_rgb[x * 3 + 2];
            dst[x * 4 + 3] = 255;
        }
    }

    jpeg_finish_decompress(&cinfo);
    jpeg_destroy_decompress(&cinfo);
    free(row_rgb);

    *out_w = w;
    *out_h = h;
    return rgba;
}

static uint8_t *decode_webp_rgba(const uint8_t *data, size_t len, uint32_t *out_w, uint32_t *out_h, int *is_webp_alloc) {
    int w = 0, h = 0;
    uint8_t *buf = WebPDecodeRGBA(data, len, &w, &h);
    if (!buf) {
        return NULL;
    }
    if (w <= 0 || h <= 0 || w > 16384 || h > 16384) {
        WebPFree(buf);
        return NULL;
    }
    *out_w = (uint32_t)w;
    *out_h = (uint32_t)h;
    *is_webp_alloc = 1;
    return buf;
}

int64_t bm_crypto_decode_image_rgba(
    const uint8_t *data,
    size_t len,
    uint32_t max_w,
    uint32_t max_h,
    uint32_t *out_dims,
    size_t out_dims_len,
    uint8_t *out_rgba,
    size_t out_cap
) {
    if (!data || len < 12 || !out_dims || out_dims_len < 2 || max_w == 0 || max_h == 0) {
        return -1;
    }

    uint32_t src_w = 0, src_h = 0;
    int is_webp_alloc = 0;
    uint8_t *src = NULL;

    if (data[0] == 0x89 && data[1] == 0x50 && data[2] == 0x4E && data[3] == 0x47 &&
        data[4] == 0x0D && data[5] == 0x0A && data[6] == 0x1A && data[7] == 0x0A) {
        src = decode_png_rgba(data, len, &src_w, &src_h);
    } else if (data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF) {
        src = decode_jpeg_rgba(data, len, &src_w, &src_h);
    } else if (memcmp(data, "RIFF", 4) == 0 && memcmp(data + 8, "WEBP", 4) == 0) {
        src = decode_webp_rgba(data, len, &src_w, &src_h, &is_webp_alloc);
    } else {
        return -1;
    }

    if (!src || src_w == 0 || src_h == 0) {
        if (src) {
            if (is_webp_alloc) WebPFree(src); else free(src);
        }
        return -1;
    }

    double sx = (double)max_w / (double)src_w;
    double sy = (double)max_h / (double)src_h;
    double scale = (sx < sy) ? sx : sy;
    if (scale > 1.0) scale = 1.0;

    uint32_t dst_w = (uint32_t)((double)src_w * scale + 0.5);
    uint32_t dst_h = (uint32_t)((double)src_h * scale + 0.5);
    if (dst_w == 0) dst_w = 1;
    if (dst_h == 0) dst_h = 1;
    if (dst_w > max_w) dst_w = max_w;
    if (dst_h > max_h) dst_h = max_h;

    out_dims[0] = dst_w;
    out_dims[1] = dst_h;
    if (out_dims_len >= 4) {
        out_dims[2] = src_w;
        out_dims[3] = src_h;
    }
    size_t need = (size_t)dst_w * (size_t)dst_h * 4;

    if (!out_rgba || out_cap < need) {
        if (is_webp_alloc) WebPFree(src); else free(src);
        return (int64_t)need;
    }

    if (dst_w == src_w && dst_h == src_h) {
        memcpy(out_rgba, src, need);
    } else {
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

                double sum_pr = 0.0, sum_pg = 0.0, sum_pb = 0.0, sum_a = 0.0, cnt = 0.0;
                for (uint32_t y = iy0; y < iy1; y++) {
                    const uint8_t *row = src + (size_t)y * (size_t)src_w * 4;
                    for (uint32_t x = ix0; x < ix1; x++) {
                        double a = (double)row[x * 4 + 3];
                        double af = a / 255.0;
                        sum_pr += (double)row[x * 4 + 0] * af;
                        sum_pg += (double)row[x * 4 + 1] * af;
                        sum_pb += (double)row[x * 4 + 2] * af;
                        sum_a += a;
                        cnt += 1.0;
                    }
                }
                size_t di = ((size_t)dy * (size_t)dst_w + (size_t)dx) * 4;
                if (cnt > 0.0) {
                    double avg_a = sum_a / cnt;
                    if (avg_a > 0.5) {
                        double af_sum = sum_a / 255.0;
                        out_rgba[di + 0] = clamp_u8(sum_pr / af_sum);
                        out_rgba[di + 1] = clamp_u8(sum_pg / af_sum);
                        out_rgba[di + 2] = clamp_u8(sum_pb / af_sum);
                        out_rgba[di + 3] = clamp_u8(avg_a);
                    } else {
                        out_rgba[di + 0] = 0;
                        out_rgba[di + 1] = 0;
                        out_rgba[di + 2] = 0;
                        out_rgba[di + 3] = 0;
                    }
                }
            }
        }
    }

    if (is_webp_alloc) WebPFree(src); else free(src);
    return (int64_t)need;
}

int64_t bm_crypto_format_local_time(int64_t ts_ms, uint32_t use_24h, uint8_t *out, size_t out_cap) {
    if (!out || out_cap == 0) {
        return 0;
    }
    time_t secs = (time_t)(ts_ms / 1000);
    struct tm lt;
    if (!localtime_r(&secs, &lt)) {
        return 0;
    }
    char buf[32];
    size_t n = strftime(buf, sizeof(buf), use_24h ? "%H:%M" : "%I:%M %p", &lt);
    if (n == 0) {
        return 0;
    }
    const char *start = buf;
    if (!use_24h && n > 1 && start[0] == '0') {
        start++;
        n--;
    }
    if (n > out_cap) {
        n = out_cap;
    }
    memcpy(out, start, n);
    return (int64_t)n;
}

int64_t bm_crypto_format_local_date(int64_t ts_ms, uint8_t *out, size_t out_cap) {
    if (!out || out_cap == 0) {
        return 0;
    }
    time_t ev_secs = (time_t)(ts_ms / 1000);
    time_t now_secs = time(NULL);
    time_t yest_secs = now_secs - 86400;
    struct tm ev_tm, now_tm, yest_tm;
    if (!localtime_r(&ev_secs, &ev_tm) || !localtime_r(&now_secs, &now_tm) || !localtime_r(&yest_secs, &yest_tm)) {
        return 0;
    }

    char buf[48];
    int n = 0;
    if (ev_tm.tm_year == now_tm.tm_year && ev_tm.tm_yday == now_tm.tm_yday) {
        n = snprintf(buf, sizeof(buf), "Today");
    } else if (ev_tm.tm_year == yest_tm.tm_year && ev_tm.tm_yday == yest_tm.tm_yday) {
        n = snprintf(buf, sizeof(buf), "Yesterday");
    } else {
        static const char *wdays[7] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
        static const char *months[12] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
        const char *wd = (ev_tm.tm_wday >= 0 && ev_tm.tm_wday < 7) ? wdays[ev_tm.tm_wday] : "";
        const char *mo = (ev_tm.tm_mon >= 0 && ev_tm.tm_mon < 12) ? months[ev_tm.tm_mon] : "";
        if (ev_tm.tm_year == now_tm.tm_year) {
            n = snprintf(buf, sizeof(buf), "%s, %s %d", wd, mo, ev_tm.tm_mday);
        } else {
            n = snprintf(buf, sizeof(buf), "%s %d, %d", mo, ev_tm.tm_mday, ev_tm.tm_year + 1900);
        }
    }
    if (n <= 0) {
        return 0;
    }
    size_t len = (size_t)n;
    if (len > out_cap) {
        len = out_cap;
    }
    memcpy(out, buf, len);
    return (int64_t)len;
}

int64_t bm_crypto_decode_avatar_circle_rgba(
    const uint8_t *data,
    size_t len,
    uint32_t target_size,
    uint8_t *out_rgba,
    size_t out_cap
) {
    if (!data || len < 12 || target_size == 0 || target_size > 256) {
        return -1;
    }
    size_t need = (size_t)target_size * (size_t)target_size * 4;
    if (!out_rgba || out_cap < need) {
        return -1;
    }

    uint32_t src_w = 0, src_h = 0;
    int is_webp_alloc = 0;
    uint8_t *src = NULL;

    if (data[0] == 0x89 && data[1] == 0x50 && data[2] == 0x4E && data[3] == 0x47 &&
        data[4] == 0x0D && data[5] == 0x0A && data[6] == 0x1A && data[7] == 0x0A) {
        src = decode_png_rgba(data, len, &src_w, &src_h);
    } else if (data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF) {
        src = decode_jpeg_rgba(data, len, &src_w, &src_h);
    } else if (memcmp(data, "RIFF", 4) == 0 && memcmp(data + 8, "WEBP", 4) == 0) {
        src = decode_webp_rgba(data, len, &src_w, &src_h, &is_webp_alloc);
    } else {
        return -1;
    }

    if (!src || src_w == 0 || src_h == 0) {
        if (src) {
            if (is_webp_alloc) WebPFree(src); else free(src);
        }
        return -1;
    }

    uint32_t side = (src_w < src_h) ? src_w : src_h;
    uint32_t crop_x = (src_w - side) / 2;
    uint32_t crop_y = (src_h - side) / 2;

    float center = (float)target_size * 0.5f;
    float radius = center - 0.5f;
    float aa = 1.2f;

    for (uint32_t dy = 0; dy < target_size; dy++) {
        uint32_t iy0 = crop_y + (uint32_t)(((double)dy * (double)side) / (double)target_size);
        uint32_t iy1 = crop_y + (uint32_t)(((double)(dy + 1) * (double)side) / (double)target_size);
        if (iy1 <= iy0) iy1 = iy0 + 1;
        if (iy1 > src_h) iy1 = src_h;

        for (uint32_t dx = 0; dx < target_size; dx++) {
            float fx = (float)dx + 0.5f - center;
            float fy = (float)dy + 0.5f - center;
            float dist = sqrtf(fx * fx + fy * fy);
            float mask = (radius + aa * 0.5f - dist) / aa;
            if (mask <= 0.0f) {
                size_t di = ((size_t)dy * (size_t)target_size + (size_t)dx) * 4;
                out_rgba[di + 0] = 0;
                out_rgba[di + 1] = 0;
                out_rgba[di + 2] = 0;
                out_rgba[di + 3] = 0;
                continue;
            }
            if (mask > 1.0f) mask = 1.0f;

            uint32_t ix0 = crop_x + (uint32_t)(((double)dx * (double)side) / (double)target_size);
            uint32_t ix1 = crop_x + (uint32_t)(((double)(dx + 1) * (double)side) / (double)target_size);
            if (ix1 <= ix0) ix1 = ix0 + 1;
            if (ix1 > src_w) ix1 = src_w;

            double sum_pr = 0.0, sum_pg = 0.0, sum_pb = 0.0, sum_a = 0.0, cnt = 0.0;
            for (uint32_t y = iy0; y < iy1; y++) {
                const uint8_t *row = src + (size_t)y * (size_t)src_w * 4;
                for (uint32_t x = ix0; x < ix1; x++) {
                    double a = (double)row[x * 4 + 3];
                    double af = a / 255.0;
                    sum_pr += (double)row[x * 4 + 0] * af;
                    sum_pg += (double)row[x * 4 + 1] * af;
                    sum_pb += (double)row[x * 4 + 2] * af;
                    sum_a += a;
                    cnt += 1.0;
                }
            }
            size_t di = ((size_t)dy * (size_t)target_size + (size_t)dx) * 4;
            if (cnt > 0.0) {
                double avg_a = sum_a / cnt;
                if (avg_a > 0.5) {
                    double af_sum = sum_a / 255.0;
                    out_rgba[di + 0] = clamp_u8(sum_pr / af_sum);
                    out_rgba[di + 1] = clamp_u8(sum_pg / af_sum);
                    out_rgba[di + 2] = clamp_u8(sum_pb / af_sum);
                    out_rgba[di + 3] = clamp_u8(avg_a * (double)mask);
                } else {
                    out_rgba[di + 0] = 0;
                    out_rgba[di + 1] = 0;
                    out_rgba[di + 2] = 0;
                    out_rgba[di + 3] = 0;
                }
            }
        }
    }

    if (is_webp_alloc) WebPFree(src); else free(src);
    return (int64_t)need;
}
