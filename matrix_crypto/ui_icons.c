#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <math.h>

static float bm_minf(float a, float b) { return a < b ? a : b; }
static float bm_maxf(float a, float b) { return a > b ? a : b; }
static float bm_clampf(float v, float lo, float hi) { return bm_maxf(lo, bm_minf(hi, v)); }

static float sd_segment(float px, float py, float ax, float ay, float bx, float by) {
    float pax = px - ax;
    float pay = py - ay;
    float bax = bx - ax;
    float bay = by - ay;
    float denom = bax * bax + bay * bay;
    float h = (denom > 1e-6f) ? bm_clampf((pax * bax + pay * bay) / denom, 0.0f, 1.0f) : 0.0f;
    float dx = pax - bax * h;
    float dy = pay - bay * h;
    return sqrtf(dx * dx + dy * dy);
}

static float sd_circle(float px, float py, float cx, float cy, float r) {
    float dx = px - cx;
    float dy = py - cy;
    return sqrtf(dx * dx + dy * dy) - r;
}

static float sd_ring(float px, float py, float cx, float cy, float r, float half_w) {
    return fabsf(sd_circle(px, py, cx, cy, r)) - half_w;
}

static float sd_arc(float px, float py, float cx, float cy, float r, float a0, float a1, float half_w) {
    float dx = px - cx;
    float dy = py - cy;
    float ang = atan2f(dy, dx);
    float mid = 0.5f * (a0 + a1);
    float half = 0.5f * (a1 - a0);
    float diff = ang - mid;
    while (diff > 3.14159265f) diff -= 6.2831853f;
    while (diff < -3.14159265f) diff += 6.2831853f;
    float d;
    if (fabsf(diff) <= half) {
        d = fabsf(sqrtf(dx * dx + dy * dy) - r);
    } else {
        float ex0 = cx + r * cosf(a0);
        float ey0 = cy + r * sinf(a0);
        float ex1 = cx + r * cosf(a1);
        float ey1 = cy + r * sinf(a1);
        float d0 = sqrtf((px - ex0) * (px - ex0) + (py - ey0) * (py - ey0));
        float d1 = sqrtf((px - ex1) * (px - ex1) + (py - ey1) * (py - ey1));
        d = bm_minf(d0, d1);
    }
    return d - half_w;
}

static float icon_sdf(uint32_t icon_id, float x, float y) {
    const float w = 0.92f;
    switch (icon_id) {
        case 1: {
            // Caution triangle + exclamation mark
            float d = sd_segment(x, y, 12.0f, 3.6f, 20.9f, 19.4f) - w;
            d = bm_minf(d, sd_segment(x, y, 20.9f, 19.4f, 3.1f, 19.4f) - w);
            d = bm_minf(d, sd_segment(x, y, 3.1f, 19.4f, 12.0f, 3.6f) - w);
            d = bm_minf(d, sd_segment(x, y, 12.0f, 9.6f, 12.0f, 13.7f) - 0.95f);
            d = bm_minf(d, sd_circle(x, y, 12.0f, 16.5f, 1.05f));
            return d;
        }
        case 2: {
            // Modern diagonal paperclip
            float d = sd_segment(x, y, 19.4f, 10.6f, 11.2f, 18.8f) - w;
            d = bm_minf(d, sd_arc(x, y, 8.2f, 15.8f, 4.24f, 0.7854f, 3.9270f, w));
            d = bm_minf(d, sd_segment(x, y, 5.2f, 12.8f, 13.7f, 4.3f) - w);
            d = bm_minf(d, sd_arc(x, y, 15.8f, 6.4f, 2.97f, -2.3562f, 0.7854f, w));
            d = bm_minf(d, sd_segment(x, y, 17.9f, 8.5f, 10.3f, 16.1f) - w);
            d = bm_minf(d, sd_arc(x, y, 9.2f, 15.0f, 1.56f, 0.7854f, 3.9270f, w));
            d = bm_minf(d, sd_segment(x, y, 8.1f, 13.9f, 14.3f, 7.7f) - w);
            return d;
        }
        case 3: {
            // Smiley react icon
            float d = sd_ring(x, y, 12.0f, 12.0f, 8.5f, w);
            d = bm_minf(d, sd_circle(x, y, 9.1f, 10.2f, 1.1f));
            d = bm_minf(d, sd_circle(x, y, 14.9f, 10.2f, 1.1f));
            d = bm_minf(d, sd_arc(x, y, 12.0f, 12.0f, 4.4f, 0.35f, 2.79f, 0.85f));
            return d;
        }
        case 4: {
            // Reply arrow (left-pointing hook)
            float d = sd_segment(x, y, 9.0f, 5.6f, 4.2f, 10.0f) - w;
            d = bm_minf(d, sd_segment(x, y, 4.2f, 10.0f, 9.0f, 14.4f) - w);
            d = bm_minf(d, sd_segment(x, y, 4.5f, 10.0f, 14.8f, 10.0f) - w);
            d = bm_minf(d, sd_arc(x, y, 14.8f, 15.0f, 5.0f, -1.5708f, 0.0f, w));
            d = bm_minf(d, sd_segment(x, y, 19.8f, 15.0f, 19.8f, 18.6f) - w);
            return d;
        }
        case 5: {
            // Edit pencil + baseline
            float d = sd_segment(x, y, 4.5f, 19.5f, 19.5f, 19.5f) - 0.85f;
            d = bm_minf(d, sd_segment(x, y, 15.6f, 4.2f, 19.2f, 7.8f) - 0.85f);
            d = bm_minf(d, sd_segment(x, y, 19.2f, 7.8f, 9.8f, 17.2f) - 0.85f);
            d = bm_minf(d, sd_segment(x, y, 9.8f, 17.2f, 5.4f, 18.0f) - 0.85f);
            d = bm_minf(d, sd_segment(x, y, 5.4f, 18.0f, 6.2f, 13.6f) - 0.85f);
            d = bm_minf(d, sd_segment(x, y, 6.2f, 13.6f, 15.6f, 4.2f) - 0.85f);
            return d;
        }
        case 6: {
            // Delete trash can
            float d = sd_segment(x, y, 4.5f, 6.8f, 19.5f, 6.8f) - 0.85f;
            d = bm_minf(d, sd_segment(x, y, 9.3f, 6.8f, 9.3f, 4.6f) - 0.85f);
            d = bm_minf(d, sd_segment(x, y, 9.3f, 4.6f, 14.7f, 4.6f) - 0.85f);
            d = bm_minf(d, sd_segment(x, y, 14.7f, 4.6f, 14.7f, 6.8f) - 0.85f);
            d = bm_minf(d, sd_segment(x, y, 6.5f, 6.8f, 7.5f, 19.2f) - 0.85f);
            d = bm_minf(d, sd_segment(x, y, 7.5f, 19.2f, 16.5f, 19.2f) - 0.85f);
            d = bm_minf(d, sd_segment(x, y, 16.5f, 19.2f, 17.5f, 6.8f) - 0.85f);
            d = bm_minf(d, sd_segment(x, y, 10.3f, 10.4f, 10.5f, 15.8f) - 0.78f);
            d = bm_minf(d, sd_segment(x, y, 13.7f, 10.4f, 13.5f, 15.8f) - 0.78f);
            return d;
        }
        case 7: {
            // Send paper plane
            float d = sd_segment(x, y, 20.4f, 3.6f, 3.6f, 10.4f) - w;
            d = bm_minf(d, sd_segment(x, y, 3.6f, 10.4f, 10.8f, 13.2f) - w);
            d = bm_minf(d, sd_segment(x, y, 10.8f, 13.2f, 13.6f, 20.4f) - w);
            d = bm_minf(d, sd_segment(x, y, 13.6f, 20.4f, 20.4f, 3.6f) - w);
            d = bm_minf(d, sd_segment(x, y, 20.4f, 3.6f, 10.8f, 13.2f) - 0.82f);
            return d;
        }
        default:
            return 100.0f;
    }
}

int64_t bm_crypto_render_ui_icon(
    uint32_t icon_id,
    uint32_t target_size,
    uint32_t rgba_color,
    uint8_t *out_rgba,
    size_t out_cap
) {
    if (icon_id < 1 || icon_id > 7 || target_size == 0 || target_size > 256) {
        return -1;
    }
    size_t need = (size_t)target_size * (size_t)target_size * 4;
    if (!out_rgba || out_cap < need) {
        return -1;
    }

    uint8_t r = (uint8_t)((rgba_color >> 24) & 0xFF);
    uint8_t g = (uint8_t)((rgba_color >> 16) & 0xFF);
    uint8_t b = (uint8_t)((rgba_color >> 8) & 0xFF);
    float base_a = (float)(rgba_color & 0xFF) / 255.0f;

    float scale = 24.0f / (float)target_size;
    float aa = bm_maxf(0.35f, scale * 0.65f);

    for (uint32_t py = 0; py < target_size; py++) {
        for (uint32_t px = 0; px < target_size; px++) {
            float cov = 0.0f;
            for (int sy = 0; sy < 4; sy++) {
                float ny = ((float)py + ((float)sy + 0.5f) * 0.25f) * scale;
                for (int sx = 0; sx < 4; sx++) {
                    float nx = ((float)px + ((float)sx + 0.5f) * 0.25f) * scale;
                    float dist = icon_sdf(icon_id, nx, ny);
                    float a = bm_clampf(0.5f - dist / aa, 0.0f, 1.0f);
                    cov += a;
                }
            }
            cov = (cov / 16.0f) * base_a;
            size_t di = ((size_t)py * (size_t)target_size + (size_t)px) * 4;
            if (cov > 0.002f) {
                int ai = (int)(cov * 255.0f + 0.5f);
                if (ai > 255) ai = 255;
                out_rgba[di + 0] = r;
                out_rgba[di + 1] = g;
                out_rgba[di + 2] = b;
                out_rgba[di + 3] = (uint8_t)ai;
            } else {
                out_rgba[di + 0] = 0;
                out_rgba[di + 1] = 0;
                out_rgba[di + 2] = 0;
                out_rgba[di + 3] = 0;
            }
        }
    }

    return (int64_t)need;
}
