pub const VEIL: [u8; 4] = [8, 12, 22, 58];
pub const SHEEN_TOP: u8 = 30;
pub const SHEEN_BOTTOM: u8 = 4;
pub const RIM_ALPHA: u8 = 56;

#[inline]
fn round_rect_contains(px: f32, py: f32, x0: f32, y0: f32, x1: f32, y1: f32, cr: f32) -> bool {
    if px < x0 || px > x1 || py < y0 || py > y1 {
        return false;
    }
    if cr <= 0.0 {
        return true;
    }
    let lc = x0 + cr;
    let rc = x1 - cr;
    let tc = y0 + cr;
    let bc = y1 - cr;
    let dx = (lc - px).max(px - rc).max(0.0);
    let dy = (tc - py).max(py - bc).max(0.0);
    if dx == 0.0 || dy == 0.0 {
        true
    } else {
        dx * dx + dy * dy <= cr * cr
    }
}

/// Fast O(1)-interior rounded-rectangle coverage alpha in `0..=255` with exact `k x k` subpixel
/// antialiasing on curved corners.
pub fn rounded_rect_mask(w: u32, h: u32, radius: f32, inset: f32, k: u32) -> Vec<u8> {
    let w_usize = w as usize;
    let h_usize = h as usize;
    let mut out = vec![0u8; w_usize * h_usize];
    let x0 = inset;
    let y0 = inset;
    let x1 = w as f32 - inset;
    let y1 = h as f32 - inset;
    if x1 <= x0 || y1 <= y0 {
        return out;
    }
    let max_r = 0.5 * (x1 - x0).min(y1 - y0);
    let cr = (radius - inset).max(0.0).min(max_r);
    let k = k.max(1);
    let inv_k = 1.0 / (k as f32);
    let total = (k * k) as u32;

    let inner_x0 = (x0 + cr).ceil() as i32;
    let inner_x1 = (x1 - cr).floor() as i32;
    let inner_y0 = (y0 + cr).ceil() as i32;
    let inner_y1 = (y1 - cr).floor() as i32;
    let box_x0 = x0.ceil() as i32;
    let box_x1 = x1.floor() as i32;
    let box_y0 = y0.ceil() as i32;
    let box_y1 = y1.floor() as i32;

    for y in 0..h_usize {
        let yi = y as i32;
        let row = &mut out[y * w_usize..(y + 1) * w_usize];
        let yf = y as f32;
        if yi + 1 <= box_y0 && yi >= box_y1 {
            continue;
        }
        // Fast path for flat middle scanlines (between top and bottom corner bands).
        if yi >= inner_y0 && yi < inner_y1 && box_x1 > box_x0 {
            let lx0 = box_x0.max(0) as usize;
            let lx1 = (box_x1 as usize).min(w_usize);
            if lx0 < lx1 {
                row[lx0..lx1].fill(255);
            }
            for x in [box_x0 - 1, box_x1] {
                if x >= 0 && (x as usize) < w_usize {
                    let xf = x as f32;
                    let mut hits = 0u32;
                    for sx in 0..k {
                        let px = xf + (sx as f32 + 0.5) * inv_k;
                        if px >= x0 && px <= x1 {
                            hits += k;
                        }
                    }
                    row[x as usize] = ((hits * 255 + total / 2) / total) as u8;
                }
            }
            continue;
        }

        for (x, dst) in row.iter_mut().enumerate() {
            let xi = x as i32;
            let xf = x as f32;
            if xf + 1.0 <= x0 || xf >= x1 || yf + 1.0 <= y0 || yf >= y1 {
                continue;
            }
            if (xi >= inner_x0 && xi < inner_x1 && yi >= box_y0 && yi < box_y1)
                || (yi >= inner_y0 && yi < inner_y1 && xi >= box_x0 && xi < box_x1)
            {
                *dst = 255;
                continue;
            }
            let mut hits = 0u32;
            for sy in 0..k {
                let py = yf + (sy as f32 + 0.5) * inv_k;
                for sx in 0..k {
                    let px = xf + (sx as f32 + 0.5) * inv_k;
                    if round_rect_contains(px, py, x0, y0, x1, y1, cr) {
                        hits += 1;
                    }
                }
            }
            if hits > 0 {
                *dst = ((hits * 255 + total / 2) / total) as u8;
            }
        }
    }
    out
}

#[inline]
fn alpha_composite_pixel(dst: [u8; 4], sr: u8, sg: u8, sb: u8, sa: u8) -> [u8; 4] {
    if sa == 0 {
        return dst;
    }
    if sa == 255 || dst[3] == 0 {
        return [sr, sg, sb, sa];
    }
    let sa_f = f32::from(sa);
    let da_f = f32::from(dst[3]);
    let inv_sa = 255.0 - sa_f;
    let out_a = sa_f + da_f * inv_sa / 255.0;
    if out_a <= 0.001 {
        return [0, 0, 0, 0];
    }
    let blend = |dc: u8, sc: u8| -> u8 {
        let num = f32::from(sc) * sa_f * 255.0 + f32::from(dc) * da_f * inv_sa;
        (num / (out_a * 255.0)).round().clamp(0.0, 255.0) as u8
    };
    [
        blend(dst[0], sr),
        blend(dst[1], sg),
        blend(dst[2], sb),
        out_a.round().clamp(0.0, 255.0) as u8,
    ]
}

/// Render one matte-glass plate `(RGBA8 top-down, L8 mask)` matching `nova_glass.plate_image`.
pub fn render_glass_plate(
    width: u32,
    height: u32,
    radius: u32,
    tint: Option<[u8; 4]>,
    scale: f32,
) -> (Vec<u8>, Vec<u8>) {
    let w = width.max(2);
    let h = height.max(2);
    let r = radius.clamp(1, (w / 2).min(h / 2)) as f32;
    let k = if (w as u64) * (h as u64) <= 90_000 { 8 } else { 4 };
    let rim_width = scale.round().max(1.0);

    let shape = rounded_rect_mask(w, h, r, 0.0, k);
    let inner = rounded_rect_mask(w, h, r, rim_width, k);
    let base = tint.unwrap_or(VEIL);
    let h_denom = h.saturating_sub(1).max(1) as f32;

    let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
    let w_usize = w as usize;
    for y in 0..h as usize {
        let sheen_y = (f32::from(SHEEN_TOP)
            + (f32::from(SHEEN_BOTTOM) - f32::from(SHEEN_TOP)) * (y as f32) / h_denom)
            .round()
            .clamp(0.0, 255.0) as u32;
        let row_shape = &shape[y * w_usize..(y + 1) * w_usize];
        let row_inner = &inner[y * w_usize..(y + 1) * w_usize];
        let row_rgba = &mut rgba[y * w_usize * 4..(y + 1) * w_usize * 4];
        for x in 0..w_usize {
            let sa = row_shape[x] as u32;
            if sa == 0 {
                continue;
            }
            let base_a = ((sa * base[3] as u32) / 255) as u8;
            let mut px = [base[0], base[1], base[2], base_a];
            let sheen_a = ((sa * sheen_y) / 255) as u8;
            px = alpha_composite_pixel(px, 255, 255, 255, sheen_a);
            let rim_diff = row_shape[x].saturating_sub(row_inner[x]) as u32;
            let rim_a = ((rim_diff * u32::from(RIM_ALPHA)) / 255) as u8;
            px = alpha_composite_pixel(px, 255, 255, 255, rim_a);
            let off = x * 4;
            row_rgba[off..off + 4].copy_from_slice(&px);
        }
    }
    (rgba, shape)
}

/// Render an antialiased rounded pill outline ring (`RGBA8 top-down`).
pub fn render_pill_ring(
    width: u32,
    height: u32,
    radius: f32,
    rgb: [u8; 3],
    thickness: f32,
    alpha: u8,
) -> Vec<u8> {
    let w = width.max(4);
    let h = height.max(4);
    let r = radius.clamp(1.0, (w / 2).min(h / 2) as f32);
    let k = if (w as u64) * (h as u64) <= 40_000 { 6 } else { 4 };
    let outer = rounded_rect_mask(w, h, r, 0.0, k);
    let inner = rounded_rect_mask(w, h, r, thickness.max(1.0), k);
    let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
    for (idx, (&o, &i)) in outer.iter().zip(inner.iter()).enumerate() {
        let diff = o.saturating_sub(i);
        if diff == 0 {
            continue;
        }
        let a = ((u32::from(diff) * u32::from(alpha)) / 255) as u8;
        if a > 0 {
            let off = idx * 4;
            rgba[off] = rgb[0];
            rgba[off + 1] = rgb[1];
            rgba[off + 2] = rgb[2];
            rgba[off + 3] = a;
        }
    }
    rgba
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glass_plate_has_opaque_center_clear_corner_and_tint() {
        let (rgba, mask) = render_glass_plate(120, 36, 14, Some([80, 200, 160, 205]), 1.0);
        assert_eq!(rgba.len(), 120 * 36 * 4);
        assert_eq!(mask.len(), 120 * 36);
        assert_eq!(mask[0], 0);
        assert_eq!(&rgba[0..4], &[0, 0, 0, 0]);
        let mid = 18 * 120 + 60;
        assert_eq!(mask[mid], 255);
        let p = &rgba[mid * 4..mid * 4 + 4];
        assert!(p[1] > p[0]);
        assert!(p[3] > 180);
    }

    #[test]
    fn pill_ring_is_hollow_in_center_and_opaque_on_edge() {
        let rgba = render_pill_ring(100, 28, 14.0, [230, 216, 90], 1.5, 220);
        assert_eq!(rgba.len(), 100 * 28 * 4);
        let center = (14 * 100 + 50) * 4;
        assert_eq!(rgba[center + 3], 0);
        let top_edge = (0 * 100 + 50) * 4;
        assert!(rgba[top_edge + 3] > 0);
        assert_eq!(rgba[top_edge], 230);
    }
}
