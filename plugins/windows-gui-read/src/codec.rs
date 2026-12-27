//! RGB crop/downscaler and image encoders for `windows_gui_read`.
//!
//! Encoding delegates to two focused, pure-Rust crates:
//! - `jpeg-encoder` (Viktor Strobel, `github.com/vstroebel/jpeg-encoder`, `(MIT OR Apache-2.0) AND IJG`)
//!   with 4:2:0 chroma subsampling, optimized Huffman tables, and optional AVX2 SIMD.
//! - `png` (`image-rs/image-png`, `MIT OR Apache-2.0`) with adaptive row filtering and DEFLATE compression.

use fast_image_resize::images::{Image, ImageRef};
use fast_image_resize::{FilterType, PixelType, ResizeAlg, ResizeOptions, Resizer};

/// Selectable SIMD-accelerated image downscale filter (`fast_image_resize`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResizeFilter {
    Nearest,
    Box,
    Bilinear,
    CatmullRom,
    Lanczos3,
}

impl ResizeFilter {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "nearest" => Ok(Self::Nearest),
            "box" => Ok(Self::Box),
            "bilinear" | "triangle" => Ok(Self::Bilinear),
            "catmull_rom" | "catmull-rom" | "bicubic" => Ok(Self::CatmullRom),
            "lanczos3" | "lanczos" => Ok(Self::Lanczos3),
            other => Err(format!(
                "unsupported resize_filter '{other}' (expected 'nearest', 'box', 'bilinear', 'catmull_rom', or 'lanczos3')"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nearest => "nearest",
            Self::Box => "box",
            Self::Bilinear => "bilinear",
            Self::CatmullRom => "catmull_rom",
            Self::Lanczos3 => "lanczos3",
        }
    }

    fn to_resize_alg(self) -> ResizeAlg {
        match self {
            Self::Nearest => ResizeAlg::Nearest,
            Self::Box => ResizeAlg::Convolution(FilterType::Box),
            Self::Bilinear => ResizeAlg::Convolution(FilterType::Bilinear),
            Self::CatmullRom => ResizeAlg::Convolution(FilterType::CatmullRom),
            Self::Lanczos3 => ResizeAlg::Convolution(FilterType::Lanczos3),
        }
    }
}
#[derive(Debug, Clone)]
pub struct RawRgbImage {
    pub width: u32,
    pub height: u32,
    /// Packed 24-bit RGB pixels (`width * height * 3` bytes).
    pub rgb: Vec<u8>,
}

impl RawRgbImage {
    /// Extracts an exact pixel sub-rectangle `(rel_x, rel_y, width, height)` using checked arithmetic.
    pub fn crop(&self, rel_x: u32, rel_y: u32, width: u32, height: u32) -> Result<RawRgbImage, String> {
        if width == 0 || height == 0 {
            return Err("crop width and height must be positive".to_string());
        }
        let end_x = rel_x
            .checked_add(width)
            .ok_or_else(|| "crop x + width overflow".to_string())?;
        let end_y = rel_y
            .checked_add(height)
            .ok_or_else(|| "crop y + height overflow".to_string())?;
        if end_x > self.width || end_y > self.height {
            return Err(format!(
                "crop rectangle ({rel_x},{rel_y} {width}x{height}) exceeds image bounds ({}x{})",
                self.width, self.height
            ));
        }
        let expected_src = (self.width as usize)
            .checked_mul(self.height as usize)
            .and_then(|p| p.checked_mul(3))
            .ok_or_else(|| "source image byte size overflow".to_string())?;
        if self.rgb.len() < expected_src {
            return Err("source image RGB buffer is smaller than declared dimensions".to_string());
        }
        let out_bytes = (width as usize)
            .checked_mul(height as usize)
            .and_then(|p| p.checked_mul(3))
            .ok_or_else(|| "cropped image byte size overflow".to_string())?;
        let mut out = Vec::with_capacity(out_bytes);
        let src_stride = self.width as usize * 3;
        let row_bytes = width as usize * 3;
        let x_off = rel_x as usize * 3;
        for row in 0..height as usize {
            let src_start = (rel_y as usize + row) * src_stride + x_off;
            out.extend_from_slice(&self.rgb[src_start..src_start + row_bytes]);
        }
        Ok(RawRgbImage { width, height, rgb: out })
    }

    pub fn target_downscale_dims(
        width: u32,
        height: u32,
        max_width: Option<u32>,
        max_height: Option<u32>,
    ) -> Option<(u32, u32)> {
        let mut scale = 1.0f64;
        if let Some(mw) = max_width {
            if mw > 0 && width > mw {
                scale = scale.min(mw as f64 / width as f64);
            }
        }
        if let Some(mh) = max_height {
            if mh > 0 && height > mh {
                scale = scale.min(mh as f64 / height as f64);
            }
        }
        if scale >= 1.0 {
            return None;
        }
        let nw = ((width as f64 * scale).round() as u32).max(1);
        let nh = ((height as f64 * scale).round() as u32).max(1);
        Some((nw, nh))
    }

    #[allow(dead_code)]
    pub fn downscale_if_needed(
        self,
        max_width: Option<u32>,
        max_height: Option<u32>,
    ) -> RawRgbImage {
        self.downscale_if_needed_with_filter(max_width, max_height, ResizeFilter::Bilinear)
            .unwrap_or_else(|_| RawRgbImage {
                width: 1,
                height: 1,
                rgb: vec![0, 0, 0],
            })
    }

    /// Downscales the image if it exceeds `max_width` or `max_height` using
    /// `fast_image_resize` SIMD (`AVX2`/`SSE4.1`/`NEON` runtime dispatch).
    pub fn downscale_if_needed_with_filter(
        self,
        max_width: Option<u32>,
        max_height: Option<u32>,
        filter: ResizeFilter,
    ) -> Result<RawRgbImage, String> {
        let Some((nw, nh)) = Self::target_downscale_dims(self.width, self.height, max_width, max_height) else {
            return Ok(self);
        };
        self.resize_exact_simd(nw, nh, filter)
    }

    pub fn resize_exact_simd(
        &self,
        nw: u32,
        nh: u32,
        filter: ResizeFilter,
    ) -> Result<RawRgbImage, String> {
        if nw == 0 || nh == 0 {
            return Err("resize target dimensions must be positive".to_string());
        }
        let expected = (self.width as usize)
            .checked_mul(self.height as usize)
            .and_then(|p| p.checked_mul(3))
            .ok_or_else(|| "source image byte size overflow".to_string())?;
        if self.rgb.len() != expected {
            return Err("source image RGB buffer length does not match dimensions".to_string());
        }
        let src_img = ImageRef::new(self.width, self.height, &self.rgb, PixelType::U8x3)
            .map_err(|e| format!("fast_image_resize src init failed: {e}"))?;
        let mut dst_img = Image::new(nw, nh, PixelType::U8x3);
        let mut resizer = Resizer::new();
        let options = ResizeOptions::new().resize_alg(filter.to_resize_alg());
        resizer
            .resize(&src_img, &mut dst_img, Some(&options))
            .map_err(|e| format!("fast_image_resize failed: {e}"))?;
        Ok(RawRgbImage {
            width: nw,
            height: nh,
            rgb: dst_img.into_vec(),
        })
    }

    /// Samples the top-left corner pixel RGB for border padding (falls back to white if empty).
    pub fn sample_corner_rgb(&self) -> [u8; 3] {
        if self.rgb.len() >= 3 { [self.rgb[0], self.rgb[1], self.rgb[2]] } else { [255, 255, 255] }
    }

    /// Adds a uniform `pad_px` border on all four sides using `border_rgb`.
    pub fn pad_border_rgb(&self, pad_px: u32, border_rgb: [u8; 3]) -> Result<RawRgbImage, String> {
        if pad_px == 0 { return Ok(self.clone()); }
        let expected = (self.width as usize).checked_mul(self.height as usize).and_then(|p| p.checked_mul(3)).ok_or_else(|| "source image byte size overflow".to_string())?;
        if self.rgb.len() != expected { return Err("source image RGB buffer length does not match dimensions".to_string()); }
        let pad2 = pad_px.checked_mul(2).ok_or_else(|| "padding overflow".to_string())?;
        let nw = self.width.checked_add(pad2).ok_or_else(|| "padded width overflow".to_string())?;
        let nh = self.height.checked_add(pad2).ok_or_else(|| "padded height overflow".to_string())?;
        let total_bytes = (nw as usize).checked_mul(nh as usize).and_then(|p| p.checked_mul(3)).ok_or_else(|| "padded byte size overflow".to_string())?;
        let mut out = vec![0u8; total_bytes];
        for px in out.as_chunks_mut::<3>().0 { *px = border_rgb; }
        let src_row_bytes = (self.width as usize) * 3;
        let dst_stride = (nw as usize) * 3;
        let x_off = (pad_px as usize) * 3;
        for y in 0..self.height as usize {
            let s = y * src_row_bytes;
            let d = (y + pad_px as usize) * dst_stride + x_off;
            out[d..d + src_row_bytes].copy_from_slice(&self.rgb[s..s + src_row_bytes]);
        }
        Ok(RawRgbImage { width: nw, height: nh, rgb: out })
    }

    #[cfg(test)]
    pub(crate) fn resize_exact_legacy_scalar_nearest(&self, nw: u32, nh: u32) -> RawRgbImage {
        let mut out = vec![0u8; (nw as usize) * (nh as usize) * 3];
        for y in 0..nh {
            let sy =
                ((y as u64 * self.height as u64) / nh as u64).min(self.height as u64 - 1) as usize;
            for x in 0..nw {
                let sx = ((x as u64 * self.width as u64) / nw as u64).min(self.width as u64 - 1)
                    as usize;
                let src = (sy * self.width as usize + sx) * 3;
                let dst = (y as usize * nw as usize + x as usize) * 3;
                out[dst..dst + 3].copy_from_slice(&self.rgb[src..src + 3]);
            }
        }
        RawRgbImage {
            width: nw,
            height: nh,
            rgb: out,
        }
    }
}

/// Encodes an RGB24 image as a compressed lossless PNG via `image-rs/image-png`.
pub fn encode_png(img: &RawRgbImage) -> Result<Vec<u8>, String> {
    if img.width == 0 || img.height == 0 {
        return Err("image dimensions must be positive".to_string());
    }
    let expected = (img.width as usize)
        .checked_mul(img.height as usize)
        .and_then(|p| p.checked_mul(3))
        .ok_or_else(|| "image byte size overflow".to_string())?;
    if img.rgb.len() != expected {
        return Err("image RGB buffer length does not match dimensions".to_string());
    }
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, img.width, img.height);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Balanced);
        encoder.set_filter(png::Filter::Adaptive);
        let mut writer = encoder
            .write_header()
            .map_err(|e| format!("PNG header encode failed: {e}"))?;
        writer
            .write_image_data(&img.rgb)
            .map_err(|e| format!("PNG data encode failed: {e}"))?;
    }
    Ok(out)
}

/// Explicit JPEG chroma subsampling mode (`420` for smallest size, `444` for chroma fidelity).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JpegSubsampling {
    Sub420,
    Sub444,
}

impl JpegSubsampling {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "420" | "4:2:0" => Ok(Self::Sub420),
            "444" | "4:4:4" => Ok(Self::Sub444),
            other => Err(format!(
                "unsupported jpeg_subsampling '{other}' (expected '420' or '444')"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sub420 => "420",
            Self::Sub444 => "444",
        }
    }

    fn to_sampling_factor(self) -> jpeg_encoder::SamplingFactor {
        match self {
            Self::Sub420 => jpeg_encoder::SamplingFactor::R_4_2_0,
            Self::Sub444 => jpeg_encoder::SamplingFactor::R_4_4_4,
        }
    }
}

/// Encodes an RGB24 image as a baseline JFIF JPEG via `vstroebel/jpeg-encoder` (default 4:2:0).
#[allow(dead_code)]
pub fn encode_jpeg(img: &RawRgbImage, quality: u8) -> Result<Vec<u8>, String> {
    encode_jpeg_with_subsampling(img, quality, JpegSubsampling::Sub420)
}

/// Encodes an RGB24 image as a baseline JFIF JPEG with explicit chroma subsampling (`420` or `444`).
pub fn encode_jpeg_with_subsampling(
    img: &RawRgbImage,
    quality: u8,
    subsampling: JpegSubsampling,
) -> Result<Vec<u8>, String> {
    if img.width == 0 || img.height == 0 {
        return Err("image dimensions must be positive".to_string());
    }
    let width = u16::try_from(img.width)
        .map_err(|_| format!("JPEG width {} exceeds u16::MAX", img.width))?;
    let height = u16::try_from(img.height)
        .map_err(|_| format!("JPEG height {} exceeds u16::MAX", img.height))?;
    let expected = (img.width as usize)
        .checked_mul(img.height as usize)
        .and_then(|p| p.checked_mul(3))
        .ok_or_else(|| "image byte size overflow".to_string())?;
    if img.rgb.len() != expected {
        return Err("image RGB buffer length does not match dimensions".to_string());
    }
    let mut out = Vec::new();
    let mut encoder = jpeg_encoder::Encoder::new(&mut out, quality.clamp(1, 100));
    encoder.set_sampling_factor(subsampling.to_sampling_factor());
    encoder.set_optimized_huffman_tables(true);
    encoder
        .encode(&img.rgb, width, height, jpeg_encoder::ColorType::Rgb)
        .map_err(|e| format!("JPEG encode failed: {e}"))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_rgb(w: u32, h: u32) -> RawRgbImage {
        let mut rgb = vec![0u8; (w as usize) * (h as usize) * 3];
        for y in 0..h as usize {
            for x in 0..w as usize {
                let idx = (y * w as usize + x) * 3;
                rgb[idx] = ((x * 7) % 256) as u8;
                rgb[idx + 1] = ((y * 5) % 256) as u8;
                rgb[idx + 2] = (((x + y) * 3) % 256) as u8;
            }
        }
        RawRgbImage {
            width: w,
            height: h,
            rgb,
        }
    }

    #[test]
    fn encodes_valid_png_and_jpeg_headers_and_downscales() {
        let img = sample_rgb(64, 48);
        let png_bytes = encode_png(&img).unwrap();
        assert!(png_bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]));
        assert!(png_bytes.ends_with(&[0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82]));
        // Lossless round-trip decode check
        let decoder = png::Decoder::new(std::io::Cursor::new(&png_bytes));
        let mut reader = decoder.read_info().unwrap();
        let mut decoded = vec![0u8; reader.output_buffer_size().unwrap()];
        let info = reader.next_frame(&mut decoded).unwrap();
        assert_eq!(info.width, 64);
        assert_eq!(info.height, 48);
        assert_eq!(&decoded[..info.buffer_size()], img.rgb.as_slice());

        let jpg_bytes = encode_jpeg(&img, 80).unwrap();
        assert!(jpg_bytes.starts_with(&[0xFF, 0xD8, 0xFF, 0xE0]));
        assert!(jpg_bytes.ends_with(&[0xFF, 0xD9]));
        assert!(jpg_bytes.len() < img.rgb.len());

        let small = img.downscale_if_needed(Some(32), Some(32));
        assert_eq!(small.width, 32);
        assert_eq!(small.height, 24);
    }

    #[test]
    fn encodes_jpeg_420_and_444_subsampling_modes() {
        fn sof0_y_sampling_byte(jpeg: &[u8]) -> Option<u8> {
            let mut i = 2;
            while i + 4 < jpeg.len() {
                if jpeg[i] != 0xFF { return None; }
                let marker = jpeg[i + 1];
                let seg_len = u16::from_be_bytes([jpeg[i + 2], jpeg[i + 3]]) as usize;
                if marker == 0xC0 && i + 12 < jpeg.len() {
                    // SOF0: len(2) + precision(1) + height(2) + width(2) + ncomp(1) + comp1_id(1) + comp1_sampling(1)
                    return Some(jpeg[i + 11]);
                }
                i += 2 + seg_len;
            }
            None
        }

        let img = sample_rgb(64, 48);
        let j420 = encode_jpeg_with_subsampling(&img, 80, JpegSubsampling::Sub420).unwrap();
        let j444 = encode_jpeg_with_subsampling(&img, 80, JpegSubsampling::Sub444).unwrap();
        assert_eq!(sof0_y_sampling_byte(&j420), Some(0x22)); // 2x2 luma = 4:2:0
        assert_eq!(sof0_y_sampling_byte(&j444), Some(0x11)); // 1x1 luma = 4:4:4
        assert_eq!(JpegSubsampling::parse("420").unwrap(), JpegSubsampling::Sub420);
        assert_eq!(JpegSubsampling::parse("4:4:4").unwrap(), JpegSubsampling::Sub444);
        assert!(JpegSubsampling::parse("422").is_err());
    }


    #[test]
    fn simd_resize_filters_preserve_bounds_and_thin_ui_lines() {
        assert_eq!(ResizeFilter::parse("nearest").unwrap(), ResizeFilter::Nearest);
        assert_eq!(ResizeFilter::parse("box").unwrap(), ResizeFilter::Box);
        assert_eq!(ResizeFilter::parse("bilinear").unwrap(), ResizeFilter::Bilinear);
        assert_eq!(ResizeFilter::parse("triangle").unwrap(), ResizeFilter::Bilinear);
        assert_eq!(ResizeFilter::parse("catmull_rom").unwrap(), ResizeFilter::CatmullRom);
        assert_eq!(ResizeFilter::parse("bicubic").unwrap(), ResizeFilter::CatmullRom);
        assert_eq!(ResizeFilter::parse("lanczos3").unwrap(), ResizeFilter::Lanczos3);
        assert!(ResizeFilter::parse("invalid_filter").is_err());

        // 90x60 white canvas with a 1px dark horizontal hairline at y = 31 (offset % 3 == 1).
        let (w, h) = (90usize, 60usize);
        let mut rgb = vec![250u8; w * h * 3];
        for x in 0..w {
            let i = (31 * w + x) * 3;
            rgb[i] = 10;
            rgb[i + 1] = 10;
            rgb[i + 2] = 10;
        }
        let img = RawRgbImage {
            width: w as u32,
            height: h as u32,
            rgb,
        };

        // No-op when already within bounds.
        let same = img
            .clone()
            .downscale_if_needed_with_filter(Some(120), Some(120), ResizeFilter::Bilinear)
            .unwrap();
        assert_eq!((same.width, same.height), (90, 60));

        // Legacy scalar nearest drops the y=31 hairline completely on 3x downscale (90x60 -> 30x20).
        let legacy = img.resize_exact_legacy_scalar_nearest(30, 20);
        let legacy_min = legacy.rgb.iter().copied().min().unwrap();
        assert_eq!(legacy_min, 250, "legacy nearest drops 1px line at y=31");

        // All filtered SIMD downscales preserve the 1px hairline cleanly.
        for f in [
            ResizeFilter::Box,
            ResizeFilter::Bilinear,
            ResizeFilter::CatmullRom,
            ResizeFilter::Lanczos3,
        ] {
            let out = img
                .clone()
                .downscale_if_needed_with_filter(Some(30), Some(20), f)
                .unwrap();
            assert_eq!((out.width, out.height), (30, 20));
            let min_val = out.rgb.iter().copied().min().unwrap();
            assert!(
                min_val < 220,
                "filter {:?} should preserve 1px UI hairline (min_val={})",
                f,
                min_val
            );
        }
    }
    #[test]
    #[ignore = "Manual STEP-52B1 resize benchmark in staging-opt"]
    fn bench_step52b1_resize_matrix() {
        use std::time::Instant;

        fn pct(sorted: &[f64], p: f64) -> f64 {
            if sorted.is_empty() {
                return 0.0;
            }
            let idx = ((p / 100.0) * (sorted.len().saturating_sub(1) as f64)).round() as usize;
            sorted[idx.min(sorted.len() - 1)]
        }

        fn psnr_and_mae(a: &[u8], b: &[u8]) -> (f64, f64) {
            assert_eq!(a.len(), b.len());
            let mut mse_sum = 0.0f64;
            let mut mae_sum = 0.0f64;
            for (&x, &y) in a.iter().zip(b.iter()) {
                let d = (x as f64 - y as f64).abs();
                mae_sum += d;
                mse_sum += d * d;
            }
            let n = a.len().max(1) as f64;
            let mae = mae_sum / n;
            let mse = mse_sum / n;
            let psnr = if mse <= 1e-12 {
                99.99
            } else {
                10.0 * ((255.0 * 255.0) / mse).log10()
            };
            ((psnr * 100.0).round() / 100.0, (mae * 100.0).round() / 100.0)
        }

        fn make_ui_text_4k() -> RawRgbImage {
            let (w, h) = (3840usize, 2160usize);
            let mut rgb = vec![248u8; w * h * 3];
            // Dark sidebar + top bar
            for y in 0..h {
                for x in 0..520 {
                    let i = (y * w + x) * 3;
                    rgb[i] = 28;
                    rgb[i + 1] = 31;
                    rgb[i + 2] = 38;
                }
            }
            for y in 0..96 {
                for x in 520..w {
                    let i = (y * w + x) * 3;
                    rgb[i] = 240;
                    rgb[i + 1] = 242;
                    rgb[i + 2] = 246;
                }
            }
            // Crisp 1px horizontal UI hairlines at y = 121, 127, 133... (offset % 3 == 1 to test nearest-neighbor aliasing!)
            for row_idx in 0..40 {
                let y = 121 + row_idx * 30;
                for x in 600..3600 {
                    let i = (y * w + x) * 3;
                    rgb[i] = 20;
                    rgb[i + 1] = 20;
                    rgb[i + 2] = 24;
                }
                // Simulated 1px-stroke glyph blocks every 12px along each text row
                for gx in (620..3500).step_by(12) {
                    for dy in 4..18 {
                        let yy = y + dy;
                        if yy < h {
                            // vertical stem at gx + 1 (offset % 3 == 1!)
                            let i1 = (yy * w + gx + 1) * 3;
                            rgb[i1] = 18;
                            rgb[i1 + 1] = 24;
                            rgb[i1 + 2] = 36;
                            if dy == 4 || dy == 10 || dy == 17 {
                                for dx in 1..8 {
                                    let i2 = (yy * w + gx + dx) * 3;
                                    rgb[i2] = 18;
                                    rgb[i2 + 1] = 24;
                                    rgb[i2 + 2] = 36;
                                }
                            }
                        }
                    }
                }
            }
            RawRgbImage {
                width: w as u32,
                height: h as u32,
                rgb,
            }
        }

        fn make_photo_4k() -> RawRgbImage {
            let (w, h) = (3840usize, 2160usize);
            let mut rgb = vec![0u8; w * h * 3];
            for y in 0..h {
                let yf = y as f64 / h as f64;
                for x in 0..w {
                    let xf = x as f64 / w as f64;
                    let wave = ((xf * 90.0).sin() * (yf * 60.0).cos() * 40.0) as i32;
                    let r = ((xf * 200.0) as i32 + 25 + wave).clamp(0, 255) as u8;
                    let g = ((yf * 190.0) as i32 + 30 - wave / 2).clamp(0, 255) as u8;
                    let b = (((1.0 - xf * 0.5) * 180.0) as i32 + wave / 3).clamp(0, 255) as u8;
                    let i = (y * w + x) * 3;
                    rgb[i] = r;
                    rgb[i + 1] = g;
                    rgb[i + 2] = b;
                }
            }
            RawRgbImage {
                width: w as u32,
                height: h as u32,
                rgb,
            }
        }

        fn thin_line_survival(down: &RawRgbImage) -> f64 {
            // In 4K -> 1280x720 (3x), source y = 121 + row_idx * 30 maps to dst y = 40 + row_idx * 10
            let mut survived = 0usize;
            let total = 40usize;
            for row_idx in 0..total {
                let y = 40 + row_idx * 10;
                if y >= down.height as usize {
                    continue;
                }
                // Check average luma along x = 220..1180 compared to white background (248)
                let mut min_luma = 255.0f64;
                for dy in 0..=1 {
                    let yy = (y + dy).min(down.height as usize - 1);
                    let mut sum = 0.0f64;
                    let mut cnt = 0usize;
                    for x in 220..1180 {
                        let i = (yy * down.width as usize + x) * 3;
                        sum += down.rgb[i] as f64;
                        cnt += 1;
                    }
                    let avg = sum / cnt as f64;
                    if avg < min_luma {
                        min_luma = avg;
                    }
                }
                if min_luma < 230.0 {
                    survived += 1;
                }
            }
            ((survived as f64 / total as f64) * 1000.0).round() / 10.0
        }

        let n = 15usize;
        let mut workloads: Vec<(String, RawRgbImage, u32, u32, bool)> = vec![
            ("4k_ui_text_to_1280".into(), make_ui_text_4k(), 1280, 720, true),
            ("4k_photo_to_1280".into(), make_photo_4k(), 1280, 720, false),
        ];

        #[cfg(windows)]
        {
            use crate::win32::{GuiBackend, RealWindowsBackend};
            let backend = RealWindowsBackend;
            if let Ok(frame) = backend.capture_display("DISPLAY2") {
                workloads.push(("4k_live_disp2_120dpi_to_1280".into(), frame.image, 1280, 720, false));
            }
            if let Ok(frame) = backend.capture_display("DISPLAY1") {
                workloads.push(("1080p_live_disp1_96dpi_to_1280".into(), frame.image, 1280, 720, false));
            }
            if let Ok(hwnd_str) = std::env::var("SMH_BENCH_HWND") {
                if let Ok(hwnd) = hwnd_str.parse::<u64>() {
                    if let Ok(frame) = backend.capture_window(hwnd) {
                        if let Ok(cropped) = frame.image.crop(160, 90, 1600, 900) {
                            workloads.push(("crop_1600x900_chatgpt_to_800".into(), cropped, 800, 450, false));
                        }
                        workloads.push(("1080p_live_chatgpt_120dpi_to_1280".into(), frame.image, 1280, 720, false));
                    }
                }
            }
        }

        let mut report = serde_json::Map::new();
        for (name, src, nw, nh, check_lines) in workloads {
            let ref_lanczos = src.resize_exact_simd(nw, nh, ResizeFilter::Lanczos3).unwrap();
            let methods: Vec<(&str, Option<ResizeFilter>)> = vec![
                ("legacy_scalar_nearest", None),
                ("simd_nearest", Some(ResizeFilter::Nearest)),
                ("simd_box", Some(ResizeFilter::Box)),
                ("simd_bilinear", Some(ResizeFilter::Bilinear)),
                ("simd_catmull_rom", Some(ResizeFilter::CatmullRom)),
                ("simd_lanczos3", Some(ResizeFilter::Lanczos3)),
            ];
            let mut rows = Vec::new();
            for (mname, filt_opt) in methods {
                let mut times = Vec::with_capacity(n);
                let mut last_img = None;
                for _ in 0..n {
                    let t0 = Instant::now();
                    let out = match filt_opt {
                        None => src.resize_exact_legacy_scalar_nearest(nw, nh),
                        Some(f) => src.resize_exact_simd(nw, nh, f).unwrap(),
                    };
                    times.push(t0.elapsed().as_secs_f64() * 1000.0);
                    last_img = Some(out);
                }
                times.sort_by(|a, b| a.total_cmp(b));
                let out = last_img.unwrap();
                let mut enc_times = Vec::with_capacity(5);
                let mut jpg_len = 0usize;
                for _ in 0..5 {
                    let te = Instant::now();
                    let j = encode_jpeg(&out, 80).unwrap();
                    enc_times.push(te.elapsed().as_secs_f64() * 1000.0);
                    jpg_len = j.len();
                }
                enc_times.sort_by(|a, b| a.total_cmp(b));
                let png_len = encode_png(&out).unwrap().len();
                let (psnr, mae) = psnr_and_mae(&out.rgb, &ref_lanczos.rgb);
                let survival = if check_lines {
                    Some(thin_line_survival(&out))
                } else {
                    None
                };
                rows.push(serde_json::json!({
                    "method": mname,
                    "p50_ms": (pct(&times, 50.0) * 100.0).round() / 100.0,
                    "p95_ms": (pct(&times, 95.0) * 100.0).round() / 100.0,
                    "jpeg_enc_p50_ms": (pct(&enc_times, 50.0) * 100.0).round() / 100.0,
                    "jpeg_bytes": jpg_len,
                    "png_bytes": png_len,
                    "psnr_vs_lanczos3_db": psnr,
                    "mae_vs_lanczos3": mae,
                    "thin_line_survival_pct": survival,
                }));
            }
            report.insert(name, serde_json::Value::Array(rows));
        }
        println!("BENCH_52B1_JSON={}", serde_json::to_string(&report).unwrap());
    }
}