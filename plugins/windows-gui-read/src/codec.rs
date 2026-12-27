//! RGB crop/downscaler and image encoders for `windows_gui_read`.
//!
//! Encoding delegates to two focused, pure-Rust crates:
//! - `jpeg-encoder` (Viktor Strobel, `github.com/vstroebel/jpeg-encoder`, `(MIT OR Apache-2.0) AND IJG`)
//!   with 4:2:0 chroma subsampling, optimized Huffman tables, and optional AVX2 SIMD.
//! - `png` (`image-rs/image-png`, `MIT OR Apache-2.0`) with adaptive row filtering and DEFLATE compression.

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

    pub fn downscale_if_needed(
        self,
        max_width: Option<u32>,
        max_height: Option<u32>,
    ) -> RawRgbImage {
        let mut scale = 1.0f64;
        if let Some(mw) = max_width {
            if mw > 0 && self.width > mw {
                scale = scale.min(mw as f64 / self.width as f64);
            }
        }
        if let Some(mh) = max_height {
            if mh > 0 && self.height > mh {
                scale = scale.min(mh as f64 / self.height as f64);
            }
        }
        if scale >= 1.0 {
            return self;
        }
        let nw = ((self.width as f64 * scale).round() as u32).max(1);
        let nh = ((self.height as f64 * scale).round() as u32).max(1);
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
}
