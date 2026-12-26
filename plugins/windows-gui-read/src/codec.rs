//! Zero-dependency pure-Rust RGB downscaler, RFC 2083 PNG encoder, and baseline JFIF JPEG encoder.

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

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let mut a = 1u32;
    let mut b = 0u32;
    for &byte in data {
        a = (a + byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn push_png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = crc32(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// Encodes an RGB24 image as a valid RFC 2083 PNG using uncompressed DEFLATE stored blocks.
pub fn encode_png(img: &RawRgbImage) -> Vec<u8> {
    let row_bytes = img.width as usize * 3;
    let mut raw = Vec::with_capacity((row_bytes + 1) * img.height as usize);
    for y in 0..img.height as usize {
        raw.push(0); // filter type 0 (None)
        let start = y * row_bytes;
        raw.extend_from_slice(&img.rgb[start..start + row_bytes]);
    }

    // Wrap raw scanlines in RFC 1950 zlib stream with RFC 1951 stored blocks.
    let mut zlib = Vec::with_capacity(raw.len() + (raw.len() / 65535 + 1) * 5 + 6);
    zlib.push(0x78);
    zlib.push(0x01);
    let mut pos = 0usize;
    while pos < raw.len() {
        let len = (raw.len() - pos).min(65_535);
        let is_final = pos + len == raw.len();
        zlib.push(if is_final { 1 } else { 0 });
        let len16 = len as u16;
        zlib.extend_from_slice(&len16.to_le_bytes());
        zlib.extend_from_slice(&(!len16).to_le_bytes());
        zlib.extend_from_slice(&raw[pos..pos + len]);
        pos += len;
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut out = Vec::with_capacity(zlib.len() + 64);
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&img.width.to_be_bytes());
    ihdr.extend_from_slice(&img.height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(2); // color type: Truecolor RGB
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    push_png_chunk(&mut out, b"IHDR", &ihdr);
    push_png_chunk(&mut out, b"IDAT", &zlib);
    push_png_chunk(&mut out, b"IEND", &[]);
    out
}

const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
    13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
    52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

const STD_LUMA_Q: [u8; 64] = [
    16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69, 56,
    14, 17, 22, 29, 51, 87, 80, 62, 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113,
    92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99,
];

const STD_CHROMA_Q: [u8; 64] = [
    17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99, 24, 26, 56, 99, 99, 99, 99, 99,
    47, 66, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
];

const DC_LUMA_BITS: [u8; 16] = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];
const DC_LUMA_VALS: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
const DC_CHROMA_BITS: [u8; 16] = [0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0];
const DC_CHROMA_VALS: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];

const AC_LUMA_BITS: [u8; 16] = [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 125];
const AC_LUMA_VALS: [u8; 162] = [
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
    0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52, 0xd1, 0xf0,
    0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
    0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
    0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
    0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
    0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5,
    0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2,
    0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
    0xf9, 0xfa,
];

const AC_CHROMA_BITS: [u8; 16] = [0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 119];
const AC_CHROMA_VALS: [u8; 162] = [
    0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71,
    0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33, 0x52, 0xf0,
    0x15, 0x62, 0x72, 0xd1, 0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1, 0x17, 0x18, 0x19, 0x1a, 0x26,
    0x27, 0x28, 0x29, 0x2a, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
    0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5,
    0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3,
    0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda,
    0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
    0xf9, 0xfa,
];

fn build_huff_table(bits: &[u8; 16], vals: &[u8]) -> [(u16, u8); 256] {
    let mut table = [(0u16, 0u8); 256];
    let mut code = 0u16;
    let mut k = 0usize;
    for (len_idx, &count) in bits.iter().enumerate() {
        let bit_len = (len_idx + 1) as u8;
        for _ in 0..count {
            table[vals[k] as usize] = (code, bit_len);
            code += 1;
            k += 1;
        }
        code <<= 1;
    }
    table
}

fn scale_qtable(base: &[u8; 64], quality: u8) -> [u8; 64] {
    let q = quality.clamp(1, 100) as i32;
    let scale = if q < 50 { 5000 / q } else { 200 - q * 2 };
    let mut out = [1u8; 64];
    for i in 0..64 {
        let v = ((base[i] as i32 * scale + 50) / 100).clamp(1, 255);
        out[i] = v as u8;
    }
    out
}

fn fdct_8x8(block: &[f32; 64]) -> [f32; 64] {
    use std::f32::consts::PI;
    let mut cos_tbl = [[0.0f32; 8]; 8];
    for (u, row) in cos_tbl.iter_mut().enumerate() {
        for (x, cell) in row.iter_mut().enumerate() {
            *cell = (((2 * x + 1) as f32) * (u as f32) * PI / 16.0).cos();
        }
    }
    let mut tmp = [0.0f32; 64];
    for y in 0..8 {
        for u in 0..8 {
            let mut sum = 0.0f32;
            for x in 0..8 {
                sum += block[y * 8 + x] * cos_tbl[u][x];
            }
            let cu = if u == 0 { 0.707_106_77 } else { 1.0 };
            tmp[y * 8 + u] = 0.5 * cu * sum;
        }
    }
    let mut out = [0.0f32; 64];
    for u in 0..8 {
        for v in 0..8 {
            let mut sum = 0.0f32;
            for y in 0..8 {
                sum += tmp[y * 8 + u] * cos_tbl[v][y];
            }
            let cv = if v == 0 { 0.707_106_77 } else { 1.0 };
            out[v * 8 + u] = 0.5 * cv * sum;
        }
    }
    out
}

struct BitWriter<'a> {
    out: &'a mut Vec<u8>,
    buf: u32,
    bits: u8,
}

impl<'a> BitWriter<'a> {
    fn new(out: &'a mut Vec<u8>) -> Self {
        Self {
            out,
            buf: 0,
            bits: 0,
        }
    }

    fn write_bits(&mut self, value: u16, count: u8) {
        self.buf = (self.buf << count) | (value as u32 & ((1u32 << count) - 1));
        self.bits += count;
        while self.bits >= 8 {
            self.bits -= 8;
            let byte = ((self.buf >> self.bits) & 0xFF) as u8;
            self.out.push(byte);
            if byte == 0xFF {
                self.out.push(0x00);
            }
        }
    }

    fn flush(&mut self) {
        if self.bits > 0 {
            let pad = 8 - self.bits;
            self.write_bits((1u16 << pad) - 1, pad);
        }
    }
}

fn bit_category(v: i32) -> (u8, u16) {
    if v == 0 {
        return (0, 0);
    }
    let abs = v.unsigned_abs();
    let cat = (32 - abs.leading_zeros()) as u8;
    let bits = if v > 0 {
        v as u16
    } else {
        (v + (1 << cat) - 1) as u16
    };
    (cat, bits)
}

fn encode_block(
    bw: &mut BitWriter<'_>,
    block: &[f32; 64],
    qtable: &[u8; 64],
    dc_huff: &[(u16, u8); 256],
    ac_huff: &[(u16, u8); 256],
    prev_dc: &mut i32,
) {
    let dct = fdct_8x8(block);
    let mut zz = [0i32; 64];
    for i in 0..64 {
        let idx = ZIGZAG[i];
        zz[i] = (dct[idx] / qtable[idx] as f32).round() as i32;
    }

    let diff = zz[0] - *prev_dc;
    *prev_dc = zz[0];
    let (dc_cat, dc_bits) = bit_category(diff);
    let (h_code, h_len) = dc_huff[dc_cat as usize];
    bw.write_bits(h_code, h_len);
    if dc_cat > 0 {
        bw.write_bits(dc_bits, dc_cat);
    }

    let mut zero_run = 0u8;
    for &ac in &zz[1..] {
        if ac == 0 {
            zero_run += 1;
            continue;
        }
        while zero_run >= 16 {
            let (z_code, z_len) = ac_huff[0xF0];
            bw.write_bits(z_code, z_len);
            zero_run -= 16;
        }
        let (ac_cat, ac_bits) = bit_category(ac);
        let sym = (zero_run << 4) | ac_cat;
        let (a_code, a_len) = ac_huff[sym as usize];
        bw.write_bits(a_code, a_len);
        bw.write_bits(ac_bits, ac_cat);
        zero_run = 0;
    }
    if zero_run > 0 {
        let (eob_code, eob_len) = ac_huff[0x00];
        bw.write_bits(eob_code, eob_len);
    }
}

/// Encodes an RGB24 image as a standard baseline JFIF JPEG (4:4:4 YCbCr).
pub fn encode_jpeg(img: &RawRgbImage, quality: u8) -> Vec<u8> {
    let q_y = scale_qtable(&STD_LUMA_Q, quality);
    let q_c = scale_qtable(&STD_CHROMA_Q, quality);
    let dc_y = build_huff_table(&DC_LUMA_BITS, &DC_LUMA_VALS);
    let ac_y = build_huff_table(&AC_LUMA_BITS, &AC_LUMA_VALS);
    let dc_c = build_huff_table(&DC_CHROMA_BITS, &DC_CHROMA_VALS);
    let ac_c = build_huff_table(&AC_CHROMA_BITS, &AC_CHROMA_VALS);

    let mut out = Vec::with_capacity((img.width as usize * img.height as usize) / 2 + 1024);
    // SOI + APP0 JFIF
    out.extend_from_slice(&[
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00,
        0x01, 0x00, 0x01, 0x00, 0x00,
    ]);
    // DQT (luma id 0, chroma id 1) in zigzag order
    for (id, qt) in [(0u8, &q_y), (1u8, &q_c)] {
        out.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, id]);
        for &idx in &ZIGZAG {
            out.push(qt[idx]);
        }
    }
    // SOF0 (baseline DCT, 8-bit, 3 components, 1x1 sampling)
    let w = img.width.min(u16::MAX as u32) as u16;
    let h = img.height.min(u16::MAX as u32) as u16;
    out.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x11, 0x08]);
    out.extend_from_slice(&h.to_be_bytes());
    out.extend_from_slice(&w.to_be_bytes());
    out.extend_from_slice(&[0x03, 0x01, 0x11, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01]);
    // DHT
    let write_dht = |buf: &mut Vec<u8>, tc_th: u8, bits: &[u8; 16], vals: &[u8]| {
        let len = (2 + 1 + 16 + vals.len()) as u16;
        buf.extend_from_slice(&[0xFF, 0xC4]);
        buf.extend_from_slice(&len.to_be_bytes());
        buf.push(tc_th);
        buf.extend_from_slice(bits);
        buf.extend_from_slice(vals);
    };
    write_dht(&mut out, 0x00, &DC_LUMA_BITS, &DC_LUMA_VALS);
    write_dht(&mut out, 0x10, &AC_LUMA_BITS, &AC_LUMA_VALS);
    write_dht(&mut out, 0x01, &DC_CHROMA_BITS, &DC_CHROMA_VALS);
    write_dht(&mut out, 0x11, &AC_CHROMA_BITS, &AC_CHROMA_VALS);
    // SOS
    out.extend_from_slice(&[
        0xFF, 0xDA, 0x00, 0x0C, 0x03, 0x01, 0x00, 0x02, 0x11, 0x03, 0x11, 0x00, 0x3F, 0x00,
    ]);

    let mut bw = BitWriter::new(&mut out);
    let mut prev_y = 0i32;
    let mut prev_cb = 0i32;
    let mut prev_cr = 0i32;

    for by in (0..img.height as usize).step_by(8) {
        for bx in (0..img.width as usize).step_by(8) {
            let mut y_blk = [0.0f32; 64];
            let mut cb_blk = [0.0f32; 64];
            let mut cr_blk = [0.0f32; 64];
            for dy in 0..8 {
                let sy = (by + dy).min(img.height as usize - 1);
                for dx in 0..8 {
                    let sx = (bx + dx).min(img.width as usize - 1);
                    let idx = (sy * img.width as usize + sx) * 3;
                    let r = img.rgb[idx] as f32;
                    let g = img.rgb[idx + 1] as f32;
                    let b = img.rgb[idx + 2] as f32;
                    let p = dy * 8 + dx;
                    y_blk[p] = 0.299 * r + 0.587 * g + 0.114 * b - 128.0;
                    cb_blk[p] = -0.168_736 * r - 0.331_264 * g + 0.5 * b;
                    cr_blk[p] = 0.5 * r - 0.418_688 * g - 0.081_312 * b;
                }
            }
            encode_block(&mut bw, &y_blk, &q_y, &dc_y, &ac_y, &mut prev_y);
            encode_block(&mut bw, &cb_blk, &q_c, &dc_c, &ac_c, &mut prev_cb);
            encode_block(&mut bw, &cr_blk, &q_c, &dc_c, &ac_c, &mut prev_cr);
        }
    }
    bw.flush();
    // EOI
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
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
        let png = encode_png(&img);
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(png.ends_with(&[0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82]));

        let jpg = encode_jpeg(&img, 80);
        assert!(jpg.starts_with(&[0xFF, 0xD8, 0xFF, 0xE0]));
        assert!(jpg.ends_with(&[0xFF, 0xD9]));
        assert!(jpg.len() < png.len());

        let small = img.downscale_if_needed(Some(32), Some(32));
        assert_eq!(small.width, 32);
        assert_eq!(small.height, 24);
    }
}
