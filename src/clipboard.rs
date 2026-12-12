use std::io::Write;
use std::mem::size_of;
use std::path::PathBuf;
use std::ptr::null_mut;

use clipboard_win::{formats, is_format_avail, set_clipboard, Clipboard, Getter};
use windows_sys::Win32::Graphics::Gdi::{BITMAPINFOHEADER, BI_BITFIELDS, BI_RGB};
use windows_sys::Win32::System::DataExchange::GetClipboardData;
use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
use windows_sys::Win32::UI::Shell::{DragQueryFileW, HDROP};

const CF_BITMAP: u32 = 2;
const CF_DIB: u32 = 8;
const CF_UNICODETEXT: u32 = 13;
const CF_HDROP: u32 = 15;
const CF_DIBV5: u32 = 17;

pub enum PastePayload {
    PngBytes(Vec<u8>),
    LocalFiles(Vec<PathBuf>),
}

pub fn has_clipboard_payload_fast() -> bool {
    if is_format_avail(CF_BITMAP) || is_format_avail(CF_DIB) || is_format_avail(CF_DIBV5) {
        return true;
    }
    if is_format_avail(CF_HDROP) && !is_format_avail(CF_UNICODETEXT) {
        return try_peek_has_regular_files();
    }
    false
}

fn try_peek_has_regular_files() -> bool {
    let Ok(_clip) = Clipboard::new_attempts(1) else {
        return false;
    };
    let mut files: Vec<String> = Vec::new();
    if formats::FileList.read_clipboard(&mut files).is_err() {
        return false;
    }
    files.iter().any(|p| PathBuf::from(p).is_file())
}

pub fn collect_hdrop_files(hdrop: HDROP) -> Result<Vec<PathBuf>, String> {
    let count = unsafe { DragQueryFileW(hdrop, u32::MAX, null_mut(), 0) };
    let mut paths = Vec::with_capacity(count as usize);
    for i in 0..count {
        let mut buf = [0u16; 520];
        let len = unsafe { DragQueryFileW(hdrop, i, buf.as_mut_ptr(), buf.len() as u32) };
        if len > 0 {
            paths.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
    }
    filter_regular_files(&paths)
}

fn filter_regular_files(paths: &[String]) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    let mut saw_dir = false;
    for s in paths {
        let p = PathBuf::from(s);
        if p.is_file() {
            files.push(p);
        } else if p.is_dir() {
            saw_dir = true;
        }
    }
    if files.is_empty() && saw_dir {
        return Err("Folders are not supported; archive them first.".to_string());
    }
    if files.is_empty() {
        return Err("No regular files found.".to_string());
    }
    Ok(files)
}

pub fn extract_clipboard_payload() -> Result<PastePayload, String> {
    let _clip = Clipboard::new_attempts(5)
        .map_err(|e| format!("Could not open clipboard: {}", e))?;

    unsafe {
        let hdib = GetClipboardData(CF_DIB);
        if !hdib.is_null() {
            let size = GlobalSize(hdib);
            let ptr = GlobalLock(hdib);
            if ptr.is_null() || size < size_of::<BITMAPINFOHEADER>() {
                if !ptr.is_null() {
                    GlobalUnlock(hdib);
                }
                return Err("Invalid clipboard DIB handle".to_string());
            }
            let dib_slice = std::slice::from_raw_parts(ptr as *const u8, size);
            let png_res = dib_to_png(dib_slice);
            GlobalUnlock(hdib);
            return Ok(PastePayload::PngBytes(png_res?));
        }
    }

    if is_format_avail(CF_HDROP) {
        let mut raw_paths: Vec<String> = Vec::new();
        if formats::FileList.read_clipboard(&mut raw_paths).is_ok() {
            let files = filter_regular_files(&raw_paths)?;
            return Ok(PastePayload::LocalFiles(files));
        }
    }

    Err("No supported image or file found on clipboard".to_string())
}

pub fn set_clipboard_text(text: &str) -> Result<(), String> {
    set_clipboard(formats::Unicode, text)
        .map_err(|e| format!("Failed to set clipboard text: {}", e))
}

pub fn dib_to_png(dib: &[u8]) -> Result<Vec<u8>, String> {
    if dib.len() < size_of::<BITMAPINFOHEADER>() {
        return Err("DIB buffer smaller than BITMAPINFOHEADER".to_string());
    }

    let bi_size = u32::from_le_bytes([dib[0], dib[1], dib[2], dib[3]]) as usize;
    let width = i32::from_le_bytes([dib[4], dib[5], dib[6], dib[7]]);
    let raw_height = i32::from_le_bytes([dib[8], dib[9], dib[10], dib[11]]);
    let bit_count = u16::from_le_bytes([dib[14], dib[15]]);
    let compression = u32::from_le_bytes([dib[16], dib[17], dib[18], dib[19]]);
    let clr_used = u32::from_le_bytes([dib[32], dib[33], dib[34], dib[35]]) as usize;

    if bi_size < 40 || bi_size > dib.len() {
        return Err("Unsupported DIB header size".to_string());
    }
    if width <= 0 || raw_height == 0 {
        return Err("Invalid DIB dimensions".to_string());
    }
    if bit_count != 24 && bit_count != 32 {
        return Err(format!("Unsupported DIB bit depth: {}", bit_count));
    }
    if compression != BI_RGB && compression != BI_BITFIELDS {
        return Err(format!("Unsupported DIB compression: {}", compression));
    }

    let top_down = raw_height < 0;
    let height = raw_height.unsigned_abs() as usize;
    let w = width as usize;

    let masks_bytes = if compression == BI_BITFIELDS && bi_size == 40 {
        12
    } else {
        0
    };
    let palette_bytes = clr_used * 4;
    let pixel_offset = bi_size + masks_bytes + palette_bytes;
    let bpp = (bit_count as usize) / 8;
    let stride = ((w * bpp) + 3) & !3;

    if pixel_offset + stride * height > dib.len() {
        return Err("Truncated DIB pixel data".to_string());
    }

    let pixels = &dib[pixel_offset..];
    let mut rgb_row = vec![0u8; w * 3];
    let mut out = Vec::with_capacity((w * height / 4).max(4096));
    {
        let mut encoder = png::Encoder::new(&mut out, w as u32, height as u32);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        encoder.set_filter(png::FilterType::NoFilter);
        let mut writer = encoder
            .write_header()
            .map_err(|e| format!("PNG header error: {}", e))?;
        let mut stream = writer
            .stream_writer_with_size(w * 3)
            .map_err(|e| format!("PNG stream init error: {}", e))?;

        for y in 0..height {
            let src_y = if top_down { y } else { height - 1 - y };
            let row = &pixels[src_y * stride..src_y * stride + w * bpp];

            if bpp == 4 {
                for (src, dst) in row.chunks_exact(4).zip(rgb_row.chunks_exact_mut(3)) {
                    dst[0] = src[2];
                    dst[1] = src[1];
                    dst[2] = src[0];
                }
            } else {
                for (src, dst) in row.chunks_exact(3).zip(rgb_row.chunks_exact_mut(3)) {
                    dst[0] = src[2];
                    dst[1] = src[1];
                    dst[2] = src[0];
                }
            }

            stream
                .write_all(&rgb_row)
                .map_err(|e| format!("PNG encode error: {}", e))?;
        }

        stream
            .finish()
            .map_err(|e| format!("PNG finish error: {}", e))?;
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dib_to_png_roundtrip() {
        let mut dib = vec![0u8; 40 + 4 * 4 * 2];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&2i32.to_le_bytes());
        dib[8..12].copy_from_slice(&(-2i32).to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&32u16.to_le_bytes());

        dib[40..44].copy_from_slice(&[0, 0, 255, 0]);
        dib[44..48].copy_from_slice(&[0, 255, 0, 0]);
        dib[48..52].copy_from_slice(&[255, 0, 0, 0]);
        dib[52..56].copy_from_slice(&[255, 255, 255, 0]);

        let png_bytes = dib_to_png(&dib).expect("dib_to_png should succeed");
        let decoder = png::Decoder::new(png_bytes.as_slice());
        let mut reader = decoder.read_info().expect("valid PNG header");
        let mut out = vec![0u8; reader.output_buffer_size()];
        let info = reader.next_frame(&mut out).expect("valid PNG frame");
        assert_eq!(info.width, 2);
        assert_eq!(info.height, 2);
        assert_eq!(&out[0..6], &[255, 0, 0, 0, 255, 0]);
        assert_eq!(&out[6..12], &[0, 0, 255, 255, 255, 255]);
    }

    #[test]
    fn test_dib_24bit_bottom_up_stride_roundtrip() {
        let stride = 12;
        let mut dib = vec![0u8; 40 + stride * 2];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&3i32.to_le_bytes());
        dib[8..12].copy_from_slice(&2i32.to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&24u16.to_le_bytes());

        dib[40..49].copy_from_slice(&[255, 0, 0, 255, 255, 255, 0, 0, 0]);
        dib[40 + stride..40 + stride + 9].copy_from_slice(&[0, 0, 255, 0, 255, 0, 0, 255, 255]);

        let png_bytes = dib_to_png(&dib).expect("24-bit dib_to_png should succeed");
        let decoder = png::Decoder::new(png_bytes.as_slice());
        let mut reader = decoder.read_info().expect("valid PNG header");
        let mut out = vec![0u8; reader.output_buffer_size()];
        let info = reader.next_frame(&mut out).expect("valid PNG frame");
        assert_eq!(info.width, 3);
        assert_eq!(info.height, 2);
        assert_eq!(&out[0..9], &[255, 0, 0, 0, 255, 0, 255, 255, 0]);
        assert_eq!(&out[9..18], &[0, 0, 255, 255, 255, 255, 0, 0, 0]);
    }

    #[test]
    fn test_dib_1080p_streaming() {
        let w = 1920usize;
        let h = 1080usize;
        let mut dib = vec![0u8; 40 + w * h * 4];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&(w as i32).to_le_bytes());
        dib[8..12].copy_from_slice(&(-(h as i32)).to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&32u16.to_le_bytes());

        let png_bytes = dib_to_png(&dib).expect("1080p streaming PNG should succeed");
        let decoder = png::Decoder::new(png_bytes.as_slice());
        let reader = decoder.read_info().expect("valid 1080p PNG header");
        assert_eq!(reader.info().width, 1920);
        assert_eq!(reader.info().height, 1080);
    }
}
