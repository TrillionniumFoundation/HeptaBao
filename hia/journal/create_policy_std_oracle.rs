//! Actual Rust 1.98 Path and Vec operations for the HIA policy differential.
//! This standalone reference does not perform filesystem operations.
use std::io::{self, BufRead};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

fn hex(raw: &str) -> Vec<u8> {
    assert!(raw.len().is_multiple_of(2));
    (0..raw.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
        .collect()
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let fields: Vec<_> = line.split_whitespace().collect();
        match fields[0] {
            "P" => {
                let raw = hex(fields[1]);
                let path = Path::new(std::ffi::OsStr::from_bytes(&raw));
                let ends: Vec<_> = path
                    .ancestors()
                    .map(|p| p.as_os_str().as_bytes().len().to_string())
                    .collect();
                println!("P {}", ends.join(","));
            }
            "V" => {
                let capacity: usize = fields[1].parse().unwrap();
                let length: usize = fields[2].parse().unwrap();
                assert!(length <= capacity && capacity <= 131072);
                let mut buffer = Vec::<u8>::with_capacity(capacity);
                buffer.resize(length, 0x55);
                // The exact reserve/resize expressions from rustix 1.1.6.
                if buffer.len() < 1024 * 24 {
                    buffer.reserve(32 * 24);
                }
                buffer.resize(buffer.capacity(), 0);
                assert!(buffer[..length].iter().all(|x| *x == 0x55));
                assert!(buffer[length..].iter().all(|x| *x == 0));
                println!("V {}", buffer.capacity());
            }
            _ => panic!("unknown reference operation"),
        }
    }
}
