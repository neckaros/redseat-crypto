#![allow(dead_code)]

use std::io::{self, Read, Write};

use serde_json::Value;

pub fn server() -> Value {
    serde_json::from_str(include_str!("../vectors/server.json")).expect("server.json")
}

pub fn ts() -> Value {
    serde_json::from_str(include_str!("../vectors/ts.json")).expect("ts.json")
}

/// Plaintext pattern of the vector generators: byte i = (i * 7 + seed * 13 + 3) % 256.
pub fn pattern(len: usize, seed: u64) -> Vec<u8> {
    (0..len)
        .map(|i| ((i as u64 * 7 + seed * 13 + 3) % 256) as u8)
        .collect()
}

pub fn unhex(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("hex string")).expect("hex")
}

pub fn arr<const N: usize>(value: &Value) -> [u8; N] {
    unhex(value).try_into().expect("array length")
}

pub fn list(value: &Value) -> &Vec<Value> {
    value.as_array().expect("array")
}

/// Reader returning at most `max` bytes per read.
pub struct SmallReads<R>(pub R, pub usize);

impl<R: Read> Read for SmallReads<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = buf.len().min(self.1);
        self.0.read(&mut buf[..len])
    }
}

/// Writer accepting at most `max` bytes per write.
pub struct SmallWrites(pub Vec<u8>, pub usize);

impl Write for SmallWrites {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = buf.len().min(self.1);
        self.0.extend_from_slice(&buf[..len]);
        Ok(len)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Small deterministic generator for the round-trip tests.
pub struct Lcg(pub u64);

impl Lcg {
    pub fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}
