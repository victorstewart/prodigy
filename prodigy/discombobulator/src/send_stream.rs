//! Normalize only the metadata of our own full, single-subvolume send.
//! Wire layout and IDs follow Linux fs/btrfs/send.h, protocol 1.
use anyhow::{ensure, Result};
use std::io::{Read, Write};

const HEADER: &[u8; 17] = b"btrfs-stream\0\x01\0\0\0";
const CMD_HEADER: usize = 10;
const END: u16 = 21;
const UUID: u16 = 1;
const CTRANSID: u16 = 2;
const CTIME: u16 = 9;
const OTIME: u16 = 12;
const CLONE_UUID: u16 = 20;
const CLONE_CTRANSID: u16 = 21;

pub fn normalize(mut input: impl Read, mut output: impl Write, artifact_key: &str) -> Result<()> {
    let identity = hex::decode(artifact_key)?;
    ensure!(identity.len() == 32, "invalid artifact identity");
    let mut header = [0; HEADER.len()];
    input.read_exact(&mut header)?;
    ensure!(&header == HEADER, "expected Btrfs send protocol 1");
    output.write_all(&header)?;

    let mut buffer = [0u8; 65536];
    loop {
        input.read_exact(&mut buffer[..CMD_HEADER])?;
        let size = u32::from_le_bytes(buffer[..4].try_into()?) as usize;
        ensure!(size <= buffer.len() - CMD_HEADER, "oversized send command");
        let command = &mut buffer[..CMD_HEADER + size];
        input.read_exact(&mut command[CMD_HEADER..])?;
        let kind = u16::from_le_bytes(command[4..6].try_into()?);
        let mut attrs = &mut command[CMD_HEADER..];
        let mut changed = false;
        while !attrs.is_empty() {
            ensure!(attrs.len() >= 4, "truncated send attribute");
            let id = u16::from_le_bytes(attrs[..2].try_into()?);
            let len = u16::from_le_bytes(attrs[2..4].try_into()?) as usize;
            ensure!(len <= attrs.len() - 4, "invalid send attribute length");
            let (value, rest) = attrs[4..].split_at_mut(len);
            attrs = rest;
            match id {
                UUID | CLONE_UUID if len == 16 => value.copy_from_slice(&identity[..16]),
                CTRANSID | CLONE_CTRANSID if len == 8 => value.copy_from_slice(&1u64.to_le_bytes()),
                CTIME..=OTIME if len == 12 => value.fill(0),
                _ => continue,
            }
            changed = true;
        }
        if changed {
            command[6..10].fill(0);
            let crc = crc32c(command);
            command[6..10].copy_from_slice(&crc.to_le_bytes());
        }
        output.write_all(command)?;
        if kind == END {
            ensure!(input.read(&mut [0])? == 0, "trailing Btrfs send data");
            return Ok(());
        }
    }
}

// Btrfs uses CRC-32C with zero seed and no final inversion. Only changed
// metadata commands need recomputation, so data stays on the fast path.
fn crc32c(command: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &byte in command {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 == 1 { 0x82f63b78 } else { 0 };
        }
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_matches_btrfs_end_command() {
        assert_eq!(crc32c(&[0, 0, 0, 0, 21, 0, 0, 0, 0, 0]), 0x9dc96c50);
    }

    #[test]
    fn rejects_truncated_stream() {
        assert!(normalize(&HEADER[..], Vec::new(), &"00".repeat(32)).is_err());
    }
}
