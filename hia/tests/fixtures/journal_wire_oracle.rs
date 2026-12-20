//! Test-only wire bridge. Every journal mutation calls the original Rust backend.
//! No original business method is copied, substituted, or weakened here.
use heptabao_durable_service::{BackendBundle, BackendError, DurableBackend, FileBackend};
use heptabao_durable_service::RestoreProfile;
use std::io::{self, Read, Write};
use std::os::fd::FromRawFd;

const MAXIMUM: u64 = 64 * 1024 * 1024;
const MALFORMED: u32 = 0x80030001;

fn status(error: BackendError) -> u32 {
    match error {
        BackendError::InvalidRoot => 1,
        BackendError::RootNotEmpty => 2,
        BackendError::MissingArtifact => 3,
        BackendError::Corrupt => 4,
        BackendError::Io => 5,
        BackendError::Unavailable => 6,
        BackendError::Unsupported => 7,
        BackendError::WriterLocked => 8,
        BackendError::StaleWriter => 9,
        BackendError::Capacity => 10,
        BackendError::OutcomeUnknown => 11,
    }
}

fn reply(output: &mut impl Write, code: u32, length: u64, body: &[u8]) -> io::Result<()> {
    let mut header = [0u8; 16];
    header[..4].copy_from_slice(b"HJR1");
    header[4..8].copy_from_slice(&code.to_le_bytes());
    header[8..].copy_from_slice(&length.to_le_bytes());
    output.write_all(&header)?;
    output.write_all(body)?;
    output.flush()
}

fn reply_bundle(output: &mut impl Write, bundle: &BackendBundle) -> io::Result<()> {
    let lengths = [
        bundle.snapshot.len() as u64,
        bundle.ledger.len() as u64,
        bundle.journal.len() as u64,
    ];
    let total = 24 + lengths.iter().sum::<u64>();
    reply(output, 0, total, &[])?;
    for length in lengths {
        output.write_all(&length.to_le_bytes())?;
    }
    output.write_all(&bundle.snapshot)?;
    output.write_all(&bundle.ledger)?;
    output.write_all(&bundle.journal)?;
    output.flush()
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn session() -> io::Result<i32> {
    let args = std::env::args_os().collect::<Vec<_>>();
    let create_new = args.len() == 3 && args[2] == "--create-new";
    if args.len() != 2 && !create_new {
        return Ok(64);
    }
    let mut input = io::stdin().lock();
    // SAFETY: this standalone test process exclusively owns inherited fd 1.
    // No global Stdout handle is constructed. File has no pending user-space
    // output to flush again after an error or at process-exit cleanup.
    let mut output = unsafe { std::fs::File::from_raw_fd(1) };
    let opened = if create_new {
        FileBackend::create_new(&args[1])
    } else {
        FileBackend::open(&args[1])
    };
    let mut backend = match opened {
        Ok(value) => value,
        Err(error) => {
            reply(&mut output, status(error), 0, &[])?;
            return Ok(0);
        }
    };
    reply(&mut output, 0, 0, &[])?;
    loop {
        let mut header = [0u8; 32];
        match input.read(&mut header[..1]) {
            Ok(0) => return Ok(0),
            Ok(1) => {},
            Ok(_) => unreachable!(),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
        if input.read_exact(&mut header[1..]).is_err() {
            reply(&mut output, MALFORMED, 0, &[])?;
            return Ok(64);
        }
        let op = u32::from_le_bytes(header[4..8].try_into().unwrap());
        let expected = u64_at(&header, 8);
        let target = u64_at(&header, 16);
        let length = u64_at(&header, 24);
        if &header[..4] == b"HJQ1" && op == 5 {
            let lengths = [expected, target, length];
            if lengths.iter().any(|&value| value > MAXIMUM) {
                reply(&mut output, status(BackendError::Capacity), 0, &[])?;
                return Ok(0);
            }
            // Admission precedes all capture; the original method runs only
            // after all three caller-sealed byte strings have arrived.
            let mut snapshot = vec![0u8; lengths[0] as usize];
            let mut ledger = vec![0u8; lengths[1] as usize];
            let mut journal = vec![0u8; lengths[2] as usize];
            if input.read_exact(&mut snapshot).is_err()
                || input.read_exact(&mut ledger).is_err()
                || input.read_exact(&mut journal).is_err()
            {
                reply(&mut output, MALFORMED, 0, &[])?;
                return Ok(64);
            }
            let bundle = BackendBundle { snapshot, ledger, journal };
            match backend.initialize_empty(&bundle) {
                Ok(()) => reply(&mut output, 0, 0, &[])?,
                Err(error) => reply(&mut output, status(error), 0, &[])?,
            }
            // Method errors retain the same backend owner and writer fence.
            continue;
        }
        if &header[..4] == b"HJQ1" && op == 6 {
            if expected != 0 || target != 0 || length != 0 {
                reply(&mut output, MALFORMED, 0, &[])?;
                return Ok(64);
            }
            // The public original method owns verification, open/read order,
            // descriptor metadata, physical bounds and final root validation.
            match backend.load() {
                Ok(bundle) => reply_bundle(&mut output, &bundle)?,
                Err(error) => reply(&mut output, status(error), 0, &[])?,
            }
            // Method errors retain the same backend owner and writer fence.
            continue;
        }
        if &header[..4] == b"HJQ1" && op == 7 {
            let expected_lengths = [expected, target, length];
            if expected_lengths.iter().any(|&value| value > MAXIMUM) {
                reply(&mut output, status(BackendError::Capacity), 0, &[])?;
                return Ok(0);
            }
            let mut extra = [0u8; 24];
            if input.read_exact(&mut extra).is_err() {
                reply(&mut output, MALFORMED, 0, &[])?;
                return Ok(64);
            }
            let replacement_lengths = [u64_at(&extra, 0), u64_at(&extra, 8), u64_at(&extra, 16)];
            if replacement_lengths.iter().any(|&value| value > MAXIMUM) {
                reply(&mut output, status(BackendError::Capacity), 0, &[])?;
                return Ok(0);
            }
            // Both bounded bundles are captured before the original public
            // method observes or mutates any backend artifact.
            let mut expected_snapshot = vec![0u8; expected_lengths[0] as usize];
            let mut expected_ledger = vec![0u8; expected_lengths[1] as usize];
            let mut expected_journal = vec![0u8; expected_lengths[2] as usize];
            let mut replacement_snapshot = vec![0u8; replacement_lengths[0] as usize];
            let mut replacement_ledger = vec![0u8; replacement_lengths[1] as usize];
            let mut replacement_journal = vec![0u8; replacement_lengths[2] as usize];
            if input.read_exact(&mut expected_snapshot).is_err()
                || input.read_exact(&mut expected_ledger).is_err()
                || input.read_exact(&mut expected_journal).is_err()
                || input.read_exact(&mut replacement_snapshot).is_err()
                || input.read_exact(&mut replacement_ledger).is_err()
                || input.read_exact(&mut replacement_journal).is_err()
            {
                reply(&mut output, MALFORMED, 0, &[])?;
                return Ok(64);
            }
            let expected_bundle = BackendBundle {
                snapshot: expected_snapshot, ledger: expected_ledger, journal: expected_journal,
            };
            let replacement_bundle = BackendBundle {
                snapshot: replacement_snapshot, ledger: replacement_ledger, journal: replacement_journal,
            };
            match backend.publish_checkpoint(&expected_bundle, &replacement_bundle) {
                Ok(()) => reply(&mut output, 0, 0, &[])?,
                Err(error) => reply(&mut output, status(error), 0, &[])?,
            }
            // Every method result retains the original owner and writer fence.
            continue;
        }
        if &header[..4] == b"HJQ1" && op == 8 {
            if expected != 0 || target != 0 || length != 0 {
                reply(&mut output, MALFORMED, 0, &[])?;
                return Ok(64);
            }
            // The original public method verifies its held descriptor and
            // chooses the file-intent profile with its opaque target identity.
            match backend.restore_profile() {
                Ok(RestoreProfile::FileIntent { target_identity }) => {
                    reply(&mut output, 0, 16, &target_identity)?;
                },
                Ok(RestoreProfile::Atomic) => {
                    unreachable!("the pinned FileBackend returns FileIntent");
                },
                Err(error) => reply(&mut output, status(error), 0, &[])?,
            }
            // A method error retains the same backend owner and writer fence.
            continue;
        }
        if &header[..4] == b"HJQ1" && op == 9 {
            if expected != 0 || target != 0 || length != 0 {
                reply(&mut output, MALFORMED, 0, &[])?;
                return Ok(64);
            }
            match backend.staged_restore_replacement() {
                Ok(bundle) => reply_bundle(&mut output, &bundle)?,
                Err(error) => reply(&mut output, status(error), 0, &[])?,
            }
            continue;
        }
        if &header[..4] == b"HJQ1" && op == 10 {
            if expected != 0 || target != 0 || length != 0 {
                reply(&mut output, MALFORMED, 0, &[])?;
                return Ok(64);
            }
            match backend.staged_restore_commitments() {
                Ok(commitments) => {
                    let mut body = [0u8; 240];
                    for (index, artifact) in commitments.old.artifacts.into_iter()
                        .chain(commitments.new.artifacts).enumerate()
                    {
                        let offset = index * 40;
                        body[offset..offset + 8].copy_from_slice(&artifact.length.to_le_bytes());
                        body[offset + 8..offset + 40].copy_from_slice(&artifact.digest);
                    }
                    reply(&mut output, 0, 240, &body)?;
                },
                Err(error) => reply(&mut output, status(error), 0, &[])?,
            }
            continue;
        }
        if &header[..4] == b"HJQ1" && op == 11 {
            let replacement_lengths = [expected, target, length];
            if replacement_lengths.iter().any(|&value| value > MAXIMUM) {
                reply(&mut output, status(BackendError::Capacity), 0, &[])?;
                return Ok(0);
            }
            let mut extra = [0u8; 8];
            if input.read_exact(&mut extra).is_err() {
                reply(&mut output, MALFORMED, 0, &[])?;
                return Ok(64);
            }
            let intent_length = u64_at(&extra, 0);
            if intent_length > MAXIMUM {
                reply(&mut output, status(BackendError::Capacity), 0, &[])?;
                return Ok(0);
            }
            // This is only bounded wire capture. The original method decides
            // intent prefix/8192-byte validity after its root verification.
            // All four caller-sealed inputs arrive before that method starts.
            let mut intent = vec![0u8; intent_length as usize];
            let mut snapshot = vec![0u8; replacement_lengths[0] as usize];
            let mut ledger = vec![0u8; replacement_lengths[1] as usize];
            let mut journal = vec![0u8; replacement_lengths[2] as usize];
            if input.read_exact(&mut intent).is_err()
                || input.read_exact(&mut snapshot).is_err()
                || input.read_exact(&mut ledger).is_err()
                || input.read_exact(&mut journal).is_err()
            {
                reply(&mut output, MALFORMED, 0, &[])?;
                return Ok(64);
            }
            let replacement = BackendBundle { snapshot, ledger, journal };
            match backend.finish_restore(&intent, &replacement) {
                Ok(()) => reply(&mut output, 0, 0, &[])?,
                Err(error) => reply(&mut output, status(error), 0, &[])?,
            }
            // All method results retain this same backend and writer fence.
            continue;
        }
        let valid = &header[..4] == b"HJQ1" && (1..=4).contains(&op)
            && (op != 1 || target == 0)
            && (op == 1 || length == 0)
            && (op < 3 || (expected == 0 && target == 0));
        if !valid {
            reply(&mut output, MALFORMED, 0, &[])?;
            return Ok(64);
        }
        if length > MAXIMUM {
            reply(&mut output, status(BackendError::Capacity), 0, &[])?;
            return Ok(0);
        }
        let mut payload = vec![0u8; length as usize];
        if input.read_exact(&mut payload).is_err() {
            reply(&mut output, MALFORMED, 0, &[])?;
            return Ok(64);
        }
        match op {
            1 => match backend.append_journal(expected as usize, &payload) {
                Ok(next) => reply(&mut output, 0, next as u64, &[])?,
                Err(error) => reply(&mut output, status(error), 0, &[])?,
            },
            2 => match backend.truncate_journal(expected as usize, target as usize) {
                Ok(()) => reply(&mut output, 0, target, &[])?,
                Err(error) => reply(&mut output, status(error), 0, &[])?,
            },
            3 => match backend.journal_oracle_read() {
                Ok(journal) => reply(&mut output, 0, journal.len() as u64, &journal)?,
                Err(error) => reply(&mut output, status(error), 0, &[])?,
            },
            4 => {
                let result = backend.close();
                reply(&mut output, result.err().map(status).unwrap_or(0), 0, &[])?;
                return Ok(0);
            },
            _ => unreachable!(),
        }
    }
}

fn main() {
    std::process::exit(session().unwrap_or(74));
}
