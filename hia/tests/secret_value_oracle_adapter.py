"""Transport and pre-deallocation observer for the unchanged original Rust domain crate.

The only unsafe code is the external allocator observer. It reads initialized
logical bytes before System.dealloc, never freed storage or spare capacity.
The original SecretValue implementation is compiled separately without edits.
"""

ADAPTER = r'''
#![deny(unsafe_op_in_unsafe_fn)]
use heptabao_domain::{DomainError, SecretValue, MAX_SECRET_BYTES};
use serde_json::{json, Value};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::io::{self, BufRead};
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

const MAX_WATCHES: usize = 512;
const MAX_ACTIONS: usize = 128;
const MAX_TEST_CAPACITY: usize = 4 * 1024 * 1024;

struct Watch {
    state: AtomicU8, pointer: AtomicUsize,
    initial_len: AtomicUsize, logical_len: AtomicUsize,
    observed_len: AtomicUsize, release_count: AtomicUsize,
    released_layout_size: AtomicUsize, all_zero: AtomicU8,
    reallocations: AtomicUsize, relocations: AtomicUsize,
    last_realloc_zero: AtomicU8,
}
impl Watch {
    const fn new() -> Self {
        Self {
            state: AtomicU8::new(0), pointer: AtomicUsize::new(0),
            initial_len: AtomicUsize::new(0), logical_len: AtomicUsize::new(0),
            observed_len: AtomicUsize::new(0), release_count: AtomicUsize::new(0),
            released_layout_size: AtomicUsize::new(0), all_zero: AtomicU8::new(0),
            reallocations: AtomicUsize::new(0), relocations: AtomicUsize::new(0),
            last_realloc_zero: AtomicU8::new(0),
        }
    }
}
static WATCHES: [Watch; MAX_WATCHES] = [const { Watch::new() }; MAX_WATCHES];
static NEXT_WATCH: AtomicUsize = AtomicUsize::new(0);

fn active_watch(pointer: *const u8) -> Option<usize> {
    let count = NEXT_WATCH.load(Ordering::Acquire).min(MAX_WATCHES);
    (0..count).find(|index| {
        let watch = &WATCHES[*index];
        watch.state.load(Ordering::Acquire) == 1
            && watch.pointer.load(Ordering::Acquire) == pointer as usize
    })
}
unsafe fn initialized_prefix_zero(pointer: *const u8, count: usize) -> bool {
    let mut zero = true;
    for offset in 0..count {
        // The allocation and this initialized prefix are still live.
        zero &= unsafe { pointer.add(offset).read_volatile() } == 0;
    }
    zero
}
struct ObservingAllocator;
unsafe impl GlobalAlloc for ObservingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        if let Some(index) = active_watch(pointer) {
            let watch = &WATCHES[index];
            let count = watch.logical_len.load(Ordering::Acquire).min(layout.size());
            let zero = unsafe { initialized_prefix_zero(pointer, count) };
            watch.observed_len.store(count, Ordering::Relaxed);
            watch.released_layout_size.store(layout.size(), Ordering::Relaxed);
            watch.all_zero.store(if zero { 1 } else { 2 }, Ordering::Relaxed);
            watch.release_count.fetch_add(1, Ordering::Relaxed);
            watch.state.store(2, Ordering::Release);
        }
        unsafe { System.dealloc(pointer, layout) }
    }
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let tracked = active_watch(pointer);
        let zero = tracked.map(|index| {
            let count = WATCHES[index].logical_len.load(Ordering::Acquire).min(layout.size());
            unsafe { initialized_prefix_zero(pointer, count) }
        });
        let replacement = unsafe { System.realloc(pointer, layout, size) };
        if let Some(index) = tracked {
            let watch = &WATCHES[index];
            watch.reallocations.fetch_add(1, Ordering::Relaxed);
            watch.last_realloc_zero.store(if zero == Some(true) { 1 } else { 2 }, Ordering::Relaxed);
            if !replacement.is_null() {
                if replacement != pointer {
                    watch.relocations.fetch_add(1, Ordering::Relaxed);
                }
                watch.logical_len.fetch_min(size, Ordering::Relaxed);
                watch.pointer.store(replacement as usize, Ordering::Release);
            }
        }
        replacement
    }
}
#[global_allocator]
static ALLOCATOR: ObservingAllocator = ObservingAllocator;

fn reset_watches() -> Result<(), String> {
    let count = NEXT_WATCH.load(Ordering::Acquire).min(MAX_WATCHES);
    if (0..count).any(|index| WATCHES[index].state.load(Ordering::Acquire) == 1) {
        return Err("previous trace still owns a tracked allocation".into());
    }
    for watch in WATCHES.iter().take(count) {
        watch.state.store(0, Ordering::Release);
    }
    NEXT_WATCH.store(0, Ordering::Release);
    Ok(())
}
fn watch_storage(pointer: *const u8, length: usize) -> Result<usize, String> {
    if let Some(index) = active_watch(pointer) {
        WATCHES[index].logical_len.store(length, Ordering::Release);
        return Ok(index + 1);
    }
    let index = NEXT_WATCH.load(Ordering::Acquire);
    if index >= MAX_WATCHES {
        return Err("test transport exhausted allocation observation slots".into());
    }
    let watch = &WATCHES[index];
    watch.pointer.store(pointer as usize, Ordering::Relaxed);
    watch.initial_len.store(length, Ordering::Relaxed);
    watch.logical_len.store(length, Ordering::Relaxed);
    watch.observed_len.store(0, Ordering::Relaxed);
    watch.release_count.store(0, Ordering::Relaxed);
    watch.released_layout_size.store(0, Ordering::Relaxed);
    watch.all_zero.store(0, Ordering::Relaxed);
    watch.reallocations.store(0, Ordering::Relaxed);
    watch.relocations.store(0, Ordering::Relaxed);
    watch.last_realloc_zero.store(0, Ordering::Relaxed);
    watch.state.store(1, Ordering::Release);
    NEXT_WATCH.store(index + 1, Ordering::Release);
    Ok(index + 1)
}
fn optional_zero(value: u8) -> Option<bool> {
    match value { 1 => Some(true), 2 => Some(false), _ => None }
}
fn allocation_observations() -> Vec<Value> {
    (0..NEXT_WATCH.load(Ordering::Acquire)).map(|index| {
        let watch = &WATCHES[index];
        json!({
            "allocation": index + 1,
            "state": if watch.state.load(Ordering::Acquire) == 1 { "live" } else { "released" },
            "initial_len": watch.initial_len.load(Ordering::Acquire),
            "logical_len": watch.logical_len.load(Ordering::Acquire),
            "observed_len_before_release": watch.observed_len.load(Ordering::Acquire),
            "release_count": watch.release_count.load(Ordering::Acquire),
            "released_layout_size": watch.released_layout_size.load(Ordering::Acquire),
            "logical_prefix_zero_before_release": optional_zero(watch.all_zero.load(Ordering::Acquire)),
            "reallocation_calls": watch.reallocations.load(Ordering::Acquire),
            "relocations": watch.relocations.load(Ordering::Acquire),
            "last_reallocation_prefix_zero": optional_zero(watch.last_realloc_zero.load(Ordering::Acquire)),
        })
    }).collect()
}

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value.get(key).and_then(Value::as_str).ok_or_else(|| format!("missing string field {key}"))
}
fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    if value.len() % 2 != 0 || value.len() > MAX_TEST_CAPACITY * 2 {
        return Err("invalid or oversized test hex transport".into());
    }
    value.as_bytes().chunks_exact(2).map(|pair| {
        let digit = |byte: u8| (byte as char).to_digit(16).ok_or("invalid hex digit");
        Ok(((digit(pair[0])? << 4) | digit(pair[1])?) as u8)
    }).collect::<Result<Vec<_>, &str>>().map_err(str::to_owned)
}
fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(DIGITS[(byte >> 4) as usize] as char);
        result.push(DIGITS[(byte & 15) as usize] as char);
    }
    result
}
fn error_code(error: DomainError) -> u32 {
    match error {
        DomainError::EmptyIdentifier => 1,
        DomainError::IdentifierTooLong => 2,
        DomainError::InvalidIdentifierCharacter => 3,
        DomainError::InvalidIdentifierBoundary => 4,
        DomainError::EmptyPath => 5,
        DomainError::PathTooLong => 6,
        DomainError::PathMustBeAbsolute => 7,
        DomainError::InvalidPathSegment => 8,
        DomainError::InvalidPathCharacter => 9,
        DomainError::EmptySecret => 10,
        DomainError::SecretTooLarge => 11,
        DomainError::TickOverflow => 12,
    }
}
struct Slot { value: SecretValue, allocation: usize }
struct Construction { slot: Option<Slot>, status: u32, result: Value }

fn construct(action: &Value) -> Result<Construction, String> {
    let decoded = decode_hex(field(action, "value_hex")?)?;
    let capacity = match action.get("capacity") {
        None => decoded.len(),
        Some(value) => value.as_u64().and_then(|n| usize::try_from(n).ok())
            .ok_or("capacity is not a test usize")?,
    };
    if capacity < decoded.len() || capacity > MAX_TEST_CAPACITY {
        return Err("capacity is outside the test transport bound".into());
    }
    let mut bytes = Vec::with_capacity(capacity);
    bytes.extend_from_slice(&decoded);
    drop(decoded);
    let pointer = bytes.as_ptr();
    let length = bytes.len();
    let actual_capacity = bytes.capacity();
    let allocation = if actual_capacity == 0 { None } else {
        Some(watch_storage(pointer, length)?)
    };
    // This consumes the exact Vec; no constructor or validation is substituted.
    match SecretValue::new(bytes) {
        Ok(value) => {
            let retained = value.expose().as_ptr() == pointer;
            let owned_allocation = watch_storage(value.expose().as_ptr(), value.len())?;
            Ok(Construction {
                slot: Some(Slot { value, allocation: owned_allocation }), status: 0,
                result: json!({"input_allocation": allocation, "input_len": length,
                    "input_capacity": actual_capacity, "owner_allocation": owned_allocation,
                    "storage_preserved": retained, "consumed_input": true}),
            })
        }
        Err(error) => Ok(Construction {
            slot: None, status: error_code(error),
            result: json!({"input_allocation": allocation, "input_len": length,
                "input_capacity": actual_capacity, "owner_allocation": null,
                "error": format!("{error:?}"), "display": error.to_string(),
                "consumed_input": true}),
        }),
    }
}
fn actual_expose(value: &SecretValue) -> &[u8] { value.expose() }
fn move_through(value: SecretValue) -> SecretValue { value }

fn secret_observation(slot: &Slot) -> Value {
    let borrowed = actual_expose(&slot.value);
    json!({
        "allocation": slot.allocation, "len": slot.value.len(),
        "is_empty": slot.value.is_empty(), "value_hex": encode_hex(borrowed),
        "borrow_allocation": active_watch(borrowed.as_ptr()).map(|index| index + 1),
        "debug": format!("{:?}", slot.value),
        "debug_pretty": format!("{:#?}", slot.value),
    })
}
fn owner_observations(owners: &BTreeMap<String, Slot>) -> Vec<Value> {
    owners.iter().map(|(id, slot)| {
        let mut observation = secret_observation(slot);
        observation["id"] = json!(id);
        observation
    }).collect()
}
fn require_vacant(owners: &BTreeMap<String, Slot>, id: &str) -> Result<(), String> {
    if owners.contains_key(id) { Err(format!("test owner slot already exists: {id}")) } else { Ok(()) }
}
fn owner<'a>(owners: &'a BTreeMap<String, Slot>, id: &str) -> Result<&'a Slot, String> {
    owners.get(id).ok_or_else(|| format!("missing test owner slot: {id}"))
}

fn lexical_scope(action: &Value) -> Result<(u32, Value), String> {
    let construction = construct(action)?;
    let observed = construction.slot.as_ref().map(secret_observation);
    // The actual SecretValue is dropped by this function's lexical return.
    Ok((construction.status, json!({"constructor": construction.result, "inside_scope": observed})))
}
fn perform(owners: &mut BTreeMap<String, Slot>, action: &Value) -> Result<(u32, Value), String> {
    match field(action, "op")? {
        "new" => {
            let id = field(action, "id")?;
            require_vacant(owners, id)?;
            let construction = construct(action)?;
            if let Some(slot) = construction.slot {
                owners.insert(id.to_owned(), slot);
            }
            Ok((construction.status, construction.result))
        }
        "scope_drop" => lexical_scope(action),
        "clone" => {
            let source_id = field(action, "source")?;
            let id = field(action, "id")?;
            require_vacant(owners, id)?;
            let source = owner(owners, source_id)?;
            let value = source.value.clone();
            let source_allocation = source.allocation;
            let distinct = value.expose().as_ptr() != source.value.expose().as_ptr();
            let equal = value == source.value;
            let allocation = watch_storage(value.expose().as_ptr(), value.len())?;
            owners.insert(id.to_owned(), Slot { value, allocation });
            Ok((0, json!({"source_allocation": source_allocation, "allocation": allocation,
                "distinct_storage": distinct, "equal": equal})))
        }
        "move" => {
            let source_id = field(action, "source")?;
            let id = field(action, "id")?;
            require_vacant(owners, id)?;
            let Slot { value, allocation } = owners.remove(source_id)
                .ok_or_else(|| format!("missing test owner slot: {source_id}"))?;
            let pointer = value.expose().as_ptr();
            let value = move_through(value);
            let preserved = value.expose().as_ptr() == pointer;
            owners.insert(id.to_owned(), Slot { value, allocation });
            Ok((0, json!({"allocation": allocation, "storage_preserved": preserved})))
        }
        "clone_from" => {
            let source_id = field(action, "source")?;
            let target_id = field(action, "target")?;
            if source_id == target_id {
                return Err("clone_from requires separately borrowable test owner slots".into());
            }
            owner(owners, source_id)?;
            let mut target = owners.remove(target_id)
                .ok_or_else(|| format!("missing test owner slot: {target_id}"))?;
            let previous_allocation = target.allocation;
            let pointer = target.value.expose().as_ptr();
            let source = owner(owners, source_id)?;
            target.value.clone_from(&source.value);
            let equal = target.value == source.value;
            let reused = target.value.expose().as_ptr() == pointer;
            target.allocation = watch_storage(target.value.expose().as_ptr(), target.value.len())?;
            let allocation = target.allocation;
            owners.insert(target_id.to_owned(), target);
            Ok((0, json!({"previous_allocation": previous_allocation, "allocation": allocation,
                "storage_reused": reused, "equal": equal})))
        }
        "equal" => {
            let left = &owner(owners, field(action, "left")?)?.value;
            let right = &owner(owners, field(action, "right")?)?.value;
            Ok((0, json!({"eq": left == right, "ne": left != right,
                "trait_eq": PartialEq::eq(left, right), "trait_ne": PartialEq::ne(left, right)})))
        }
        "observe" | "borrow" => {
            let slot = owner(owners, field(action, "id")?)?;
            Ok((0, secret_observation(slot)))
        }
        "drop" => {
            let id = field(action, "id")?;
            let slot = owners.remove(id).ok_or_else(|| format!("missing test owner slot: {id}"))?;
            let allocation = slot.allocation;
            drop(slot);
            Ok((0, json!({"allocation": allocation})))
        }
        operation => Err(format!("unknown test action: {operation}")),
    }
}
fn run(trace: &Value) -> Result<Value, String> {
    reset_watches()?;
    let actions = trace.get("actions").and_then(Value::as_array).ok_or("missing actions array")?;
    if actions.len() > MAX_ACTIONS {
        return Err("too many test actions".into());
    }
    let observations;
    {
        let mut owners = BTreeMap::new();
        let mut steps = Vec::with_capacity(actions.len());
        for action in actions {
            let (status, result) = perform(&mut owners, action)?;
            steps.push(json!({"status": status, "result": result,
                "owners": owner_observations(&owners), "allocations": allocation_observations()}));
        }
        observations = steps;
        // All remaining original values are automatically dropped with this map.
    }
    Ok(json!({"max_secret_bytes": MAX_SECRET_BYTES, "observations": observations,
        "final_allocations": allocation_observations(), "remaining_owners_dropped_at_scope_exit": true}))
}
fn main() {
    for input in io::stdin().lock().lines() {
        let response = match input {
            Ok(line) => match serde_json::from_str::<Value>(&line) {
                Ok(trace) => match run(&trace) {
                    Ok(value) => value,
                    Err(error) => json!({"transport_error": error}),
                },
                Err(error) => json!({"transport_error": error.to_string()}),
            },
            Err(error) => json!({"transport_error": error.to_string()}),
        };
        println!("{}", response);
    }
}
'''
