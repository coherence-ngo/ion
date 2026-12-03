use std::{borrow::Cow, cmp::Ordering};

use minicbor::{Encoder, data::Tag};
use thiserror::Error;

pub(crate) const MAX_DEPTH: usize = 16;
pub(crate) const MAX_ITEMS: usize = 2_048;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ErrorKind {
    BoundExceeded,
    DecodeFailed,
    DuplicateField,
    FieldTypeInvalid,
    RequiredFieldMissing,
    TrailingData,
    NonCanonical,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
#[error("{kind:?} at byte {offset}")]
pub(crate) struct CborError {
    pub(crate) kind: ErrorKind,
    pub(crate) offset: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DispatchError {
    pub(crate) error: CborError,
    pub(crate) version: Option<(u16, u16)>,
    pub(crate) location: DispatchLocation,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DispatchFrame<'a> {
    pub(crate) version: (u16, u16),
    pub(crate) payload: Cow<'a, [u8]>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DispatchLocation {
    Envelope,
    Tag,
    Protected,
    Unprotected,
    Payload,
    WireVersion,
    Signature,
}

impl CborError {
    fn new(kind: ErrorKind, offset: usize) -> Self {
        Self { kind, offset }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub(crate) max_bytes: usize,
    pub(crate) max_text: usize,
    pub(crate) max_array: usize,
    pub(crate) max_map: usize,
    pub(crate) allow_tags: bool,
}

impl Limits {
    pub(crate) const fn envelope() -> Self {
        Self {
            max_bytes: 61_440,
            max_text: 16_384,
            max_array: 128,
            max_map: 64,
            allow_tags: true,
        }
    }

    pub(crate) const fn payload() -> Self {
        Self {
            // Field-specific payload checks enforce the tighter body and
            // extension bstr limits after the complete payload has been
            // decoded. Keeping this generic ceiling at the payload boundary
            // lets those failures retain their stable logical field paths.
            max_bytes: 61_440,
            max_text: 16_384,
            max_array: 128,
            max_map: 64,
            allow_tags: false,
        }
    }

    pub(crate) const fn ion_value() -> Self {
        Self {
            max_bytes: 16_384,
            max_text: 16_384,
            max_array: 128,
            max_map: 64,
            allow_tags: false,
        }
    }
}

/// Returns the array-index path that contains `target_offset`, when the offset
/// is reachable through definite or indefinite arrays. This is diagnostic-only:
/// the ordinary bounded decoder still owns acceptance, and this walk uses the
/// same depth and item budget while stopping at the already-rejected byte.
pub(crate) fn array_index_path_at_offset(input: &[u8], target_offset: usize) -> Option<Vec<usize>> {
    fn walk(
        input: &[u8],
        position: &mut usize,
        depth: usize,
        budget: &mut Budget,
        target_offset: usize,
        path: &mut Vec<usize>,
    ) -> Result<bool, CborError> {
        if *position == target_offset {
            return Ok(true);
        }
        let head = generic_head(input, position, budget)?;
        if head.major != 4 {
            generic_skip_after_head(input, position, depth, head, budget)?;
            return Ok(false);
        }

        let nested = enter_depth(depth, head.start)?;
        if let Some(length) = head.value {
            let length = checked_len(length, MAX_ITEMS, head.start)?;
            for index in 0..length {
                path.push(index);
                if walk(input, position, nested, budget, target_offset, path)? {
                    return Ok(true);
                }
                path.pop();
            }
            return Ok(false);
        }

        let mut index = 0_usize;
        while !consume_break(input, position) {
            if index >= MAX_ITEMS {
                return Err(CborError::new(ErrorKind::BoundExceeded, head.start));
            }
            path.push(index);
            if walk(input, position, nested, budget, target_offset, path)? {
                return Ok(true);
            }
            path.pop();
            index += 1;
        }
        Ok(false)
    }

    if target_offset >= input.len() {
        return None;
    }
    let mut position = 0_usize;
    let mut budget = Budget::default();
    let mut path = Vec::new();
    walk(
        input,
        &mut position,
        0,
        &mut budget,
        target_offset,
        &mut path,
    )
    .ok()
    .filter(|found| *found)
    .map(|_| path)
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Budget {
    items: usize,
}

impl Budget {
    fn count_item(&mut self, offset: usize) -> Result<(), CborError> {
        self.items = self
            .items
            .checked_add(1)
            .ok_or_else(|| CborError::new(ErrorKind::BoundExceeded, offset))?;
        if self.items > MAX_ITEMS {
            return Err(CborError::new(ErrorKind::BoundExceeded, offset));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Value<'a> {
    Unsigned(u64),
    Negative(u64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(Vec<Value<'a>>),
    Map(Vec<(Value<'a>, Value<'a>)>),
    Tag(u64, Box<Value<'a>>),
    Bool(bool),
    Null,
}

impl<'a> Value<'a> {
    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Unsigned(value) => Some(*value),
            _ => None,
        }
    }

    pub(crate) fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Unsigned(value) => i64::try_from(*value).ok(),
            Self::Negative(encoded) => {
                let value = -1_i128 - i128::from(*encoded);
                i64::try_from(value).ok()
            }
            _ => None,
        }
    }

    pub(crate) fn as_bytes(&self) -> Option<&'a [u8]> {
        match self {
            Self::Bytes(value) => Some(value),
            _ => None,
        }
    }

    pub(crate) fn as_text(&self) -> Option<&'a str> {
        match self {
            Self::Text(value) => Some(value),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[Value<'a>]> {
        match self {
            Self::Array(value) => Some(value),
            _ => None,
        }
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub(crate) fn as_map(&self) -> Option<&[(Value<'a>, Value<'a>)]> {
        match self {
            Self::Map(value) => Some(value),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
struct Head {
    major: u8,
    additional: u8,
    value: u64,
    start: usize,
}

fn read_head(input: &[u8], position: &mut usize) -> Result<Head, CborError> {
    let start = *position;
    let first = *input
        .get(*position)
        .ok_or_else(|| CborError::new(ErrorKind::DecodeFailed, *position))?;
    *position += 1;
    let major = first >> 5;
    let additional = first & 0x1f;

    let value = match additional {
        0..=23 => u64::from(additional),
        24 => {
            let value = u64::from(read_fixed::<1>(input, position)?[0]);
            if major == 7 && value < 32 {
                return Err(CborError::new(ErrorKind::DecodeFailed, start));
            }
            value
        }
        25 => u64::from(u16::from_be_bytes(read_fixed::<2>(input, position)?)),
        26 => u64::from(u32::from_be_bytes(read_fixed::<4>(input, position)?)),
        27 => u64::from_be_bytes(read_fixed::<8>(input, position)?),
        31 => return Err(CborError::new(ErrorKind::NonCanonical, start)),
        _ => return Err(CborError::new(ErrorKind::DecodeFailed, start)),
    };

    Ok(Head {
        major,
        additional,
        value,
        start,
    })
}

fn read_fixed<const N: usize>(input: &[u8], position: &mut usize) -> Result<[u8; N], CborError> {
    let end = position
        .checked_add(N)
        .ok_or_else(|| CborError::new(ErrorKind::DecodeFailed, *position))?;
    let bytes = input
        .get(*position..end)
        .ok_or_else(|| CborError::new(ErrorKind::DecodeFailed, *position))?;
    let mut result = [0_u8; N];
    result.copy_from_slice(bytes);
    *position = end;
    Ok(result)
}

fn checked_len(value: u64, max: usize, offset: usize) -> Result<usize, CborError> {
    let value =
        usize::try_from(value).map_err(|_| CborError::new(ErrorKind::BoundExceeded, offset))?;
    if value > max {
        return Err(CborError::new(ErrorKind::BoundExceeded, offset));
    }
    Ok(value)
}

fn enter_depth(depth: usize, offset: usize) -> Result<usize, CborError> {
    let next = depth
        .checked_add(1)
        .ok_or_else(|| CborError::new(ErrorKind::BoundExceeded, offset))?;
    if next > MAX_DEPTH {
        return Err(CborError::new(ErrorKind::BoundExceeded, offset));
    }
    Ok(next)
}

/// Performs the allocation-free hostile-input pass. Declared lengths, nesting,
/// item work, invalid UTF-8, indefinite forms, and forbidden primitive types are
/// rejected before the corresponding decoded vectors are allocated.
fn scan_item(
    input: &[u8],
    position: &mut usize,
    depth: usize,
    limits: Limits,
    budget: &mut Budget,
) -> Result<(), CborError> {
    let head = read_head(input, position)?;
    budget.count_item(head.start)?;
    match head.major {
        0 | 1 => Ok(()),
        2 | 3 => {
            let max = if head.major == 2 {
                limits.max_bytes
            } else {
                limits.max_text
            };
            let len = checked_len(head.value, max, head.start)?;
            let end = position
                .checked_add(len)
                .ok_or_else(|| CborError::new(ErrorKind::BoundExceeded, head.start))?;
            let bytes = input
                .get(*position..end)
                .ok_or_else(|| CborError::new(ErrorKind::DecodeFailed, head.start))?;
            if head.major == 3 && std::str::from_utf8(bytes).is_err() {
                return Err(CborError::new(ErrorKind::DecodeFailed, head.start));
            }
            *position = end;
            Ok(())
        }
        4 => {
            let nested = enter_depth(depth, head.start)?;
            let len = checked_len(head.value, limits.max_array, head.start)?;
            for _ in 0..len {
                scan_item(input, position, nested, limits, budget)?;
            }
            Ok(())
        }
        5 => {
            let nested = enter_depth(depth, head.start)?;
            let len = checked_len(head.value, limits.max_map, head.start)?;
            for _ in 0..len {
                scan_item(input, position, nested, limits, budget)?;
                scan_item(input, position, nested, limits, budget)?;
            }
            Ok(())
        }
        6 if limits.allow_tags => {
            let nested = enter_depth(depth, head.start)?;
            scan_item(input, position, nested, limits, budget)
        }
        6 => Err(CborError::new(ErrorKind::FieldTypeInvalid, head.start)),
        7 if head.additional <= 23
            && (head.value == 20 || head.value == 21 || head.value == 22) =>
        {
            Ok(())
        }
        7 => Err(CborError::new(ErrorKind::FieldTypeInvalid, head.start)),
        _ => Err(CborError::new(ErrorKind::DecodeFailed, head.start)),
    }
}

#[derive(Clone, Copy)]
struct GenericHead {
    major: u8,
    additional: u8,
    value: Option<u64>,
    start: usize,
}

fn read_generic_head(input: &[u8], position: &mut usize) -> Result<GenericHead, CborError> {
    let start = *position;
    let first = *input
        .get(*position)
        .ok_or_else(|| CborError::new(ErrorKind::DecodeFailed, *position))?;
    *position += 1;
    let major = first >> 5;
    let additional = first & 0x1f;
    let value = match additional {
        0..=23 => Some(u64::from(additional)),
        24 => {
            let value = u64::from(read_fixed::<1>(input, position)?[0]);
            if major == 7 && value < 32 {
                return Err(CborError::new(ErrorKind::DecodeFailed, start));
            }
            Some(value)
        }
        25 => Some(u64::from(u16::from_be_bytes(read_fixed::<2>(
            input, position,
        )?))),
        26 => Some(u64::from(u32::from_be_bytes(read_fixed::<4>(
            input, position,
        )?))),
        27 => Some(u64::from_be_bytes(read_fixed::<8>(input, position)?)),
        31 => None,
        _ => return Err(CborError::new(ErrorKind::DecodeFailed, start)),
    };
    Ok(GenericHead {
        major,
        additional,
        value,
        start,
    })
}

fn generic_head(
    input: &[u8],
    position: &mut usize,
    budget: &mut Budget,
) -> Result<GenericHead, CborError> {
    let head = read_generic_head(input, position)?;
    if !(head.major == 7 && head.value.is_none()) {
        budget.count_item(head.start)?;
    }
    Ok(head)
}

fn consume_break(input: &[u8], position: &mut usize) -> bool {
    if input.get(*position) == Some(&0xff) {
        *position += 1;
        true
    } else {
        false
    }
}

fn generic_string_bytes<'a>(
    input: &'a [u8],
    position: &mut usize,
    head: GenericHead,
) -> Result<&'a [u8], CborError> {
    let value = head
        .value
        .ok_or_else(|| CborError::new(ErrorKind::FieldTypeInvalid, head.start))?;
    let len = checked_len(value, input.len(), head.start)?;
    let end = position
        .checked_add(len)
        .ok_or_else(|| CborError::new(ErrorKind::BoundExceeded, head.start))?;
    let bytes = input
        .get(*position..end)
        .ok_or_else(|| CborError::new(ErrorKind::DecodeFailed, head.start))?;
    *position = end;
    Ok(bytes)
}

fn generic_skip_string(
    input: &[u8],
    position: &mut usize,
    head: GenericHead,
    budget: &mut Budget,
) -> Result<(), CborError> {
    if head.value.is_some() {
        let bytes = generic_string_bytes(input, position, head)?;
        if head.major == 3 && std::str::from_utf8(bytes).is_err() {
            return Err(CborError::new(ErrorKind::DecodeFailed, head.start));
        }
        return Ok(());
    }

    loop {
        if consume_break(input, position) {
            return Ok(());
        }
        let chunk = generic_head(input, position, budget)?;
        if chunk.major != head.major || chunk.value.is_none() {
            return Err(CborError::new(ErrorKind::FieldTypeInvalid, chunk.start));
        }
        let bytes = generic_string_bytes(input, position, chunk)?;
        if chunk.major == 3 && std::str::from_utf8(bytes).is_err() {
            return Err(CborError::new(ErrorKind::DecodeFailed, chunk.start));
        }
    }
}

fn generic_skip_after_head(
    input: &[u8],
    position: &mut usize,
    depth: usize,
    head: GenericHead,
    budget: &mut Budget,
) -> Result<(), CborError> {
    match head.major {
        0 | 1 if head.value.is_some() => Ok(()),
        2 | 3 => generic_skip_string(input, position, head, budget),
        4 => {
            let nested = enter_depth(depth, head.start)?;
            if let Some(value) = head.value {
                let len = checked_len(value, MAX_ITEMS, head.start)?;
                for _ in 0..len {
                    generic_skip(input, position, nested, budget)?;
                }
            } else {
                let mut len = 0_usize;
                while !consume_break(input, position) {
                    len = len
                        .checked_add(1)
                        .ok_or_else(|| CborError::new(ErrorKind::BoundExceeded, head.start))?;
                    if len > MAX_ITEMS {
                        return Err(CborError::new(ErrorKind::BoundExceeded, head.start));
                    }
                    generic_skip(input, position, nested, budget)?;
                }
            }
            Ok(())
        }
        5 => {
            let nested = enter_depth(depth, head.start)?;
            if let Some(value) = head.value {
                let len = checked_len(value, MAX_ITEMS / 2, head.start)?;
                for _ in 0..len {
                    generic_skip(input, position, nested, budget)?;
                    generic_skip(input, position, nested, budget)?;
                }
            } else {
                let mut len = 0_usize;
                while !consume_break(input, position) {
                    len = len
                        .checked_add(1)
                        .ok_or_else(|| CborError::new(ErrorKind::BoundExceeded, head.start))?;
                    if len > MAX_ITEMS / 2 {
                        return Err(CborError::new(ErrorKind::BoundExceeded, head.start));
                    }
                    generic_skip(input, position, nested, budget)?;
                    if consume_break(input, position) {
                        return Err(CborError::new(ErrorKind::DecodeFailed, *position - 1));
                    }
                    generic_skip(input, position, nested, budget)?;
                }
            }
            Ok(())
        }
        6 if head.value.is_some() => {
            let nested = enter_depth(depth, head.start)?;
            generic_skip(input, position, nested, budget)
        }
        7 if head.additional != 31 => Ok(()),
        _ => Err(CborError::new(ErrorKind::DecodeFailed, head.start)),
    }
}

fn generic_skip(
    input: &[u8],
    position: &mut usize,
    depth: usize,
    budget: &mut Budget,
) -> Result<(), CborError> {
    let head = generic_head(input, position, budget)?;
    generic_skip_after_head(input, position, depth, head, budget)
}

#[derive(Eq, PartialEq)]
enum WellFormedMapKey {
    Unsigned(u64),
    Negative(u64),
    Bytes(Vec<u8>),
    Text(String),
}

fn scan_well_formed_string(
    input: &[u8],
    position: &mut usize,
    head: GenericHead,
    limits: Limits,
    budget: &mut Budget,
) -> Result<Vec<u8>, CborError> {
    let maximum = if head.major == 2 {
        limits.max_bytes
    } else {
        limits.max_text
    };
    let mut value = Vec::new();
    if let Some(length) = head.value {
        checked_len(length, maximum, head.start)?;
        let bytes = generic_string_bytes(input, position, head)?;
        if head.major == 3 && std::str::from_utf8(bytes).is_err() {
            return Err(CborError::new(ErrorKind::DecodeFailed, head.start));
        }
        value.extend_from_slice(bytes);
        return Ok(value);
    }

    loop {
        if consume_break(input, position) {
            if head.major == 3 && std::str::from_utf8(&value).is_err() {
                return Err(CborError::new(ErrorKind::DecodeFailed, head.start));
            }
            return Ok(value);
        }
        let chunk = generic_head(input, position, budget)?;
        if chunk.major != head.major || chunk.value.is_none() {
            return Err(CborError::new(ErrorKind::FieldTypeInvalid, chunk.start));
        }
        let bytes = generic_string_bytes(input, position, chunk)?;
        if chunk.major == 3 && std::str::from_utf8(bytes).is_err() {
            return Err(CborError::new(ErrorKind::DecodeFailed, chunk.start));
        }
        let aggregate = value
            .len()
            .checked_add(bytes.len())
            .ok_or_else(|| CborError::new(ErrorKind::BoundExceeded, head.start))?;
        if aggregate > maximum {
            return Err(CborError::new(ErrorKind::BoundExceeded, head.start));
        }
        value.extend_from_slice(bytes);
    }
}

fn scan_well_formed_map_key(
    input: &[u8],
    position: &mut usize,
    limits: Limits,
    budget: &mut Budget,
) -> Result<(WellFormedMapKey, usize), CborError> {
    let head = generic_head(input, position, budget)?;
    let key = match (head.major, head.value) {
        (0, Some(value)) => WellFormedMapKey::Unsigned(value),
        (1, Some(value)) => WellFormedMapKey::Negative(value),
        (2, _) => WellFormedMapKey::Bytes(scan_well_formed_string(
            input, position, head, limits, budget,
        )?),
        (3, _) => {
            let bytes = scan_well_formed_string(input, position, head, limits, budget)?;
            WellFormedMapKey::Text(
                String::from_utf8(bytes)
                    .map_err(|_| CborError::new(ErrorKind::DecodeFailed, head.start))?,
            )
        }
        _ => return Err(CborError::new(ErrorKind::FieldTypeInvalid, head.start)),
    };
    Ok((key, head.start))
}

/// Establishes that one bounded CBOR item is structurally and type-valid before
/// the deterministic decoder classifies its representation. This preserves the
/// required malformed-over-noncanonical precedence for incomplete containers,
/// invalid UTF-8, forbidden values, duplicate keys, bounds, and trailing data.
fn scan_well_formed_item(
    input: &[u8],
    position: &mut usize,
    depth: usize,
    limits: Limits,
    budget: &mut Budget,
) -> Result<(), CborError> {
    let head = generic_head(input, position, budget)?;
    match head.major {
        0 | 1 if head.value.is_some() => Ok(()),
        2 | 3 => scan_well_formed_string(input, position, head, limits, budget).map(drop),
        4 => {
            let nested = enter_depth(depth, head.start)?;
            if let Some(value) = head.value {
                let length = checked_len(value, limits.max_array, head.start)?;
                for _ in 0..length {
                    scan_well_formed_item(input, position, nested, limits, budget)?;
                }
                return Ok(());
            }

            let mut length = 0_usize;
            loop {
                if consume_break(input, position) {
                    return Ok(());
                }
                length = length
                    .checked_add(1)
                    .ok_or_else(|| CborError::new(ErrorKind::BoundExceeded, head.start))?;
                if length > limits.max_array {
                    return Err(CborError::new(ErrorKind::BoundExceeded, head.start));
                }
                scan_well_formed_item(input, position, nested, limits, budget)?;
            }
        }
        5 => {
            let nested = enter_depth(depth, head.start)?;
            let mut keys = Vec::new();
            if let Some(value) = head.value {
                let length = checked_len(value, limits.max_map, head.start)?;
                for _ in 0..length {
                    let (key, offset) = scan_well_formed_map_key(input, position, limits, budget)?;
                    if keys.contains(&key) {
                        return Err(CborError::new(ErrorKind::DuplicateField, offset));
                    }
                    keys.push(key);
                    scan_well_formed_item(input, position, nested, limits, budget)?;
                }
                return Ok(());
            }

            let mut length = 0_usize;
            loop {
                if consume_break(input, position) {
                    return Ok(());
                }
                length = length
                    .checked_add(1)
                    .ok_or_else(|| CborError::new(ErrorKind::BoundExceeded, head.start))?;
                if length > limits.max_map {
                    return Err(CborError::new(ErrorKind::BoundExceeded, head.start));
                }
                let (key, offset) = scan_well_formed_map_key(input, position, limits, budget)?;
                if keys.contains(&key) {
                    return Err(CborError::new(ErrorKind::DuplicateField, offset));
                }
                keys.push(key);
                if consume_break(input, position) {
                    return Err(CborError::new(ErrorKind::DecodeFailed, *position - 1));
                }
                scan_well_formed_item(input, position, nested, limits, budget)?;
            }
        }
        6 if head.value.is_some() && limits.allow_tags => {
            let nested = enter_depth(depth, head.start)?;
            scan_well_formed_item(input, position, nested, limits, budget)
        }
        6 if head.value.is_some() => Err(CborError::new(ErrorKind::FieldTypeInvalid, head.start)),
        7 if head.additional <= 23
            && (head.value == Some(20) || head.value == Some(21) || head.value == Some(22)) =>
        {
            Ok(())
        }
        7 if head.additional != 31 => Err(CborError::new(ErrorKind::FieldTypeInvalid, head.start)),
        _ => Err(CborError::new(ErrorKind::DecodeFailed, head.start)),
    }
}

fn dispatch_version_value(
    payload: &[u8],
    position: &mut usize,
    depth: usize,
    budget: &mut Budget,
) -> Result<(u16, u16), CborError> {
    let frame = generic_head(payload, position, budget)?;
    if frame.major != 4 || frame.value.is_some_and(|length| length != 2) {
        return Err(CborError::new(ErrorKind::FieldTypeInvalid, frame.start));
    }
    let _frame_depth = enter_depth(depth, frame.start)?;
    let mut components = [0_u16; 2];
    for component in &mut components {
        let component_head = generic_head(payload, position, budget)?;
        if component_head.major != 0 {
            return Err(CborError::new(
                ErrorKind::FieldTypeInvalid,
                component_head.start,
            ));
        }
        let value = component_head
            .value
            .ok_or_else(|| CborError::new(ErrorKind::FieldTypeInvalid, component_head.start))?;
        *component = u16::try_from(value)
            .map_err(|_| CborError::new(ErrorKind::BoundExceeded, component_head.start))?;
    }
    if frame.value.is_none() && !consume_break(payload, position) {
        return Err(CborError::new(ErrorKind::FieldTypeInvalid, *position));
    }
    Ok((components[0], components[1]))
}

fn dispatch_tuple_from_payload(
    payload: &[u8],
    budget: &mut Budget,
) -> Result<(u16, u16), CborError> {
    let mut position = 0;
    let map = generic_head(payload, &mut position, budget)?;
    if map.major != 5 {
        return Err(CborError::new(ErrorKind::FieldTypeInvalid, map.start));
    }
    let nested = enter_depth(2, map.start)?;
    let declared_pairs = map
        .value
        .map(|value| checked_len(value, MAX_ITEMS / 2, map.start))
        .transpose()?;
    let mut pair_index = 0_usize;
    let mut version = None;
    loop {
        if declared_pairs.is_some_and(|length| pair_index == length) {
            break;
        }
        if declared_pairs.is_none() && consume_break(payload, &mut position) {
            break;
        }
        pair_index = pair_index
            .checked_add(1)
            .ok_or_else(|| CborError::new(ErrorKind::BoundExceeded, map.start))?;
        if pair_index > MAX_ITEMS / 2 {
            return Err(CborError::new(ErrorKind::BoundExceeded, map.start));
        }

        let key = generic_head(payload, &mut position, budget)?;
        let is_wire_key = key.major == 0 && key.value == Some(0);
        generic_skip_after_head(payload, &mut position, nested, key, budget)?;
        if pair_index == 1 && !is_wire_key {
            return Err(CborError::new(ErrorKind::FieldTypeInvalid, key.start));
        }
        if declared_pairs.is_none() && consume_break(payload, &mut position) {
            return Err(CborError::new(ErrorKind::DecodeFailed, position - 1));
        }
        if is_wire_key {
            if version.is_some() {
                return Err(CborError::new(ErrorKind::DuplicateField, key.start));
            }
            version = Some(dispatch_version_value(
                payload,
                &mut position,
                nested,
                budget,
            )?);
        } else {
            generic_skip(payload, &mut position, nested, budget)?;
        }
    }
    if position != payload.len() {
        return Err(CborError::new(ErrorKind::TrailingData, position));
    }
    version.ok_or_else(|| CborError::new(ErrorKind::RequiredFieldMissing, 0))
}

fn scan_chunked_payload(
    input: &[u8],
    position: &mut usize,
    maximum_payload_bytes: usize,
    budget: &mut Budget,
) -> Result<(usize, usize, usize), CborError> {
    let chunks_start = *position;
    let mut total = 0_usize;
    while !consume_break(input, position) {
        let chunk = generic_head(input, position, budget)?;
        if chunk.major != 2 || chunk.value.is_none() {
            return Err(CborError::new(ErrorKind::FieldTypeInvalid, chunk.start));
        }
        let bytes = generic_string_bytes(input, position, chunk)?;
        total = total
            .checked_add(bytes.len())
            .ok_or_else(|| CborError::new(ErrorKind::BoundExceeded, chunk.start))?;
        if total > maximum_payload_bytes {
            return Err(CborError::new(ErrorKind::BoundExceeded, chunk.start));
        }
    }
    Ok((chunks_start, *position, total))
}

fn collect_chunked_payload(
    input: &[u8],
    chunks_start: usize,
    chunks_end: usize,
    total: usize,
) -> Result<Vec<u8>, CborError> {
    let mut payload = Vec::with_capacity(total);
    let mut position = chunks_start;
    while position + 1 < chunks_end {
        let chunk = read_generic_head(input, &mut position)?;
        let bytes = generic_string_bytes(input, &mut position, chunk)?;
        payload.extend_from_slice(bytes);
    }
    if position + 1 != chunks_end || input.get(position) != Some(&0xff) {
        return Err(CborError::new(ErrorKind::DecodeFailed, position));
    }
    Ok(payload)
}

fn dispatch_payload<'a>(
    input: &'a [u8],
    position: &mut usize,
    head: GenericHead,
    maximum_payload_bytes: usize,
    budget: &mut Budget,
) -> Result<Cow<'a, [u8]>, CborError> {
    if head.major != 2 {
        return Err(CborError::new(ErrorKind::FieldTypeInvalid, head.start));
    }
    if let Some(value) = head.value {
        let len = checked_len(value, maximum_payload_bytes, head.start)?;
        let end = position
            .checked_add(len)
            .ok_or_else(|| CborError::new(ErrorKind::BoundExceeded, head.start))?;
        let payload = input
            .get(*position..end)
            .ok_or_else(|| CborError::new(ErrorKind::DecodeFailed, head.start))?;
        *position = end;
        return Ok(Cow::Borrowed(payload));
    }

    let (chunks_start, chunks_end, total) =
        scan_chunked_payload(input, position, maximum_payload_bytes, budget)?;
    collect_chunked_payload(input, chunks_start, chunks_end, total).map(Cow::Owned)
}

/// Reads only the permanent version-neutral dispatch frame. This pass accepts
/// every bounded RFC 8949 representation of that semantic frame and makes no
/// v0 canonical, protected-header, signature, or 14-field payload claim.
pub(crate) fn decode_dispatch_version(
    input: &[u8],
    maximum_payload_bytes: usize,
) -> Result<DispatchFrame<'_>, DispatchError> {
    let mut budget = Budget::default();
    let mut position = 0;
    let mut discovered_version = None;
    let mut location = DispatchLocation::Tag;
    let result = (|| {
        let tag = generic_head(input, &mut position, &mut budget)?;
        if tag.major != 6 || tag.value != Some(18) {
            return Err(CborError::new(ErrorKind::FieldTypeInvalid, tag.start));
        }
        location = DispatchLocation::Envelope;
        let tagged_depth = enter_depth(0, tag.start)?;
        let outer = generic_head(input, &mut position, &mut budget)?;
        if outer.major != 4 || outer.value.is_some_and(|length| length != 4) {
            return Err(CborError::new(ErrorKind::FieldTypeInvalid, outer.start));
        }
        let outer_depth = enter_depth(tagged_depth, outer.start)?;
        location = DispatchLocation::Protected;
        generic_skip(input, &mut position, outer_depth, &mut budget)?;
        location = DispatchLocation::Unprotected;
        generic_skip(input, &mut position, outer_depth, &mut budget)?;

        location = DispatchLocation::Payload;
        let payload_head = generic_head(input, &mut position, &mut budget)?;
        let payload = dispatch_payload(
            input,
            &mut position,
            payload_head,
            maximum_payload_bytes,
            &mut budget,
        )?;
        location = DispatchLocation::WireVersion;
        let version = dispatch_tuple_from_payload(payload.as_ref(), &mut budget)?;
        discovered_version = Some(version);

        location = DispatchLocation::Signature;
        generic_skip(input, &mut position, outer_depth, &mut budget)?;
        location = DispatchLocation::Envelope;
        if outer.value.is_none() && !consume_break(input, &mut position) {
            return Err(CborError::new(ErrorKind::FieldTypeInvalid, position));
        }
        if position != input.len() {
            return Err(CborError::new(ErrorKind::TrailingData, position));
        }
        Ok(DispatchFrame { version, payload })
    })();
    result.map_err(|error| DispatchError {
        error,
        version: (location != DispatchLocation::Signature)
            .then_some(discovered_version)
            .flatten(),
        location,
    })
}

fn parse_item<'a>(input: &'a [u8], position: &mut usize) -> Result<Value<'a>, CborError> {
    let head = read_head(input, position)?;
    match head.major {
        0 => Ok(Value::Unsigned(head.value)),
        1 => Ok(Value::Negative(head.value)),
        2 => {
            let len = usize::try_from(head.value)
                .map_err(|_| CborError::new(ErrorKind::BoundExceeded, head.start))?;
            let end = position
                .checked_add(len)
                .ok_or_else(|| CborError::new(ErrorKind::BoundExceeded, head.start))?;
            let value = input
                .get(*position..end)
                .ok_or_else(|| CborError::new(ErrorKind::DecodeFailed, head.start))?;
            *position = end;
            Ok(Value::Bytes(value))
        }
        3 => {
            let len = usize::try_from(head.value)
                .map_err(|_| CborError::new(ErrorKind::BoundExceeded, head.start))?;
            let end = position
                .checked_add(len)
                .ok_or_else(|| CborError::new(ErrorKind::BoundExceeded, head.start))?;
            let bytes = input
                .get(*position..end)
                .ok_or_else(|| CborError::new(ErrorKind::DecodeFailed, head.start))?;
            let value = std::str::from_utf8(bytes)
                .map_err(|_| CborError::new(ErrorKind::DecodeFailed, head.start))?;
            *position = end;
            Ok(Value::Text(value))
        }
        4 => {
            let len = usize::try_from(head.value)
                .map_err(|_| CborError::new(ErrorKind::BoundExceeded, head.start))?;
            let mut values = Vec::with_capacity(len);
            for _ in 0..len {
                values.push(parse_item(input, position)?);
            }
            Ok(Value::Array(values))
        }
        5 => {
            let len = usize::try_from(head.value)
                .map_err(|_| CborError::new(ErrorKind::BoundExceeded, head.start))?;
            let mut pairs = Vec::with_capacity(len);
            for _ in 0..len {
                pairs.push((parse_item(input, position)?, parse_item(input, position)?));
            }
            Ok(Value::Map(pairs))
        }
        6 => Ok(Value::Tag(
            head.value,
            Box::new(parse_item(input, position)?),
        )),
        7 if head.additional <= 23 && head.value == 20 => Ok(Value::Bool(false)),
        7 if head.additional <= 23 && head.value == 21 => Ok(Value::Bool(true)),
        7 if head.additional <= 23 && head.value == 22 => Ok(Value::Null),
        7 => Err(CborError::new(ErrorKind::FieldTypeInvalid, head.start)),
        _ => Err(CborError::new(ErrorKind::DecodeFailed, head.start)),
    }
}

fn validate_duplicates(value: &Value<'_>) -> Result<(), CborError> {
    match value {
        Value::Array(values) => {
            for value in values {
                validate_duplicates(value)?;
            }
        }
        Value::Map(pairs) => {
            for (index, (key, value)) in pairs.iter().enumerate() {
                if pairs[..index]
                    .iter()
                    .any(|(earlier_key, _)| earlier_key == key)
                {
                    return Err(CborError::new(ErrorKind::DuplicateField, 0));
                }
                validate_duplicates(key)?;
                validate_duplicates(value)?;
            }
        }
        Value::Tag(_, value) => validate_duplicates(value)?,
        _ => {}
    }
    Ok(())
}

fn encode_value(value: &Value<'_>, encoder: &mut Encoder<Vec<u8>>) {
    match value {
        Value::Unsigned(value) => {
            encoder.u64(*value).expect("Vec writes are infallible");
        }
        Value::Negative(encoded) => {
            let integer = -1_i128 - i128::from(*encoded);
            let integer = minicbor::data::Int::try_from(integer)
                .expect("every CBOR negative integer fits minicbor::Int");
            encoder.int(integer).expect("Vec writes are infallible");
        }
        Value::Bytes(value) => {
            encoder.bytes(value).expect("Vec writes are infallible");
        }
        Value::Text(value) => {
            encoder.str(value).expect("Vec writes are infallible");
        }
        Value::Array(values) => {
            encoder
                .array(values.len() as u64)
                .expect("Vec writes are infallible");
            for value in values {
                encode_value(value, encoder);
            }
        }
        Value::Map(pairs) => {
            let mut ordered: Vec<(Vec<u8>, &Value<'_>)> = pairs
                .iter()
                .map(|(key, value)| (encode_canonical(key), value))
                .collect();
            ordered.sort_by(|(left, _), (right, _)| left.cmp(right));
            encoder
                .map(ordered.len() as u64)
                .expect("Vec writes are infallible");
            for (key, value) in ordered {
                encoder.writer_mut().extend_from_slice(&key);
                encode_value(value, encoder);
            }
        }
        Value::Tag(tag, value) => {
            encoder
                .tag(Tag::new(*tag))
                .expect("Vec writes are infallible");
            encode_value(value, encoder);
        }
        Value::Bool(value) => {
            encoder.bool(*value).expect("Vec writes are infallible");
        }
        Value::Null => {
            encoder.null().expect("Vec writes are infallible");
        }
    }
}

pub(crate) fn encode_canonical(value: &Value<'_>) -> Vec<u8> {
    let mut encoder = Encoder::new(Vec::new());
    encode_value(value, &mut encoder);
    encoder.into_writer()
}

pub(crate) fn decode_canonical_with_budget<'a>(
    input: &'a [u8],
    base_depth: usize,
    limits: Limits,
    budget: &mut Budget,
) -> Result<Value<'a>, CborError> {
    let mut well_formed_position = 0;
    let mut well_formed_budget = budget.clone();
    scan_well_formed_item(
        input,
        &mut well_formed_position,
        base_depth,
        limits,
        &mut well_formed_budget,
    )?;
    if well_formed_position != input.len() {
        return Err(CborError::new(
            ErrorKind::TrailingData,
            well_formed_position,
        ));
    }

    let mut scan_position = 0;
    scan_item(input, &mut scan_position, base_depth, limits, budget)?;
    if scan_position != input.len() {
        return Err(CborError::new(ErrorKind::TrailingData, scan_position));
    }

    let mut parse_position = 0;
    let value = parse_item(input, &mut parse_position)?;
    if parse_position != input.len() {
        return Err(CborError::new(ErrorKind::TrailingData, parse_position));
    }
    validate_duplicates(&value)?;
    if encode_canonical(&value).as_slice() != input {
        return Err(CborError::new(ErrorKind::NonCanonical, 0));
    }
    Ok(value)
}

pub(crate) fn canonical_key_cmp(left: &Value<'_>, right: &Value<'_>) -> Ordering {
    encode_canonical(left).cmp(&encode_canonical(right))
}

pub(crate) fn map_get_u64<'a, 'b>(
    pairs: &'b [(Value<'a>, Value<'a>)],
    wanted: u64,
) -> Option<&'b Value<'a>> {
    pairs.iter().find_map(|(key, value)| {
        if key.as_u64() == Some(wanted) {
            Some(value)
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_map_encoding_uses_lexical_key_bytes() {
        let value = Value::Map(vec![
            (Value::Unsigned(24), Value::Null),
            (Value::Unsigned(1), Value::Null),
        ]);
        assert_eq!(
            encode_canonical(&value),
            [0xa2, 0x01, 0xf6, 0x18, 0x18, 0xf6]
        );
    }

    #[test]
    fn duplicate_keys_are_visible_before_map_conversion() {
        let mut budget = Budget::default();
        let error = decode_canonical_with_budget(
            &[0xa2, 0x01, 0xf6, 0x01, 0xf5],
            0,
            Limits::ion_value(),
            &mut budget,
        )
        .expect_err("duplicate map keys must fail");
        assert_eq!(error.kind, ErrorKind::DuplicateField);
    }

    #[test]
    fn non_shortest_encoding_is_not_canonical() {
        let mut budget = Budget::default();
        let error =
            decode_canonical_with_budget(&[0x18, 0x01], 0, Limits::ion_value(), &mut budget)
                .expect_err("non-shortest integer must fail");
        assert_eq!(error.kind, ErrorKind::NonCanonical);
    }

    #[test]
    fn generic_dispatch_rejects_non_well_formed_simple_value() {
        let bytes = [
            0xd2, 0x84, 0xf8, 0x00, 0xa0, 0x45, 0xa1, 0x00, 0x82, 0x00, 0x01, 0x40,
        ];
        let error = decode_dispatch_version(&bytes, 65_536)
            .expect_err("two-byte simple values below 32 are not well-formed CBOR");
        assert_eq!(error.error.kind, ErrorKind::DecodeFailed);
        assert_eq!(error.version, None);
    }

    #[test]
    fn generic_dispatch_rejects_invalid_utf8_before_version_semantics() {
        let bytes = [
            0xd2, 0x84, 0x61, 0xff, 0xa0, 0x45, 0xa1, 0x00, 0x82, 0x00, 0x01, 0x40,
        ];
        let error = decode_dispatch_version(&bytes, 65_536)
            .expect_err("invalid UTF-8 is invalid CBOR before wire-version semantics");
        assert_eq!(error.error.kind, ErrorKind::DecodeFailed);
        assert_eq!(error.version, None);
    }

    #[test]
    fn v0_decoder_does_not_confuse_float_bits_with_simple_values() {
        let mut budget = Budget::default();
        let error =
            decode_canonical_with_budget(&[0xf9, 0x00, 0x14], 0, Limits::ion_value(), &mut budget)
                .expect_err("floats are forbidden Ion values even when their bits resemble false");
        assert_eq!(error.kind, ErrorKind::FieldTypeInvalid);
    }

    #[test]
    fn declared_bounds_fail_before_value_allocation() {
        let mut budget = Budget::default();
        let error =
            decode_canonical_with_budget(&[0x59, 0x40, 0x01], 0, Limits::ion_value(), &mut budget)
                .expect_err("oversize declared byte string must fail at its header");
        assert_eq!(error.kind, ErrorKind::BoundExceeded);
    }

    #[test]
    fn malformed_indefinite_input_precedes_noncanonical_classification() {
        let mut budget = Budget::default();
        let error =
            decode_canonical_with_budget(&[0x9f, 0x01], 0, Limits::ion_value(), &mut budget)
                .expect_err("an unterminated indefinite array is malformed");
        assert_eq!(error.kind, ErrorKind::DecodeFailed);

        let mut over_limit = vec![0x9f];
        over_limit.extend(std::iter::repeat_n(0x00, Limits::ion_value().max_array + 1));
        over_limit.push(0xff);
        let mut budget = Budget::default();
        let error = decode_canonical_with_budget(&over_limit, 0, Limits::ion_value(), &mut budget)
            .expect_err("an over-limit indefinite array is malformed before canonicality");
        assert_eq!(error.kind, ErrorKind::BoundExceeded);
    }

    #[test]
    fn malformed_contents_inside_indefinite_forms_precede_noncanonical() {
        for (bytes, expected) in [
            (
                vec![0x9f, 0xf9, 0x00, 0x00, 0xff],
                ErrorKind::FieldTypeInvalid,
            ),
            (vec![0x9f, 0xc0, 0xf6, 0xff], ErrorKind::FieldTypeInvalid),
            (vec![0x7f, 0x61, 0xff, 0xff], ErrorKind::DecodeFailed),
            (
                vec![0xbf, 0x00, 0xf6, 0x18, 0x00, 0xf5, 0xff],
                ErrorKind::DuplicateField,
            ),
        ] {
            let mut budget = Budget::default();
            let error = decode_canonical_with_budget(&bytes, 0, Limits::ion_value(), &mut budget)
                .expect_err("the malformed inner fault outranks indefinite representation");
            assert_eq!(error.kind, expected);
        }
    }
}
