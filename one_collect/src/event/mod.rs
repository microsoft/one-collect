// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use std::cell::Cell;
use std::fmt::Write;
use std::rc::Rc;

pub mod os;

pub type EventExtension = os::EventExtension;

static EMPTY: &[u8] = &[];

pub struct EventData<'a> {
    full_data: &'a [u8],
    event_data: &'a [u8],
    format: &'a EventFormat,
}

impl<'a> EventData<'a> {
    /// Constructs a new EventData.
    ///
    /// # Arguments
    ///
    /// * `full_data` - The full data for the event.
    /// * `event_data` - The event specific payload data.
    /// * `format` - The format of the event describing the payload data.
    pub fn new(
        full_data: &'a [u8],
        event_data: &'a [u8],
        format: &'a EventFormat) -> Self {
        Self {
            full_data,
            event_data,
            format,
        }
    }

    /// Gets the full data for the event, including non-payload data.
    ///
    /// # Returns
    /// - A slice of the full data.
    pub fn full_data(&self) -> &[u8] { self.full_data }

    /// Gets the payload data for the event.
    ///
    /// # Returns
    /// - A slice of the event specific payload data.
    pub fn event_data(&self) -> &[u8] { self.event_data }

    /// Gets the format of the event.
    ///
    /// # Returns
    /// - A `EventFormat` reference of the event.
    pub fn format(&self) -> &EventFormat { self.format }
}

type BoxedCallback = Box<dyn FnMut(&EventData) -> anyhow::Result<()>>;

/// `DataFieldRef` is a wrapper for a `DataField` contained in a `Cell`, wrapped in a `Rc`.
/// This allows the `DataField` to be shared and updated across multiple consumers.
#[derive(Clone)]
pub struct DataFieldRef(Rc<Cell<DataField>>);

impl DataFieldRef {
    /// Creates a new reference to a `DataField`.
    ///
    /// # Returns
    /// - A new `DataFieldRef` instance.
    pub fn new() -> Self {
        DataFieldRef(Rc::new(Cell::new(DataField::default())))
    }

    /// Gets the data field that the reference is pointing to.
    ///
    /// # Returns
    /// - A `DataField`.
    pub fn get(&self) -> DataField {
        (*self.0).get()
    }

    /// Gets the data associated with the data field.
    ///
    /// # Parameters
    /// - `data`: The event data from which to retrieve the field data.
    ///
    /// # Returns
    /// - A slice of the data.
    pub fn get_data<'a>(
        &self,
        data: &'a [u8]) -> &'a [u8] {
        /* Get a copy of the field at this point in time */
        let field = self.get();

        if data.len() < field.end() {
            return EMPTY;
        }

        /* Use it to slice the data */
        &data[field.start() .. field.end()]
    }

    /// Tries to retrieve the data that the `DataFieldRef` points to as a u64.
    ///
    /// # Parameters
    /// - `data`: The data from which to retrieve the slice.
    ///
    /// # Returns
    /// - A `Result` that contains the u64 value if successful, or an error if not.
    pub fn get_u64(
        &self,
        data: &[u8]) -> Result<u64, anyhow::Error> {
        let slice = self.get_data(data);

        if slice.len() < 8 {
            anyhow::bail!("Not enough data.");
        }

        Ok(u64::from_ne_bytes(slice[0..8].try_into()?))
    }

    /// Tries to retrieve the data that the `DataFieldRef` points to as a u64.
    ///
    /// # Parameters
    /// - `data`: The data from which to retrieve the slice.
    ///
    /// # Returns
    /// - An `Option` that contains the u64 value if successful, or `None` if not.
    pub fn try_get_u64(
        &self,
        data: &[u8]) -> Option<u64> {
        let slice = self.get_data(data);

        if slice.len() < 8 { return None; }

        match slice[0..8].try_into() {
            Ok(slice) => Some(u64::from_ne_bytes(slice)),
            Err(_) => None,
        }
    }

    /// Tries to retrieve the data that the `DataFieldRef` points to as a u32.
    ///
    /// # Parameters
    /// - `data`: The data from which to retrieve the slice.
    ///
    /// # Returns
    /// - A `Result` that contains the u32 value if successful, or an error if not.
    pub fn get_u32(
        &self,
        data: &[u8]) -> Result<u32, anyhow::Error> {
        let slice = self.get_data(data);

        if slice.len() < 4 {
            anyhow::bail!("Not enough data.");
        }

        Ok(u32::from_ne_bytes(slice[0..4].try_into()?))
    }

    /// Tries to retrieve the data that the `DataFieldRef` points to as a u32.
    ///
    /// # Parameters
    /// - `data`: The data from which to retrieve the slice.
    ///
    /// # Returns
    /// - An `Option` that contains the u32 value if successful, or `None` if not.
    pub fn try_get_u32(
        &self,
        data: &[u8]) -> Option<u32> {
        let slice = self.get_data(data);

        if slice.len() < 4 { return None; }

        match slice[0..4].try_into() {
            Ok(slice) => Some(u32::from_ne_bytes(slice)),
            Err(_) => None,
        }
    }

    /// Tries to retrieve the data that the `DataFieldRef` points to as a u16.
    ///
    /// # Parameters
    /// - `data`: The data from which to retrieve the slice.
    ///
    /// # Returns
    /// - A `Result` that contains the u16 value if successful, or an error if not.
    pub fn get_u16(
        &self,
        data: &[u8]) -> Result<u16, anyhow::Error> {
        let slice = self.get_data(data);

        if slice.len() < 2 {
            anyhow::bail!("Not enough data.");
        }

        Ok(u16::from_ne_bytes(slice[0..2].try_into()?))
    }

    /// Tries to retrieve the data that the `DataFieldRef` points to as a u16.
    ///
    /// # Parameters
    /// - `data`: The data from which to retrieve the slice.
    ///
    /// # Returns
    /// - An `Option` that contains the u16 value if successful, or `None` if not.
    pub fn try_get_u16(
        &self,
        data: &[u8]) -> Option<u16> {
        let slice = self.get_data(data);

        if slice.len() < 2 { return None; }

        match slice[0..2].try_into() {
            Ok(slice) => Some(u16::from_ne_bytes(slice)),
            Err(_) => None,
        }
    }

    /// Tries to retrieve the data that the `DataFieldRef` points to as a u8.
    ///
    /// # Parameters
    /// - `data`: The data from which to retrieve the slice.
    ///
    /// # Returns
    /// - A `Result` that contains the u8 value if successful, or an error if not.
    pub fn get_u8(
        &self,
        data: &[u8]) -> Result<u8, anyhow::Error> {
        let slice = self.get_data(data);

        if slice.is_empty() {
            anyhow::bail!("Not enough data.");
        }

        Ok(slice[0])
    }

    /// Tries to retrieve the data that the `DataFieldRef` points to as a u8.
    ///
    /// # Parameters
    /// - `data`: The data from which to retrieve the slice.
    ///
    /// # Returns
    /// - An `Option` that contains the u8 value if successful, or `None` if not.
    pub fn try_get_u8(
        &self,
        data: &[u8]) -> Option<u8> {
        let slice = self.get_data(data);

        if slice.is_empty() { return None }

        Some(slice[0])
    }

    /// Resets the `DataField`'s start and end to 0.
    pub fn reset(&self) {
        self.update(0, 0);
    }

    /// Updates the `DataField` that the `DataFieldRef` points to with a new start and length.
    ///
    /// # Parameters
    /// - `start`: The start index of the new data field.
    /// - `len`: The length of the new data field.
    ///
    /// # Returns
    /// - The length of the new data field.
    pub fn update(
        &self,
        start: usize,
        len: usize) -> usize {
        let end = start + len;
        /* New copy of data for consumers to use */
        self.0.set(DataField::new(start as u32, end as u32));
        len
    }
}

impl Default for DataFieldRef {
    /// Provides a default instance of `DataFieldRef`.
    /// The default instance is created with a new `DataFieldRef`.
    fn default() -> Self {
        Self::new()
    }
}

/// `DataField` represents a slice of data with a start and end index.
/// It is used to fetch specific portions of data.
#[derive(Clone)]
#[derive(Copy)]
#[derive(Default)]
pub struct DataField(u32, u32);

impl DataField {
    /// Constructs a new `DataField`.
    ///
    /// # Parameters
    /// - `start`: The start position of the data field.
    /// - `end`: The end position of the data field.
    ///
    /// # Returns
    /// - A new `DataField` instance.
    const fn new(
        start: u32,
        end: u32) -> Self {
        Self(start, end)
    }

    /// Gets the start position of the data field.
    ///
    /// # Returns
    /// - The start position as usize.
    const fn start(&self) -> usize {
        self.0 as usize
    }

    /// Gets the end position of the data field.
    ///
    /// # Returns
    /// - The end position as usize.
    const fn end(&self) -> usize {
        self.1 as usize
    }
}

/// `EventFieldRef` is a reference to an `EventField` in an `EventFormat`.
/// It holds the index of the `EventField` in the `EventFormat`'s `fields` vector.
#[derive(Clone)]
#[derive(Copy)]
pub struct EventFieldRef(usize);

impl From<EventFieldRef> for usize {
    /// Allows an `EventFieldRef` to be converted into a `usize`.
    fn from(val: EventFieldRef) -> Self {
        val.0
    }
}

/// `LocationType` is used to classify the type of location of an `EventField`.
/// It describes if the location is static, dynamic, or a static string.
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum LocationType {
    /// Represents a static location that holds binary data.
    Static,
    /// Represents a static location that holds a UTF8 string.
    StaticString,
    /// Represents a dynamic location, with the position being relative to another field.
    DynRelative,
    /// Represents a dynamic location, with the position being an absolute index into the data.
    DynAbsolute,
    /// Represents a static location that holds a length prefixed array.
    StaticLenPrefixArray,
    /// Represents a static location that holds a UTF16 string.
    StaticUTF16String,
    /// Represents a static location that holds a byte array prefixed by a
    /// little-endian `u32` byte count (e.g. .NET `EventSource` `byte[]`
    /// arguments). The field's `size` is always `0`; the returned data
    /// excludes the 4-byte prefix.
    StaticLenPrefix32Array,
}

/// Reads the `u32` length prefix of a `StaticLenPrefix32Array` field at the
/// start of `slice` and returns the total bytes it occupies (prefix + data),
/// or `None` if the prefix or data would run past the end of `slice`.
fn len_prefix32_extent(slice: &[u8]) -> Option<usize> {
    let prefix: [u8; 4] = slice.get(0..4)?.try_into().ok()?;
    let len = usize::try_from(u32::from_le_bytes(prefix)).ok()?;
    let extent = len.checked_add(4)?;

    if extent > slice.len() {
        return None;
    }

    Some(extent)
}

/// Returns the bytes a null-terminated UTF-16 string at the start of `slice`
/// occupies, including its terminator.  Without a terminator the string runs
/// to the end of `slice`, so an odd trailing byte isn't left for the next
/// field.
fn utf16_string_extent(slice: &[u8]) -> usize {
    let (units, _) = slice.as_chunks::<2>();
    units.iter()
        .position(|unit| *unit == [0, 0])
        .map_or(slice.len(), |i| (i + 1) * 2)
}

/// `EventField` represents a field in an event.
/// It holds information about the field name, type, location, offset, and size.
#[derive(Clone, PartialEq)]
pub struct EventField {
    /// The name of the field.
    pub name: String,
    /// The type of the field.
    pub type_name: String,
    /// The location type of the field, which could be static, dynamic, or a static string.
    pub location: LocationType,
    /// The offset of the field in the event data.
    pub offset: usize,
    /// The size of the field in bytes.
    pub size: usize,
}

impl EventField {
    /// Constructs a new `EventField`.
    ///
    /// # Parameters
    /// - `name`: The name of the field.
    /// - `type_name`: The type of the field.
    /// - `location`: The location type of the field.
    /// - `offset`: The offset of the field in the event data.
    /// - `size`: The size of the field data.
    ///
    /// # Returns
    /// - A new `EventField` instance.
    pub fn new(
        name: String,
        type_name: String,
        location: LocationType,
        offset: usize,
        size: usize) -> Self {
        Self {
            name,
            type_name,
            location,
            offset,
            size,
        }
    }
}

/// `EventFormat` represents the format of an event.
/// It holds a collection of `EventField`s which describe the fields within an event.
#[derive(Clone, PartialEq)]
pub struct EventFormat {
    fields: Vec<EventField>,
}

impl Default for EventFormat {
    /// Creates a new `EventFormat` instance with an empty `fields` vector.
    fn default() -> Self {
        EventFormat::new()
    }
}

impl EventFormat {
    /// Creates a new `EventFormat` instance with an empty `fields` vector.
    pub fn new() -> Self {
        Self {
            fields: Vec::new(),
        }
    }

    /// Adds a new `EventField` to the `fields` vector.
    ///
    /// # Parameters
    ///
    /// - `field`: The `EventField` to add.
    pub fn add_field(
        &mut self,
        field: EventField) {
        self.fields.push(field);
    }

    /// Returns a reference to the `fields` vector.
    ///
    /// # Returns
    ///
    /// A slice containing all the `EventField`s.
    pub fn fields(&self) -> &[EventField] {
        &self.fields
    }

    /// Returns a reference to an `EventField` if it exists.
    ///
    /// # Returns
    ///
    /// An `EventField` if a field with the given name exists, None otherwise.
    pub fn get_field(
        &self,
        name: &str) -> Option<&EventField> {
        if let Some(field_ref) = self.get_field_ref(name) {
            Some(self.get_field_unchecked(field_ref))
        } else {
            None
        }
    }

    /// Returns a reference to an `EventField` based on the reference.
    ///
    /// # Returns
    ///
    /// An `EventField` if the field exists, panics otherwise.
    pub fn get_field_unchecked(
        &self,
        field: EventFieldRef) -> &EventField {
        &self.fields[usize::from(field)]
    }

    /// Returns a reference to an `EventField` in the `fields` vector based on its name, if it exists.
    /// This method does not perform any bounds checking.
    ///
    /// # Parameters
    ///
    /// - `name`: The name of the field.
    ///
    /// # Returns
    ///
    /// An `EventFieldRef` if a field with the given name exists, panics otherwise.
    pub fn get_field_ref_unchecked(
        &self,
        name: &str) -> EventFieldRef {
        self.get_field_ref(name).unwrap()
    }

    /// Returns a reference to an `EventField` in the `fields` vector based on its name, if it exists.
    ///
    /// # Parameters
    ///
    /// - `name`: The name of the field.
    ///
    /// # Returns
    ///
    /// An `EventFieldRef` if a field with the given name exists, `None` otherwise.
    pub fn get_field_ref(
        &self,
        name: &str) -> Option<EventFieldRef> {
        for (i, field) in self.fields.iter().enumerate() {
            if field.name == name {
                return Some(EventFieldRef(i));
            }
        }

        None
    }

    fn get_data_with_offset_direct<'a>(
        size: usize,
        loc_type: LocationType,
        offset: usize,
        data: &'a [u8]) -> &'a [u8] {
        match loc_type {
            LocationType::Static => {
                let end = offset + size;

                if end > data.len() {
                    return EMPTY;
                }

                &data[offset .. end]
            },

            LocationType::StaticString => {
                if offset > data.len() {
                    return EMPTY;
                }

                let slice = &data[offset..];
                let mut len = 0usize;
                
                for b in slice {
                    if *b == 0 {
                        break;
                    }

                    len += 1;
                }

                &slice[0..len]
            },

            LocationType::StaticUTF16String => {
                if offset > data.len() {
                    return EMPTY;
                }

                let slice = &data[offset..];
                let chunks = slice.chunks_exact(2);
                let mut len = 0usize;

                for chunk in chunks {
                    if chunk[0] == 0 && chunk[1] == 0 {
                        break;
                    }

                    len += 2;
                }

                &slice[0..len]
            },

            LocationType::StaticLenPrefixArray => {
                if offset > data.len() {
                    return EMPTY;
                }

                let slice = &data[offset..];

                if slice.len() < 2 {
                    /* Not enough data for the u16 length prefix */
                    return EMPTY;
                }

                let len = u16::from_ne_bytes(
                    slice[0..2].try_into().unwrap()) as usize;

                /* When size is 0, default to byte-counted (element_size=1).
                 * This handles counted string fields where the u16 prefix
                 * is a byte count. */
                let element_size = if size == 0 { 1 } else { size };
                let bytes = len * element_size;

                if 2 + bytes > slice.len() {
                    /* Out of bounds */
                    return EMPTY;
                }

                &slice[2..2+bytes]
            },

            LocationType::StaticLenPrefix32Array => {
                if offset > data.len() {
                    return EMPTY;
                }

                let slice = &data[offset..];

                match len_prefix32_extent(slice) {
                    Some(extent) => &slice[4..extent],
                    None => EMPTY,
                }
            },

            LocationType::DynRelative |
            LocationType::DynAbsolute => {
                /* Only produced by Linux ftrace sources (kernel tracepoints
                 * parsed via tracefs and user_events); Windows/ETW never emits
                 * these. The field's static slot holds a 4-byte u32 descriptor:
                 * the high 16 bits are the payload length and the low 16 bits
                 * are the offset to the payload. DynRelative (__rel_loc)
                 * measures that offset from the end of the descriptor;
                 * DynAbsolute (__data_loc) measures it from the start of the
                 * record. See also EventFormat::get_rel_loc. */
                let desc_end = offset + 4;

                /* Not enough bytes to read the 4-byte descriptor */
                if desc_end > data.len() {
                    return EMPTY;
                }

                let desc = u32::from_ne_bytes([
                    data[offset],
                    data[offset + 1],
                    data[offset + 2],
                    data[offset + 3],
                ]);

                let base = match loc_type {
                    LocationType::DynRelative => desc_end,
                    LocationType::DynAbsolute => 0,
                    _ => unreachable!("arm only entered for Dyn* location types"),
                };

                let start = base + (desc & 0xFFFF) as usize;
                let end = start + (desc >> 16) as usize;

                /* Descriptor points past the end of the record */
                if end > data.len() {
                    return EMPTY;
                }

                &data[start..end]
            },
        }
    }

    fn get_field_data_closure<'a>(
        offset: usize,
        size: usize,
        loc_type: LocationType,
        skips: &Vec<FieldSkip>,
        data: &'a [u8]) -> &'a [u8] {
        let mut skip_offset = 0;

        for skip in skips {
            let start = skip_offset+skip.offset;

            if start > data.len() {
                /* Out of bounds */
                return EMPTY;
            }

            match skip.loc_type {
                LocationType::StaticString => {
                    for b in &data[start..] {
                        skip_offset += 1;

                        if *b == 0 {
                            break;
                        }
                    }
                },

                LocationType::StaticUTF16String => {
                    skip_offset += utf16_string_extent(&data[start..]);
                },

                LocationType::StaticLenPrefixArray => {
                    let size = &data[start..];
                    let element_size = skip.size.unwrap_or(0) as usize;

                    if size.len() < 2 {
                        /* Out of bounds */
                        return EMPTY;
                    }

                    let len = u16::from_ne_bytes(
                        size[0..2].try_into().unwrap()) as usize;

                    skip_offset += 2;
                    skip_offset += element_size * len;
                },

                LocationType::StaticLenPrefix32Array => {
                    match len_prefix32_extent(&data[start..]) {
                        Some(extent) => skip_offset += extent,
                        None => return EMPTY,
                    }
                },

                _ => {
                    /* Unexpected */
                    return EMPTY;
                },
            }
        }

        Self::get_data_with_offset_direct(
            size,
            loc_type,
            offset + skip_offset,
            data)
    }

    /// Tries to return a closure capable of filtering the field data
    /// by the operation and value passed in.
    ///
    /// # Arguments
    ///
    /// * `field_name` - The name of the field to get.
    /// * `operation` - The operation of the filter.
    /// Numerical fields (u8/s8, u16/s16/short, u32/s32/int, u64/s64/long) can use ==, !=, >, >=, <, and <=.
    /// String fields (char, wchar, string) can use ==, !=, contains, not_contains, starts_with, and ends_with.
    /// The string operations ==, !=, contains, not_contains, starts_with, and ends_with are case sensitive.
    /// * `value` - The value to use for the operation.
    ///
    /// # Returns
    ///
    /// A `Box<dyn FnMut(&[u8])` closure that takes event data and returns a bool
    /// result for the operation and value if the operation and value are appropriate
    /// for the field. If the operation or value are not, then None is returned. For
    /// example, an operation of ">" requires a numeric value and a field that has a
    /// numeric type.
    pub fn try_get_field_filter_closure(
        &self,
        field_name: &str,
        mut operation: &str,
        value: &str) -> Option<Box<dyn FnMut(&[u8]) -> bool>> {
        if let Some(mut data_closure) = self.try_get_field_data_closure(field_name) {
            if let Some(field) = self.get_field(field_name) {
                /* Swap numeric to string operations for ambigious cases */
                match operation {
                    "==" => {
                        match field.type_name.as_str() {
                            "char" | "unsigned char" | "string" | "wstring" | "wchar" => {
                                operation = "equals";
                            }
                            _ => { },
                        }
                    },

                    "!=" => {
                        match field.type_name.as_str() {
                            "char" | "unsigned char" | "string" | "wstring" | "wchar" => {
                                operation = "not_equals";
                            }
                            _ => { },
                        }
                    },

                    _ => {},
                }

                match operation {
                    /* Numeric */
                    ">" | ">=" | "<" | "<=" | "==" | "!=" => {
                        /* Common closure code */
                        macro_rules! closure {
                            ($type:ty, $value:expr, $operation:tt) => {
                                return Some(Box::new(move |data| {
                                    if let Ok(data) = data_closure(data).try_into() {
                                        <$type>::from_ne_bytes(data) $operation $value
                                    } else {
                                        false
                                    }
                                }));
                            }
                        }

                        /* Common comparison code */
                        macro_rules! compare {
                            ($type:ty) => {
                                /* Ensure value is valid outside of closure */
                                if let Ok(value) = value.parse::<$type>() {
                                    /* Use pre-parsed value within closure for speed */
                                    match operation {
                                        ">" => { closure!($type, value, >); },
                                        ">=" => { closure!($type, value, >=); },
                                        "==" => { closure!($type, value, ==); },
                                        "!=" => { closure!($type, value, !=); },
                                        "<" => { closure!($type, value, <); },
                                        "<=" => { closure!($type, value, <=); },

                                        _ => { return None; },
                                    }
                                } else {
                                    /* Passed in value is not compatible */
                                    return None;
                                }
                            }
                        }

                        /* Handle closures by type */
                        match field.type_name.as_str() {
                            "u8" => { compare!(u8); }
                            "s8" => { compare!(i8); }

                            "u16" | "unsigned short" => { compare!(u16); }
                            "s16" | "short" => { compare!(i16); }

                            "u32" | "unsigned int" => { compare!(u32); }
                            "s32" | "int" => { compare!(i32); }

                            "u64" | "unsigned long" => { compare!(u64); }
                            "s64" | "long" => { compare!(i64); }

                            _ => { },
                        }
                    },

                    /* Strings */
                    "contains" | "not_contains" |
                    "starts_with" | "ends_with" |
                    "equals" | "not_equals" => {
                        let mut bytes = Vec::new();
                        let mut utf16 = false;

                        /* Convert to bytes, no conversion during closure */
                        match field.type_name.as_str() {
                            "char" | "unsigned char" | "string" => {
                                /* Push in bytes directly */
                                for b in value.as_bytes() {
                                    bytes.push(*b);
                                }
                            },

                            "wchar" | "wstring" => {
                                /* Push in UTF16 characters */
                                for c in value.chars() {
                                    let c = c as u16;

                                    bytes.extend_from_slice(&c.to_ne_bytes());
                                }

                                utf16 = true;
                            },

                            /* Unsupported, bail */
                            _ => { return None; },
                        }

                        /* Remove any excess allocated space */
                        bytes.shrink_to_fit();

                        macro_rules! utf16_null_term_str {
                            ($slice:expr) => {
                                /* Trim to first null */
                                for (i, b) in $slice.chunks_exact(2).enumerate() {
                                    if b[0] == 0 && b[1] == 0 {
                                        $slice = &$slice[..i*2];
                                        break;
                                    }
                                }
                            }
                        }

                        macro_rules! utf8_null_term_str {
                            ($slice:expr) => {
                                /* Trim to first null */
                                for (i, b) in $slice.into_iter().enumerate() {
                                    if *b == 0 {
                                        $slice = &$slice[..i];
                                        break;
                                    }
                                }
                            }
                        }

                        /* Closure by operation using bytes */
                        match operation {
                            "contains" => {
                                return Some(Box::new(move |data| {
                                    let compare = bytes.as_slice();
                                    let len = compare.len();

                                    for window in data_closure(data).windows(len) {
                                        if window == compare {
                                            return true;
                                        }
                                    }

                                    false
                                }));
                            },

                            "not_contains" => {
                                return Some(Box::new(move |data| {
                                    let compare = bytes.as_slice();
                                    let len = compare.len();

                                    for window in data_closure(data).windows(len) {
                                        if window == compare {
                                            return false;
                                        }
                                    }

                                    true
                                }));
                            },

                            "starts_with" => {
                                return Some(Box::new(move |data| {
                                    data_closure(data).starts_with(bytes.as_slice())
                                }));
                            },

                            "ends_with" => {
                                if utf16 {
                                    return Some(Box::new(move |data| {
                                        let mut slice = data_closure(data);
                                        utf16_null_term_str!(slice);

                                        slice.ends_with(bytes.as_slice())
                                    }));
                                } else {
                                    return Some(Box::new(move |data| {
                                        let mut slice = data_closure(data);
                                        utf8_null_term_str!(slice);

                                        slice.ends_with(bytes.as_slice())
                                    }));
                                }
                            },

                            "equals" => {
                                if utf16 {
                                    return Some(Box::new(move |data| {
                                        let mut slice = data_closure(data);
                                        utf16_null_term_str!(slice);

                                        bytes.as_slice() == slice
                                    }));
                                } else {
                                    return Some(Box::new(move |data| {
                                        let mut slice = data_closure(data);
                                        utf8_null_term_str!(slice);

                                        bytes.as_slice() == slice
                                    }));
                                }
                            },

                            "not_equals" => {
                                if utf16 {
                                    return Some(Box::new(move |data| {
                                        let mut slice = data_closure(data);
                                        utf16_null_term_str!(slice);

                                        bytes.as_slice() != slice
                                    }));
                                } else {
                                    return Some(Box::new(move |data| {
                                        let mut slice = data_closure(data);
                                        utf8_null_term_str!(slice);

                                        bytes.as_slice() != slice
                                    }));
                                }
                            },

                            /* Unsupported */
                            _ => { },
                        }
                    },

                    /* Others */
                    _ => { },
                }
            }
        }

        None
    }

    /// Returns a closure capable of writing all the field data
    /// dynamically to a string.
    pub fn get_write_closure(&self) -> Box<dyn FnMut(&mut String, &[u8])> {
        struct Context {
            name: String,
            closure: Box<dyn FnMut(&mut String, &[u8])>,
        }

        let mut all = Vec::new();

        for field in self.fields() {
            if let Some(closure) = self.try_get_field_write_closure(&field.name) {
                all.push(Context {
                    name: field.name.clone(),
                    closure,
                });
            }
        }

        Box::new(move |write, data| {
            for context in &mut all {
                let _ = write!(write, "{}=", context.name);
                (context.closure)(write, data);
            }
        })
    }

    /// Tries to return a closure capable of writing the field data
    /// dynamically to a string.
    ///
    /// # Arguments
    ///
    /// * `field_name` - The name of the field to get.
    pub fn try_get_field_write_closure(
        &self,
        field_name: &str) -> Option<Box<dyn FnMut(&mut String, &[u8])>> {
        if let Some(mut data_closure) = self.try_get_field_data_closure(field_name) {
            if let Some(field) = self.get_field(field_name) {
                match field.type_name.as_str() {
                    "u16" | "unsigned short" => {
                        return Some(Box::new(move |write, data| {
                            let field_data = data_closure(data);
                            let chunks = field_data.chunks_exact(2);

                            for chunk in chunks {
                                let _ = write!(
                                    write,
                                    "{} ",
                                    u16::from_ne_bytes(
                                        chunk.try_into().expect("Always 2")));
                            }
                        }));
                    },
                    "s16" | "short" => {
                        return Some(Box::new(move |write, data| {
                            let field_data = data_closure(data);
                            let chunks = field_data.chunks_exact(2);

                            for chunk in chunks {
                                let _ = write!(
                                    write,
                                    "{} ",
                                    i16::from_ne_bytes(
                                        chunk.try_into().expect("Always 2")));
                            }
                        }));
                    },
                    "u32" | "unsigned int" => {
                        return Some(Box::new(move |write, data| {
                            let field_data = data_closure(data);
                            let chunks = field_data.chunks_exact(4);

                            for chunk in chunks {
                                let _ = write!(
                                    write,
                                    "{} ",
                                    u32::from_ne_bytes(
                                        chunk.try_into().expect("Always 4")));
                            }
                        }));
                    },
                    "s32" | "int" => {
                        return Some(Box::new(move |write, data| {
                            let field_data = data_closure(data);
                            let chunks = field_data.chunks_exact(4);

                            for chunk in chunks {
                                let _ = write!(
                                    write,
                                    "{} ",
                                    i32::from_ne_bytes(
                                        chunk.try_into().expect("Always 4")));
                            }
                        }));
                    },
                    "u64" | "unsigned long" => {
                        return Some(Box::new(move |write, data| {
                            let field_data = data_closure(data);
                            let chunks = field_data.chunks_exact(8);

                            for chunk in chunks {
                                let _ = write!(
                                    write,
                                    "{} ",
                                    u64::from_ne_bytes(
                                        chunk.try_into().expect("Always 8")));
                            }
                        }));
                    },
                    "s64" | "long" => {
                        return Some(Box::new(move |write, data| {
                            let field_data = data_closure(data);
                            let chunks = field_data.chunks_exact(8);

                            for chunk in chunks {
                                let _ = write!(
                                    write,
                                    "{} ",
                                    i64::from_ne_bytes(
                                        chunk.try_into().expect("Always 8")));
                            }
                        }));
                    },
                    "float" => {
                        return Some(Box::new(move |write, data| {
                            let field_data = data_closure(data);
                            let chunks = field_data.chunks_exact(4);

                            for chunk in chunks {
                                let _ = write!(
                                    write,
                                    "{} ",
                                    f32::from_ne_bytes(
                                        chunk.try_into().expect("Always 4")));
                            }
                        }));
                    },
                    "double" => {
                        return Some(Box::new(move |write, data| {
                            let field_data = data_closure(data);
                            let chunks = field_data.chunks_exact(8);

                            for chunk in chunks {
                                let _ = write!(
                                    write,
                                    "{} ",
                                    f64::from_ne_bytes(
                                        chunk.try_into().expect("Always 8")));
                            }
                        }));
                    },
                    "char" | "unsigned char" | "string" | "wstring" | "counted_string" | "counted_wstring" => {
                        if field.location == LocationType::StaticUTF16String ||
                            &field.type_name == "wstring" ||
                            &field.type_name == "counted_string" ||
                            &field.type_name == "counted_wstring" {
                            return Some(Box::new(move |write, data| {
                                let field_data = data_closure(data);
                                let chunks = field_data.chunks_exact(2);

                                for chunk in chunks {
                                    let chunk = u16::from_ne_bytes(
                                        chunk.try_into().expect("Always 2"));

                                    if chunk == 0 { break; }

                                    let _ = write!(
                                        write,
                                        "{}",
                                        char::from_u32(chunk as u32).unwrap_or('?'));
                                }

                                let _ = write!(write, " ");
                            }));
                        } else {
                            return Some(Box::new(move |write, data| {
                                let field_data = data_closure(data);

                                for b in field_data {
                                    if *b == 0 { break; }

                                    let _ = write!(
                                        write,
                                        "{}",
                                        *b as char);
                                }

                                let _ = write!(write, " ");
                            }));
                        }
                    },
                    _ => {
                        /* Default Hex Bytes */
                        return Some(Box::new(move |write, data| {
                            let field_data = data_closure(data);

                            for b in field_data {
                                let _ = write!(write, "0x{:02X} ", *b);
                            }
                        }));
                    },
                }
            }
        }

        None
    }

    /// Tries to return the size of an element of a field.
    ///
    /// # Arguments
    ///
    /// * `type_name` - The type of the field to get the size for.
    pub fn try_get_element_size(type_name: &str) -> Option<u16> {
        let mut split = type_name.split_whitespace();
        let mut first = split.next();

        if first.unwrap_or("") == "__dyn_array" {
            first = split.next();
        }

        match first {
            Some(mut type_name) => {
                /* Handle unsigned char, etc. */
                if type_name == "unsigned" {
                    type_name = split.next().unwrap_or("");
                }

                match type_name {
                    // Element size = 1 byte for all string variants.
                    // The u16 length prefix in StaticLenPrefixArray is a
                    // *byte* count (not a code-unit count), so even UTF-16
                    // counted strings use element_size = 1 here.
                    "u8" | "s8" | "char" | "counted_string" | "counted_wstring"
                    | "string" | "wstring"                   => Some(1),
                    "u16" | "s16" | "short"                  => Some(2),
                    "u32" | "s32" | "int"                    => Some(4),
                    "u64" | "s64" | "long"                   => Some(8),
                    _ => { None },
                }
            },
            None => None,
        }
    }

    /// Tries to return a closure capable of getting the field data
    /// dynamically.
    ///
    /// # Arguments
    ///
    /// * `field_name` - The name of the field to get.
    pub fn try_get_field_data_closure(
        &self,
        field_name: &str) -> Option<Box<dyn FnMut(&[u8]) -> &[u8]>> {
        let mut offset = 0;

        let mut skips = Vec::new();

        for field in &self.fields {
            if field.name == field_name {
                let mut size = field.size;
                let location = field.location;

                if size == 0 {
                    if location == LocationType::StaticLenPrefixArray {
                        let element_size = Self::try_get_element_size(
                            &field.type_name);

                        if element_size.is_none() {
                            return None;
                        }

                        size = element_size.unwrap() as usize;
                    }
                }

                if skips.is_empty() {
                    /* Use direct field offset to allow for gaps */
                    offset = field.offset;

                    /* Direct access closure */
                    return Some(Box::new(move |data| -> &[u8] {
                        Self::get_data_with_offset_direct(
                            size,
                            location,
                            offset,
                            data)
                    }));
                } else {
                    /* Complicated access closure */
                    return Some(Box::new(move |data| -> &[u8] {
                        Self::get_field_data_closure(
                            offset,
                            size,
                            location,
                            &skips,
                            data)
                    }));
                }
            }

            /* Check for dynamic data */
            if field.size == 0 {
                match field.location {
                    LocationType::StaticString |
                    LocationType::StaticUTF16String |
                    LocationType::StaticLenPrefix32Array => {
                        /* Known skippable types */
                        skips.push(FieldSkip {
                            loc_type: field.location,
                            size: None,
                            offset,
                        });
                    },

                    LocationType::StaticLenPrefixArray => {
                        let element_size = Self::try_get_element_size(
                            &field.type_name);

                        if element_size.is_none() {
                            /* Cannot determine element size */
                            return None;
                        }

                        skips.push(FieldSkip {
                            loc_type: field.location,
                            size: element_size,
                            offset,
                        });
                    },

                    _ => {
                        /* Cannot read field data via closure */
                        return None;
                    },
                }
            }

            offset += field.size;
        }

        None
    }

    /// Returns an iterator over every field and its bytes for a single event
    /// payload, resolving all field positions in one forward pass.
    ///
    /// This is the efficient way to read many (or all) fields of an event: it
    /// walks the payload once, carrying a running offset, so each
    /// variable-length field (string / counted array) is scanned exactly once.
    /// Reading every field is therefore O(n) in the number of fields plus the
    /// total bytes of the variable-length fields, versus the O(n^2) cost of
    /// resolving each field independently (where every field re-scans the
    /// variable-length prefix before it).
    ///
    /// The slice yielded for each field is identical to what
    /// [`try_get_field_data_closure`](Self::try_get_field_data_closure) would
    /// return for that field: fields in the fixed prefix are read at their
    /// absolute offset (honoring reserved gaps), and once a variable-length
    /// field is reached later fields are read relative to the running offset.
    /// A field whose length cannot be determined (and every field after it)
    /// yields an empty slice.
    ///
    /// The iterator is lazy, so callers needing only the first few fields can
    /// stop early.
    ///
    /// # Arguments
    ///
    /// * `data` - The event payload to read the field data from.
    pub fn fields_with_data<'a>(
        &'a self,
        data: &'a [u8]) -> impl Iterator<Item = (&'a EventField, &'a [u8])> + 'a {
        FieldsWithData {
            fields: &self.fields,
            data,
            index: 0,
            running_offset: 0,
            skip_offset: 0,
            seen_variable: false,
            broken: false,
        }
    }

    /// Retrieves the data associated with a given `EventFieldRef` within the provided data slice
    /// and offset.
    ///
    /// # Parameters
    /// - `field_ref`: A reference to the `EventField` for which to retrieve the data.
    /// - `data`: The data slice from which to retrieve the field data.
    /// - `offset`: The offset to use in addition to a static offset.
    ///
    /// # Returns
    /// - A slice of the provided data that corresponds to the requested `EventFieldRef`.
    pub fn get_data_with_offset<'a>(
            &self,
            field_ref: EventFieldRef,
            data: &'a [u8],
            offset: usize) -> &'a [u8] {
        let index: usize = field_ref.into();

        if index >= self.fields.len() {
            return EMPTY;
        }

        let field = &self.fields[index];
        let offset = field.offset + offset;

        Self::get_data_with_offset_direct(
            field.size,
            field.location,
            offset,
            data)
    }

    /// Retrieves the data associated with a given `EventFieldRef` within the provided data slice.
    ///
    /// # Parameters
    /// - `field_ref`: A reference to the `EventField` for which to retrieve the data.
    /// - `data`: The data slice from which to retrieve the field data.
    ///
    /// # Returns
    /// - A slice of the provided data that corresponds to the requested `EventFieldRef`.
    pub fn get_data<'a>(
            &self,
            field_ref: EventFieldRef,
            data: &'a [u8]) -> &'a [u8] {
        self.get_data_with_offset(field_ref, data, 0)
    }

    /// Retrieves the range of the data within the relative dynamic data field.
    ///
    /// # Parameters
    ///
    /// - `field_ref`: A reference to the `EventField` for which to retrieve the data.
    /// - `data`: The event data from which to retrieve the field value.
    ///
    /// # Returns
    ///
    /// - A `Result` which is:
    ///     - `Ok` variant containing the range of the field if it exists;
    ///     - `Err` variant containing an error if the field does not exist or cannot be read.
    pub fn get_rel_loc(
        &self,
        field_ref: EventFieldRef,
        data: &[u8]) -> Result<std::ops::Range<usize>, anyhow::Error> {
        let index: usize = field_ref.into();

        if index >= self.fields.len() {
            anyhow::bail!("Invalid field ref");
        }

        let field = &self.fields[index];

        if field.size != 4 {
            anyhow::bail!("Field size must be 4");
        }

        let start = field.offset;
        let end = start+4;

        if data.len() < end {
            anyhow::bail!("Not enough data.");
        }

        let rel_loc = u32::from_ne_bytes(data[start..end].try_into()?);

        let mut start = start;
        start += 4;
        start += (rel_loc & 0xFFFF) as usize;

        let length = (rel_loc >> 16) as usize;
        let end = start + length;

        if data.len() < end {
            anyhow::bail!("Not enough data.");
        }

        Ok(start .. end)
    }

    /// Retrieves the value of a specified field from the event data as a 64-bit unsigned integer.
    ///
    /// # Parameters
    ///
    /// - `field_ref`: A reference to the `EventField` for which to retrieve the data.
    /// - `data`: The event data from which to retrieve the field value.
    ///
    /// # Returns
    ///
    /// - A `Result` which is:
    ///     - `Ok` variant containing the value of the field if it exists and can be read as a 64-bit unsigned integer;
    ///     - `Err` variant containing an error if the field does not exist or cannot be read as a 64-bit unsigned integer.
    pub fn get_u64(
        &self,
        field_ref: EventFieldRef,
        data: &[u8]) -> Result<u64, anyhow::Error> {
        let slice = self.get_data(field_ref, data);

        if slice.len() < 8 {
            anyhow::bail!("Not enough data.");
        }

        Ok(u64::from_ne_bytes(slice[0..8].try_into()?))
    }

    /// Tries to retrieve the value of a specified field from the event data as a 64-bit unsigned integer.
    ///
    /// # Parameters
    ///
    /// - `field_ref`: A reference to the `EventField` for which to retrieve the data.
    /// - `data`: The event data from which to retrieve the field value.
    ///
    /// # Returns
    ///
    /// - An `Option` which is:
    ///     - `Some` variant containing the value of the field if it exists and can be read as a 64-bit unsigned integer;
    ///     - `None` if the field does not exist or cannot be read as a 64-bit unsigned integer.
    pub fn try_get_u64(
        &self,
        field_ref: EventFieldRef,
        data: &[u8]) -> Option<u64> {
        let slice = self.get_data(field_ref, data);

        if slice.len() < 8 { return None; }

        match slice[0..8].try_into() {
            Ok(slice) => Some(u64::from_ne_bytes(slice)),
            Err(_) => None,
        }
    }

    /// Retrieves the value of a specified field from the event data as a 32-bit unsigned integer.
    ///
    /// # Parameters
    ///
    /// - `field_ref`: A reference to the `EventField` for which to retrieve the data.
    /// - `data`: The event data from which to retrieve the field value.
    ///
    /// # Returns
    ///
    /// - A `Result` which is:
    ///     - `Ok` variant containing the value of the field if it exists and can be read as a 32-bit unsigned integer;
    ///     - `Err` variant containing an error if the field does not exist or cannot be read as a 32-bit unsigned integer.
    pub fn get_u32(
        &self,
        field_ref: EventFieldRef,
        data: &[u8]) -> Result<u32, anyhow::Error> {
        let slice = self.get_data(field_ref, data);

        if slice.len() < 4 {
            anyhow::bail!("Not enough data.");
        }

        Ok(u32::from_ne_bytes(slice[0..4].try_into()?))
    }

    /// Tries to retrieve the value of a specified field from the event data as a 32-bit unsigned integer.
    ///
    /// # Parameters
    ///
    /// - `field_ref`: A reference to the `EventField` for which to retrieve the data.
    /// - `data`: The event data from which to retrieve the field value.
    ///
    /// # Returns
    ///
    /// - An `Option` which is:
    ///     - `Some` variant containing the value of the field if it exists and can be read as a 32-bit unsigned integer;
    ///     - `None` if the field does not exist or cannot be read as a 32-bit unsigned integer.
    pub fn try_get_u32(
        &self,
        field_ref: EventFieldRef,
        data: &[u8]) -> Option<u32> {
        let slice = self.get_data(field_ref, data);

        if slice.len() < 4 { return None; }

        match slice[0..4].try_into() {
            Ok(slice) => Some(u32::from_ne_bytes(slice)),
            Err(_) => None,
        }
    }

    /// Retrieves the value of a specified field from the event data as a 16-bit unsigned integer.
    ///
    /// # Parameters
    ///
    /// - `field_ref`: A reference to the `EventField` for which to retrieve the data.
    /// - `data`: The event data from which to retrieve the field value.
    ///
    /// # Returns
    ///
    /// - A `Result` which is:
    ///     - `Ok` variant containing the value of the field if it exists and can be read as a 16-bit unsigned integer;
    ///     - `Err` variant containing an error if the field does not exist or cannot be read as a 16-bit unsigned integer.
    pub fn get_u16(
        &self,
        field_ref: EventFieldRef,
        data: &[u8]) -> Result<u16, anyhow::Error> {
        let slice = self.get_data(field_ref, data);

        if slice.len() < 2 {
            anyhow::bail!("Not enough data.");
        }

        Ok(u16::from_ne_bytes(slice[0..2].try_into()?))
    }

    /// Tries to retrieve the value of a specified field from the event data as a 16-bit unsigned integer.
    ///
    /// # Parameters
    ///
    /// - `field_ref`: A reference to the `EventField` for which to retrieve the data.
    /// - `data`: The event data from which to retrieve the field value.
    ///
    /// # Returns
    ///
    /// - An `Option` which is:
    ///     - `Some` variant containing the value of the field if it exists and can be read as a 16-bit unsigned integer;
    ///     - `None` if the field does not exist or cannot be read as a 16-bit unsigned integer.
    pub fn try_get_u16(
        &self,
        field_ref: EventFieldRef,
        data: &[u8]) -> Option<u16> {
        let slice = self.get_data(field_ref, data);

        if slice.len() < 2 { return None; }

        match slice[0..2].try_into() {
            Ok(slice) => Some(u16::from_ne_bytes(slice)),
            Err(_) => None,
        }
    }

    /// Retrieves the value of a specified field from the event data as a 8-bit unsigned integer.
    ///
    /// # Parameters
    ///
    /// - `field_ref`: A reference to the `EventField` for which to retrieve the data.
    /// - `data`: The event data from which to retrieve the field value.
    ///
    /// # Returns
    ///
    /// - A `Result` which is:
    ///     - `Ok` variant containing the value of the field if it exists and can be read as a 8-bit unsigned integer;
    ///     - `Err` variant containing an error if the field does not exist or cannot be read as a 8-bit unsigned integer.
    pub fn get_u8(
        &self,
        field_ref: EventFieldRef,
        data: &[u8]) -> Result<u8, anyhow::Error> {
        let slice = self.get_data(field_ref, data);

        if slice.is_empty() {
            anyhow::bail!("Not enough data.");
        }

        Ok(slice[0])
    }

    /// Tries to retrieve the value of a specified field from the event data as a 8-bit unsigned integer.
    ///
    /// # Parameters
    ///
    /// - `field_ref`: A reference to the `EventField` for which to retrieve the data.
    /// - `data`: The event data from which to retrieve the field value.
    ///
    /// # Returns
    ///
    /// - An `Option` which is:
    ///     - `Some` variant containing the value of the field if it exists and can be read as a 8-bit unsigned integer;
    ///     - `None` if the field does not exist or cannot be read as a 16-bit unsigned integer.
    pub fn try_get_u8(
        &self,
        field_ref: EventFieldRef,
        data: &[u8]) -> Option<u8> {
        let slice = self.get_data(field_ref, data);

        if slice.is_empty() { return None; }

        Some(slice[0])
    }

    /// Retrieves the value of a specified field from the event data as a string.
    ///
    /// # Parameters
    ///
    /// - `field_ref`: A reference to the `EventField` for which to retrieve the data.
    /// - `data`: The event data from which to retrieve the field value.
    ///
    /// # Returns
    ///
    /// - A `Result` which is:
    ///     - `Ok` variant containing the value of the field if it exists and can be read as a string;
    ///     - `Err` variant containing an error if the field does not exist or cannot be read as a string.
    pub fn get_str<'a>(
        &self,
        field_ref: EventFieldRef,
        data: &'a [u8]) -> Result<&'a str, anyhow::Error> {
        let slice = self.get_data(field_ref, data);
        if slice.is_empty() { return Ok(""); }

        Ok(std::str::from_utf8(slice)?)
    }

    /// Tries to retrieve the value of a specified field from the event data as a string.
    ///
    /// # Parameters
    ///
    /// - `field_ref`: A reference to the `EventField` for which to retrieve the data.
    /// - `data`: The event data from which to retrieve the field value.
    ///
    /// # Returns
    ///
    /// - An `Option` which is:
    ///     - `Some` variant containing the value of the field if it exists and can be read as a string;
    ///     - `None` if the field does not exist or cannot be read as a string.
    pub fn try_get_str<'a>(
        &self,
        field_ref: EventFieldRef,
        data: &'a [u8]) -> Option<&'a str> {
        let slice = self.get_data(field_ref, data);

        if slice.is_empty() { return Some(""); }

        match std::str::from_utf8(slice) {
            Ok(str) => Some(str),
            Err(_) => None,
        }
    }
}

const EVENT_FLAG_NO_CALLSTACK:u64 = 1u64 << 0;
const EVENT_FLAG_PROXY:u64 = 1u64 << 1;
const EVENT_FLAG_NO_CPU_MASK:u64 = 1u64 << 2;
const EVENT_FLAG_ID_WILD_CARD:u64 = 1u64 << 3;

struct FieldSkip {
    loc_type: LocationType,
    offset: usize,
    size: Option<u16>,
}

/// Iterator returned by [`EventFormat::fields_with_data`].
///
/// Walks a schema's field list once, carrying a running offset, so each
/// field's bytes are resolved in a single forward pass instead of re-deriving
/// every field's position from scratch.
struct FieldsWithData<'a> {
    fields: &'a [EventField],
    data: &'a [u8],
    index: usize,
    /// Sum of `field.size` for all fields already yielded. Mirrors the `offset`
    /// accumulator in `try_get_field_data_closure` (variable-length fields have
    /// `size == 0`, so they contribute nothing here).
    running_offset: usize,
    /// Sum of the runtime byte lengths consumed by the variable-length fields
    /// already yielded. Mirrors `skip_offset` in `get_field_data_closure`.
    skip_offset: usize,
    /// Whether a variable-length field has been seen yet. Before the first one,
    /// fields are read at their absolute `field.offset` (honoring reserved
    /// gaps); after it, at `running_offset + skip_offset`.
    seen_variable: bool,
    /// Set once a field's length cannot be determined. That field and every
    /// field after it yield an empty slice, matching the closure returning
    /// `None`.
    broken: bool,
}

impl<'a> FieldsWithData<'a> {
    /// Adds the runtime byte length consumed by a variable-length field to
    /// `skip_offset`, mirroring the per-type logic in `get_field_data_closure`.
    fn advance_variable(
        &mut self,
        field: &EventField) {
        let start = self.running_offset + self.skip_offset;

        if start > self.data.len() {
            /* Out of bounds: later fields cannot be located. */
            self.broken = true;
            return;
        }

        match field.location {
            LocationType::StaticString => {
                for b in &self.data[start..] {
                    self.skip_offset += 1;

                    if *b == 0 {
                        break;
                    }
                }
            },

            LocationType::StaticUTF16String => {
                self.skip_offset += utf16_string_extent(&self.data[start..]);
            },

            LocationType::StaticLenPrefixArray => {
                let slice = &self.data[start..];
                let element_size = EventFormat::try_get_element_size(
                    &field.type_name).unwrap_or(0) as usize;

                if slice.len() < 2 {
                    /* Out of bounds */
                    self.broken = true;
                    return;
                }

                let len = u16::from_ne_bytes(
                    slice[0..2].try_into().unwrap()) as usize;

                self.skip_offset += 2;
                self.skip_offset += element_size * len;
            },

            LocationType::StaticLenPrefix32Array => {
                match len_prefix32_extent(&self.data[start..]) {
                    Some(extent) => self.skip_offset += extent,
                    None => self.broken = true,
                }
            },

            _ => { },
        }
    }
}

impl<'a> Iterator for FieldsWithData<'a> {
    type Item = (&'a EventField, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let field = self.fields.get(self.index)?;
        self.index += 1;

        if self.broken {
            return Some((field, EMPTY));
        }

        let location = field.location;

        /* Resolve the effective read size for this field. */
        let mut read_size = field.size;

        if field.size == 0 && location == LocationType::StaticLenPrefixArray {
            match EventFormat::try_get_element_size(&field.type_name) {
                Some(element_size) => read_size = element_size as usize,
                None => {
                    /* Length undeterminable: this and all later fields
                     * are unreadable (closure build returns None). */
                    self.broken = true;
                    return Some((field, EMPTY));
                },
            }
        }

        /* Read position: absolute for the fixed prefix, running once a
         * variable-length field has been seen. */
        let pos = if self.seen_variable {
            self.running_offset + self.skip_offset
        } else {
            field.offset
        };

        let bytes = EventFormat::get_data_with_offset_direct(
            read_size,
            location,
            pos,
            self.data);

        /* Advance accumulators for the next field. */
        if field.size == 0 {
            match location {
                LocationType::StaticString |
                LocationType::StaticUTF16String |
                LocationType::StaticLenPrefixArray |
                LocationType::StaticLenPrefix32Array => {
                    self.advance_variable(field);
                    self.seen_variable = true;
                },

                _ => {
                    /* Unknown-length field (e.g. a size-0 `Static` slot):
                     * later fields cannot be located. */
                    self.broken = true;
                },
            }
        }

        self.running_offset += field.size;

        Some((field, bytes))
    }
}

/// `Event` represents a system event in the context of event collection and profiling.
pub struct Event {
    id: usize,
    proxy_id: usize,
    name: String,
    flags: u64,
    callbacks: Vec<BoxedCallback>,
    format: EventFormat,
    extension: EventExtension,
}

impl Event {
    /// Constructs a new Event.
    ///
    /// # Arguments
    ///
    /// * `id` - The ID of the event.
    /// * `name` - The name of the event.
    pub fn new(
        id: usize,
        name: String) -> Self {
        Self {
            id,
            proxy_id: 0,
            name,
            flags: 0,
            callbacks: Vec::new(),
            format: EventFormat::new(),
            extension: EventExtension::default(),
        }
    }

    /// Tries to return a closure capable of filtering the field data
    /// by the operation and value passed in.
    ///
    /// # Arguments
    ///
    /// * `field_name` - The name of the field to get.
    /// * `operation` - The operation of the filter.
    /// Currently supported operations are =, >, >=, <, <=, ==, contains, starts_with, ends_with.
    /// * `value` - The value to use for the operation.
    pub fn try_get_field_filter_closure(
        &self,
        field_name: &str,
        operation: &str,
        value: &str) -> Option<Box<dyn FnMut(&[u8]) -> bool>> {
        self.format.try_get_field_filter_closure(
            field_name,
            operation,
            value)
    }

    /// Returns a closure capable of writing all the field data
    /// dynamically to a string.
    pub fn get_write_closure(&self) -> Box<dyn FnMut(&mut String, &[u8])> {
        self.format.get_write_closure()
    }

    /// Tries to return a closure capable of writing the field data
    /// dynamically to a string.
    ///
    /// # Arguments
    ///
    /// * `field_name` - The name of the field to get.
    pub fn try_get_field_write_closure(
        &self,
        field_name: &str) -> Option<Box<dyn FnMut(&mut String, &[u8])>> {
        self.format.try_get_field_write_closure(field_name)
    }

    /// Tries to return a closure capable of getting the field data
    /// dynamically.
    ///
    /// # Arguments
    ///
    /// * `field_name` - The name of the field to get.
    pub fn try_get_field_data_closure(
        &self,
        field_name: &str) -> Option<Box<dyn FnMut(&[u8]) -> &[u8]>> {
        self.format.try_get_field_data_closure(field_name)
    }

    /// Returns the ID of the event.
    pub fn id(&self) -> usize {
        self.id
    }

    /// Returns the name of the event.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Sets the no_callstack flag for the event. Use this when events are expected
    /// to have high volumes and callstacks should not be collected for performance
    /// reasons.
    pub fn set_no_callstack_flag(&mut self) {
        self.flags |= EVENT_FLAG_NO_CALLSTACK;
    }

    /// Checks if the no_callstack flag is set for the event.
    pub fn has_no_callstack_flag(&self) -> bool {
        self.flags & EVENT_FLAG_NO_CALLSTACK != 0
    }

    /// Sets the id wild card flag for the event. Use this when the event should run
    /// for any ID within it's scope. Scope is OS dependent.
    pub fn set_id_wild_card_flag(&mut self) {
        self.flags |= EVENT_FLAG_ID_WILD_CARD;
    }

    /// Checks if the id wild card flag is set for the event.
    pub fn has_id_wild_card_flag(&self) -> bool {
        self.flags & EVENT_FLAG_ID_WILD_CARD != 0
    }

    /// Sets the no_cpu_mask flag for the event. Use this when events are expected
    /// to always come through regardless of CPU that sent it.
    pub fn set_no_cpu_mask_flag(&mut self) {
        self.flags |= EVENT_FLAG_NO_CPU_MASK;
    }

    /// Checks if the no_cpu_mask flag is set for the event.
    pub fn has_no_cpu_mask_flag(&self) -> bool {
        self.flags & EVENT_FLAG_NO_CPU_MASK != 0
    }

    /// Sets the proxy ID and flag for the event. Use this when events are used for proxy
    /// scenarios. The underlying session will not actually enable / add these events.
    pub fn set_proxy_id(
        &mut self,
        id: usize) {
        self.flags |= EVENT_FLAG_PROXY;
        self.proxy_id = id;
    }

    /// Checks if the proxy flag is set for the event. If so, returns the set proxy ID.
    pub fn get_proxy_id(&self) -> Option<usize> {
        match self.flags & EVENT_FLAG_PROXY != 0 {
            true => { Some(self.proxy_id) },
            false => { None },
        }
    }

    /// Returns a mutable reference to the event format.
    pub fn format_mut(&mut self) -> &mut EventFormat {
        &mut self.format
    }

    /// Returns a reference to the event format.
    pub fn format(&self) -> &EventFormat {
        &self.format
    }

    /// Returns a reference to the event OS extension.
    pub fn extension(&self) -> &EventExtension {
        &self.extension
    }

    /// Returns a mutable reference to the event OS extension.
    pub fn extension_mut(&mut self) -> &mut EventExtension {
        &mut self.extension
    }

    /// Adds a callback function to the event that runs each time the event is processed.
    ///
    /// # Arguments
    ///
    /// * `callback` - A callback function that returns a Result.
    pub fn add_callback(
        &mut self,
        callback: impl FnMut(&EventData) -> anyhow::Result<()> + 'static) {
        self.callbacks.push(Box::new(callback));
    }

    /// Processes the event by running all callbacks with the supplied data.
    ///
    /// # Arguments
    ///
    /// * `full_data` - The full data related to the event.
    /// * `event_data` - The event-related data.
    /// * `errors` - A vector to store any errors that occur during the process.
    pub fn process(
        &mut self,
        full_data: &[u8],
        event_data: &[u8],
        errors: &mut Vec<anyhow::Error>) {
        let data = EventData::new(
            full_data,
            event_data,
            &self.format);

        for callback in &mut self.callbacks {
            if let Err(e) = (callback)(&data) {
                errors.push(e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sharing::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn create_abc() -> Event {
        let mut e = Event::new(1, "test".into());
        let format = e.format_mut();

        format.add_field(
            EventField::new(
                "1".into(), "unsigned char".into(),
                LocationType::Static, 0, 1));
        format.add_field(
            EventField::new(
                "2".into(), "unsigned char".into(),
                LocationType::Static, 1, 1));
        format.add_field(
            EventField::new(
                "3".into(), "unsigned char".into(),
                LocationType::Static, 2, 1));

        e
    }

    fn setup_abc(e: &mut Event, count: Arc<AtomicUsize>) {
        let format = e.format();

        let first = format.get_field_ref("1").unwrap();
        let second = format.get_field_ref("2").unwrap();
        let third = format.get_field_ref("3").unwrap();

        e.add_callback(move |data| {
            let format = data.format();
            let event_data = data.event_data();

            let a = format.get_data(first, event_data);
            let b = format.get_data(second, event_data);
            let c = format.get_data(third, event_data);

            assert!(a[0] == 1u8);
            assert!(b[0] == 2u8);
            assert!(c[0] == 3u8);

            count.fetch_add(1, Ordering::Relaxed);

            Ok(())
        });
    }

    #[test]
    fn it_works() {
        let count = Arc::new(AtomicUsize::new(0));
        let mut e = create_abc();
        setup_abc(&mut e, Arc::clone(&count));

        let mut data: Vec<u8> = Vec::new();
        data.push(1u8);
        data.push(2u8);
        data.push(3u8);

        let mut errors: Vec<anyhow::Error> = Vec::new();

        let slice = data.as_slice();

        assert_eq!(count.load(Ordering::Relaxed), 0);
        e.process(slice, slice, &mut errors);
        assert_eq!(count.load(Ordering::Relaxed), 1);
        assert!(errors.is_empty());
        e.process(slice, slice, &mut errors);
        assert_eq!(count.load(Ordering::Relaxed), 2);
        assert!(errors.is_empty());
    }

    #[test]
    fn flags() {
        let mut e = Event::new(0, "Flags".to_owned());

        /* No Callstacks */
        assert!(!e.has_no_callstack_flag());
        e.set_no_callstack_flag();
        assert!(e.has_no_callstack_flag());
    }

    #[test]
    fn error_reporting() {
        let mut e = create_abc();
        e.add_callback(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::Other,
                "Oops").into())
        });

        let mut data: Vec<u8> = Vec::new();
        data.push(1u8);
        data.push(2u8);
        data.push(3u8);

        let mut errors: Vec<anyhow::Error> = Vec::new();

        let slice = data.as_slice();
        e.process(slice, slice, &mut errors);
        assert_eq!(1, errors.len());
        e.process(slice, slice, &mut errors);
        assert_eq!(2, errors.len());
        e.process(slice, slice, &mut errors);
        assert_eq!(3, errors.len());
    }

    #[test]
    fn data_refs() {
        let field = DataFieldRef::new();
        let field2 = field.clone();
        let field3 = field2.clone();

        field.update(0, 1);

        let test = field.get();
        assert_eq!(0, test.start());
        assert_eq!(1, test.end());

        let test = field2.get();
        assert_eq!(0, test.start());
        assert_eq!(1, test.end());

        let test = field3.get();
        assert_eq!(0, test.start());
        assert_eq!(1, test.end());
    }

    #[test]
    fn shared_data() {
        /* Writable view */
        let owner: Writable<u64> = Writable::new(0u64);

        owner.write(|value| { *value = 321; });
        owner.read(|value| { assert_eq!(321, *value); });

        /* Simple set/value for Copy traits */
        owner.set(123);
        assert_eq!(123, owner.value());

        /* Read view */
        let reader: ReadOnly<u64> = owner.read_only();
        let mut copy: u64 = 0;

        reader.read(|value| { assert_eq!(123, *value); });

        /* Ensure read closure capture */
        reader.read(|value| { copy = *value; });

        /* Compare outside closure to ensure capture */
        assert_eq!(123, copy);

        /* Ensure simple read works */
        assert_eq!(123, reader.value());
    }

    #[test]
    fn field_filter_closure_value_types() {
        let mut e = Event::new(1, "test".into());
        let format = e.format_mut();

        format.add_field(
            EventField::new(
                "u16".into(), "u16".into(),
                LocationType::Static, 0, 2));

        format.add_field(
            EventField::new(
                "wchar".into(), "wchar".into(),
                LocationType::Static, 0, 4));

        /* Strings */
        assert!(format.try_get_field_filter_closure(
            "wchar",
            ">",
            "A").is_none());

        assert!(format.try_get_field_filter_closure(
            "wchar",
            "<",
            "A").is_none());

        assert!(format.try_get_field_filter_closure(
            "wchar",
            "<=",
            "A").is_none());

        assert!(format.try_get_field_filter_closure(
            "wchar",
            ">=",
            "A").is_none());

        /* Numerics */
        assert!(format.try_get_field_filter_closure(
            "u16",
            ">",
            "A").is_none());

        assert!(format.try_get_field_filter_closure(
            "u16",
            "<",
            "A").is_none());

        assert!(format.try_get_field_filter_closure(
            "u16",
            ">=",
            "A").is_none());

        assert!(format.try_get_field_filter_closure(
            "u16",
            "<=",
            "A").is_none());

        assert!(format.try_get_field_filter_closure(
            "u16",
            "==",
            "A").is_none());
    }

    #[test]
    fn field_filter_closure_numeric() {
        let mut e = Event::new(1, "test".into());
        let format = e.format_mut();
        let mut data = Vec::new();

        format.add_field(
            EventField::new(
                "u8".into(), "u8".into(),
                LocationType::Static, data.len(), 1));
        data.push(1u8);

        format.add_field(
            EventField::new(
                "s8".into(), "s8".into(),
                LocationType::Static, data.len(), 1));
        data.push(-2i8 as u8);

        format.add_field(
            EventField::new(
                "u16".into(), "u16".into(),
                LocationType::Static, data.len(), 2));
        data.extend_from_slice(&3u16.to_ne_bytes());

        format.add_field(
            EventField::new(
                "unsigned short".into(), "unsigned short".into(),
                LocationType::Static, data.len(), 2));
        data.extend_from_slice(&3u16.to_ne_bytes());

        format.add_field(
            EventField::new(
                "s16".into(), "s16".into(),
                LocationType::Static, data.len(), 2));
        data.extend_from_slice(&(-4i16).to_ne_bytes());

        format.add_field(
            EventField::new(
                "short".into(), "short".into(),
                LocationType::Static, data.len(), 2));
        data.extend_from_slice(&(-4i16).to_ne_bytes());

        format.add_field(
            EventField::new(
                "u32".into(), "u32".into(),
                LocationType::Static, data.len(), 4));
        data.extend_from_slice(&5u32.to_ne_bytes());

        format.add_field(
            EventField::new(
                "unsigned int".into(), "unsigned int".into(),
                LocationType::Static, data.len(), 4));
        data.extend_from_slice(&5u32.to_ne_bytes());

        format.add_field(
            EventField::new(
                "s32".into(), "s32".into(),
                LocationType::Static, data.len(), 4));
        data.extend_from_slice(&(-6i32).to_ne_bytes());

        format.add_field(
            EventField::new(
                "int".into(), "int".into(),
                LocationType::Static, data.len(), 4));
        data.extend_from_slice(&(-6i32).to_ne_bytes());

        format.add_field(
            EventField::new(
                "u64".into(), "u64".into(),
                LocationType::Static, data.len(), 8));
        data.extend_from_slice(&7u64.to_ne_bytes());

        format.add_field(
            EventField::new(
                "unsigned long".into(), "unsigned long".into(),
                LocationType::Static, data.len(), 8));
        data.extend_from_slice(&7u64.to_ne_bytes());

        format.add_field(
            EventField::new(
                "s64".into(), "s64".into(),
                LocationType::Static, data.len(), 8));
        data.extend_from_slice(&(-8i64).to_ne_bytes());

        format.add_field(
            EventField::new(
                "long".into(), "long".into(),
                LocationType::Static, data.len(), 8));
        data.extend_from_slice(&(-8i64).to_ne_bytes());

        macro_rules! test {
            ($type:expr, $value:expr) => {
                let value = &$value.to_string();
                let minus_one = &($value - 1).to_string();
                let plus_one = &($value + 1).to_string();

                /* Correct cases */
                let mut closure = format.try_get_field_filter_closure(
                    $type,
                    "==",
                    value).unwrap();

                assert!(closure(&data));

                let mut closure = format.try_get_field_filter_closure(
                    $type,
                    ">=",
                    value).unwrap();

                assert!(closure(&data));

                let mut closure = format.try_get_field_filter_closure(
                    $type,
                    "<=",
                    value).unwrap();

                assert!(closure(&data));

                let mut closure = format.try_get_field_filter_closure(
                    $type,
                    "<",
                    plus_one).unwrap();

                assert!(closure(&data));

                let mut closure = format.try_get_field_filter_closure(
                    $type,
                    ">",
                    minus_one).unwrap();

                assert!(closure(&data));

                let mut closure = format.try_get_field_filter_closure(
                    $type,
                    "!=",
                    minus_one).unwrap();

                assert!(closure(&data));

                /* Incorrect cases */
                let mut closure = format.try_get_field_filter_closure(
                    $type,
                    "==",
                    plus_one).unwrap();

                assert!(!closure(&data));

                let mut closure = format.try_get_field_filter_closure(
                    $type,
                    ">=",
                    plus_one).unwrap();

                assert!(!closure(&data));

                let mut closure = format.try_get_field_filter_closure(
                    $type,
                    "<=",
                    minus_one).unwrap();

                assert!(!closure(&data));

                let mut closure = format.try_get_field_filter_closure(
                    $type,
                    "<",
                    value).unwrap();

                assert!(!closure(&data));

                let mut closure = format.try_get_field_filter_closure(
                    $type,
                    ">",
                    value).unwrap();

                assert!(!closure(&data));

                let mut closure = format.try_get_field_filter_closure(
                    $type,
                    "!=",
                    value).unwrap();

                assert!(!closure(&data));
            }
        }

        /* 1-byte */
        test!("u8", 1u8);
        test!("s8", -2i8);

        /* 2-bytes */
        test!("u16", 3u16);
        test!("unsigned short", 3u16);
        test!("s16", -4i16);
        test!("short", -4i16);

        /* 4-bytes */
        test!("u32", 5u32);
        test!("unsigned int", 5u32);
        test!("s32", -6i32);
        test!("int", -6i32);

        /* 8-bytes */
        test!("u64", 7u64);
        test!("unsigned long", 7u64);
        test!("s64", -8i64);
        test!("long", -8i64);
    }

    #[test]
    fn field_filter_closure_utf16_string() {
        let mut e = Event::new(1, "test".into());
        let format = e.format_mut();
        let mut data = Vec::new();

        format.add_field(
            EventField::new(
                "alphabet".into(), "wchar".into(),
                LocationType::Static, 0, 54));

        data.extend_from_slice(b"A\0B\0C\0D\0E\0F\0G\0H\0I\0J\0K\0L\0M\0N\0O\0P\0Q\0R\0S\0T\0U\0V\0W\0X\0Y\0Z\0\0\0");

        /* Contains */
        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "contains",
            "MNOP").unwrap();

        assert!(closure(&data));

        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "contains",
            "TEST").unwrap();

        assert!(!closure(&data));

        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "contains",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ").unwrap();

        assert!(closure(&data));

        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "not_contains",
            "a").unwrap();

        assert!(closure(&data));

        /* == */
        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "==",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ").unwrap();

        assert!(closure(&data));

        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "!=",
            "ABCDEFGHIJKLMNOPQRSTUVWXY").unwrap();

        assert!(closure(&data));

        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "==",
            "ABCDEFGHIJKLMNOPQRSTUVWXY").unwrap();

        assert!(!closure(&data));

        /* starts_with */
        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "starts_with",
            "ABC").unwrap();

        assert!(closure(&data));

        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "starts_with",
            "BCD").unwrap();

        assert!(!closure(&data));

        /* ends_with */
        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "ends_with",
            "XYZ").unwrap();

        assert!(closure(&data));

        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "ends_with",
            "WXY").unwrap();

        assert!(!closure(&data));

        /* Invalid operations */
        assert!(format.try_get_field_filter_closure(
            "alphabet",
            ">",
            "0").is_none());

        assert!(format.try_get_field_filter_closure(
            "alphabet",
            ">=",
            "0").is_none());

        assert!(format.try_get_field_filter_closure(
            "alphabet",
            "<",
            "0").is_none());

        assert!(format.try_get_field_filter_closure(
            "alphabet",
            "<=",
            "0").is_none());
    }

    #[test]
    fn field_filter_closure_utf8_string() {
        let mut e = Event::new(1, "test".into());
        let format = e.format_mut();
        let mut data = Vec::new();

        format.add_field(
            EventField::new(
                "alphabet".into(), "char".into(),
                LocationType::Static, 0, 27));

        data.extend_from_slice(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ\0");

        /* Contains */
        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "contains",
            "MNOP").unwrap();

        assert!(closure(&data));

        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "contains",
            "TEST").unwrap();

        assert!(!closure(&data));

        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "contains",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ").unwrap();

        assert!(closure(&data));

        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "not_contains",
            "a").unwrap();

        assert!(closure(&data));

        /* == */
        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "==",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ").unwrap();

        assert!(closure(&data));

        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "==",
            "ABCDEFGHIJKLMNOPQRSTUVWXY").unwrap();

        assert!(!closure(&data));

        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "!=",
            "ABCDEFGHIJKLMNOPQRSTUVWXY").unwrap();

        assert!(closure(&data));

        /* starts_with */
        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "starts_with",
            "ABC").unwrap();

        assert!(closure(&data));

        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "starts_with",
            "BCD").unwrap();

        assert!(!closure(&data));

        /* ends_with */
        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "ends_with",
            "XYZ").unwrap();

        assert!(closure(&data));

        let mut closure = format.try_get_field_filter_closure(
            "alphabet",
            "ends_with",
            "WXY").unwrap();

        assert!(!closure(&data));

        /* Invalid operations */
        assert!(format.try_get_field_filter_closure(
            "alphabet",
            ">",
            "0").is_none());

        assert!(format.try_get_field_filter_closure(
            "alphabet",
            ">=",
            "0").is_none());

        assert!(format.try_get_field_filter_closure(
            "alphabet",
            "<",
            "0").is_none());

        assert!(format.try_get_field_filter_closure(
            "alphabet",
            "<=",
            "0").is_none());
    }

    #[test]
    fn field_write_closure() {
        /* Static */
        let mut e = Event::new(1, "test".into());
        let format = e.format_mut();
        let mut offset = 0;
        let mut data = Vec::new();

        format.add_field(
            EventField::new(
                "unsigned char".into(), "unsigned char".into(),
                LocationType::Static, offset, 1));
        offset += 1;
        data.push('a' as u8);

        format.add_field(
            EventField::new(
                "char".into(), "char".into(),
                LocationType::Static, offset, 1));
        offset += 1;
        data.push('b' as u8);

        format.add_field(
            EventField::new(
                "u32".into(), "u32".into(),
                LocationType::Static, offset, 4));
        offset += 4;
        data.extend_from_slice(&1u32.to_ne_bytes());

        format.add_field(
            EventField::new(
                "s32".into(), "s32".into(),
                LocationType::Static, offset, 4));
        offset += 4;
        data.extend_from_slice(&(-2i32).to_ne_bytes());

        format.add_field(
            EventField::new(
                "u64".into(), "u64".into(),
                LocationType::Static, offset, 8));
        offset += 8;
        data.extend_from_slice(&3u64.to_ne_bytes());

        format.add_field(
            EventField::new(
                "s64".into(), "s64".into(),
                LocationType::Static, offset, 8));
        offset += 8;
        data.extend_from_slice(&(-4i64).to_ne_bytes());

        format.add_field(
            EventField::new(
                "string".into(), "char".into(),
                LocationType::Static, offset, 8));
        data.extend_from_slice("TestTest".as_bytes());

        let mut closure = e.try_get_field_write_closure("unsigned char").unwrap();
        let mut string = String::new();
        closure(&mut string, &data);
        assert_eq!("a ", string);

        let mut closure = e.try_get_field_write_closure("char").unwrap();
        let mut string = String::new();
        closure(&mut string, &data);
        assert_eq!("b ", string);

        let mut closure = e.try_get_field_write_closure("u32").unwrap();
        let mut string = String::new();
        closure(&mut string, &data);
        assert_eq!("1 ", string);

        let mut closure = e.try_get_field_write_closure("s32").unwrap();
        let mut string = String::new();
        closure(&mut string, &data);
        assert_eq!("-2 ", string);

        let mut closure = e.try_get_field_write_closure("u64").unwrap();
        let mut string = String::new();
        closure(&mut string, &data);
        assert_eq!("3 ", string);

        let mut closure = e.try_get_field_write_closure("s64").unwrap();
        let mut string = String::new();
        closure(&mut string, &data);
        assert_eq!("-4 ", string);

        let mut closure = e.try_get_field_write_closure("string").unwrap();
        let mut string = String::new();
        closure(&mut string, &data);
        assert_eq!("TestTest ", string);
    }

    #[test]
    fn field_data_closure() {
        /* Static */
        let mut e = Event::new(1, "test".into());
        let format = e.format_mut();

        format.add_field(
            EventField::new(
                "1".into(), "unsigned char".into(),
                LocationType::Static, 0, 1));
        format.add_field(
            EventField::new(
                "2".into(), "u32".into(),
                LocationType::Static, 1, 4));
        format.add_field(
            EventField::new(
                "3".into(), "u64".into(),
                LocationType::Static, 5, 8));

        let mut data = Vec::new();

        data.push(b'1');
        data.extend_from_slice(&2u32.to_ne_bytes());
        data.extend_from_slice(&3u64.to_ne_bytes());

        let first = e.try_get_field_data_closure("1");
        assert!(first.is_some());
        assert_eq!(&data[0..1], first.unwrap()(&data));

        let second = e.try_get_field_data_closure("2");
        assert!(second.is_some());
        assert_eq!(&data[1..5], second.unwrap()(&data));

        let third = e.try_get_field_data_closure("3");
        assert!(third.is_some());
        assert_eq!(&data[5..13], third.unwrap()(&data));

        /* Dynamic */
        let mut e = Event::new(1, "test".into());
        let format = e.format_mut();

        format.add_field(
            EventField::new(
                "1".into(), "string".into(),
                LocationType::StaticString, 0, 0));
        format.add_field(
            EventField::new(
                "2".into(), "wide_string".into(),
                LocationType::StaticUTF16String, 0, 0));
        format.add_field(
            EventField::new(
                "3".into(), "u64".into(),
                LocationType::Static, 0, 8));

        let mut data = Vec::new();

        data.extend_from_slice(b"test\0");
        data.extend_from_slice(b"t\0e\0s\0t\0\0\0");
        data.extend_from_slice(&123456789u64.to_ne_bytes());

        let first = e.try_get_field_data_closure("1");
        assert!(first.is_some());
        assert_eq!(&data[0..4], first.unwrap()(&data));

        let second = e.try_get_field_data_closure("2");
        assert!(second.is_some());
        assert_eq!(&data[5..13], second.unwrap()(&data));

        let third = e.try_get_field_data_closure("3");
        assert!(third.is_some());
        assert_eq!(&data[15..23], third.unwrap()(&data));

        /* Mixed Middle */
        let mut e = Event::new(1, "test".into());
        let format = e.format_mut();

        format.add_field(
            EventField::new(
                "1".into(), "string".into(),
                LocationType::StaticString, 0, 0));
        format.add_field(
            EventField::new(
                "2".into(), "u64".into(),
                LocationType::Static, 0, 8));
        format.add_field(
            EventField::new(
                "3".into(), "wide_string".into(),
                LocationType::StaticUTF16String, 0, 0));

        let mut data = Vec::new();

        data.extend_from_slice(b"test\0");
        data.extend_from_slice(&123456789u64.to_ne_bytes());
        data.extend_from_slice(b"t\0e\0s\0t\0\0\0");

        let first = e.try_get_field_data_closure("1");
        assert!(first.is_some());
        assert_eq!(&data[0..4], first.unwrap()(&data));

        let second = e.try_get_field_data_closure("2");
        assert!(second.is_some());
        assert_eq!(&data[5..13], second.unwrap()(&data));

        let third = e.try_get_field_data_closure("3");
        assert!(third.is_some());
        assert_eq!(&data[13..21], third.unwrap()(&data));

        /* Mixed Start */
        let mut e = Event::new(1, "test".into());
        let format = e.format_mut();

        format.add_field(
            EventField::new(
                "1".into(), "u64".into(),
                LocationType::Static, 0, 8));
        format.add_field(
            EventField::new(
                "2".into(), "string".into(),
                LocationType::StaticString, 8, 0));
        format.add_field(
            EventField::new(
                "3".into(), "wide_string".into(),
                LocationType::StaticUTF16String, 8, 0));

        let mut data = Vec::new();

        data.extend_from_slice(&123456789u64.to_ne_bytes());
        data.extend_from_slice(b"test\0");
        data.extend_from_slice(b"t\0e\0s\0t\0\0\0");

        let first = e.try_get_field_data_closure("1");
        assert!(first.is_some());
        assert_eq!(&data[0..8], first.unwrap()(&data));

        let second = e.try_get_field_data_closure("2");
        assert!(second.is_some());
        assert_eq!(&data[8..12], second.unwrap()(&data));

        let third = e.try_get_field_data_closure("3");
        assert!(third.is_some());
        assert_eq!(&data[13..21], third.unwrap()(&data));
    }

    #[test]
    fn fields_with_data_matches_closures() {
        /* Asserts that fields_with_data yields, for every field, the exact
         * same bytes as building and calling try_get_field_data_closure for
         * that field individually (the per-field path it replaces). */
        fn assert_parity(
            format: &EventFormat,
            data: &[u8]) {
            let via_iter: Vec<(String, Vec<u8>)> = format
                .fields_with_data(data)
                .map(|(field, bytes)| (field.name.clone(), bytes.to_vec()))
                .collect();

            /* One item per field, in order. */
            assert_eq!(via_iter.len(), format.fields().len());

            for (index, field) in format.fields().iter().enumerate() {
                let (name, iter_bytes) = &via_iter[index];
                assert_eq!(name, &field.name);

                /* A field with no closure (None) has no bytes; the iterator
                 * yields an empty slice for it. */
                let closure_bytes = format
                    .try_get_field_data_closure(&field.name)
                    .map(|mut closure| closure(data).to_vec())
                    .unwrap_or_default();

                assert_eq!(
                    &closure_bytes, iter_bytes,
                    "field '{}' mismatch", field.name);
            }
        }

        /* All fixed. */
        let mut format = EventFormat::new();
        format.add_field(EventField::new(
            "a".into(), "unsigned char".into(),
            LocationType::Static, 0, 1));
        format.add_field(EventField::new(
            "b".into(), "u32".into(),
            LocationType::Static, 1, 4));
        format.add_field(EventField::new(
            "c".into(), "u64".into(),
            LocationType::Static, 5, 8));
        let mut data = Vec::new();
        data.push(b'x');
        data.extend_from_slice(&7u32.to_ne_bytes());
        data.extend_from_slice(&9u64.to_ne_bytes());
        assert_parity(&format, &data);

        /* Fixed prefix with a reserved gap (offsets are not contiguous). */
        let mut format = EventFormat::new();
        format.add_field(EventField::new(
            "a".into(), "u32".into(),
            LocationType::Static, 0, 4));
        /* 4-byte reserved gap at [4..8] with no field. */
        format.add_field(EventField::new(
            "b".into(), "u32".into(),
            LocationType::Static, 8, 4));
        let mut data = Vec::new();
        data.extend_from_slice(&11u32.to_ne_bytes());
        data.extend_from_slice(&0u32.to_ne_bytes());
        data.extend_from_slice(&22u32.to_ne_bytes());
        assert_parity(&format, &data);

        /* Leading strings then a fixed field (variable prefix). */
        let mut format = EventFormat::new();
        format.add_field(EventField::new(
            "s".into(), "string".into(),
            LocationType::StaticString, 0, 0));
        format.add_field(EventField::new(
            "w".into(), "wide_string".into(),
            LocationType::StaticUTF16String, 0, 0));
        format.add_field(EventField::new(
            "n".into(), "u64".into(),
            LocationType::Static, 0, 8));
        let mut data = Vec::new();
        data.extend_from_slice(b"hello\0");
        data.extend_from_slice(b"h\0i\0\0\0");
        data.extend_from_slice(&123u64.to_ne_bytes());
        assert_parity(&format, &data);

        /* Variable field in the middle. */
        let mut format = EventFormat::new();
        format.add_field(EventField::new(
            "s".into(), "string".into(),
            LocationType::StaticString, 0, 0));
        format.add_field(EventField::new(
            "n".into(), "u64".into(),
            LocationType::Static, 0, 8));
        format.add_field(EventField::new(
            "w".into(), "wide_string".into(),
            LocationType::StaticUTF16String, 0, 0));
        let mut data = Vec::new();
        data.extend_from_slice(b"mid\0");
        data.extend_from_slice(&456u64.to_ne_bytes());
        data.extend_from_slice(b"o\0k\0\0\0");
        assert_parity(&format, &data);

        /* Counted (length-prefixed) array followed by a fixed field. */
        let mut format = EventFormat::new();
        format.add_field(EventField::new(
            "arr".into(), "counted_string".into(),
            LocationType::StaticLenPrefixArray, 0, 0));
        format.add_field(EventField::new(
            "tail".into(), "u64".into(),
            LocationType::Static, 0, 8));
        let mut data = Vec::new();
        data.extend_from_slice(&3u16.to_ne_bytes());
        data.extend_from_slice(b"abc");
        data.extend_from_slice(&789u64.to_ne_bytes());
        assert_parity(&format, &data);

        /* Unreadable size-0 field: it and every field after yield no bytes. */
        let mut format = EventFormat::new();
        format.add_field(EventField::new(
            "head".into(), "u32".into(),
            LocationType::Static, 0, 4));
        format.add_field(EventField::new(
            "obj".into(), "object".into(),
            LocationType::Static, 4, 0));
        format.add_field(EventField::new(
            "after".into(), "u32".into(),
            LocationType::Static, 4, 4));
        let mut data = Vec::new();
        data.extend_from_slice(&1u32.to_ne_bytes());
        data.extend_from_slice(&2u32.to_ne_bytes());
        assert_parity(&format, &data);
    }

    #[test]
    fn get_rel_loc() {
        let mut e = Event::new(1, "test".into());
        let format = e.format_mut();

        format.add_field(
            EventField::new(
                "data".into(), "__rel_loc u8[]".into(),
                LocationType::DynRelative, 0, 4));

        let rel_data = format.get_field_ref_unchecked("data");

        /* 0 offset case */
        let mut data = Vec::new();

        let rel_loc = 4u32 << 16 | 0u32;
        let actual = 123456789u32;

        data.extend_from_slice(&rel_loc.to_ne_bytes());
        data.extend_from_slice(&actual.to_ne_bytes());

        let range = format.get_rel_loc(rel_data, &data).unwrap();
        assert_eq!(data[4..8], data[range]);

        /* Non-0 offset case */
        let mut data = Vec::new();

        let rel_loc = 4u32 << 16 | 4u32;
        let pad = 987654321u32;
        let actual = 123456789u32;

        data.extend_from_slice(&rel_loc.to_ne_bytes());
        data.extend_from_slice(&pad.to_ne_bytes());
        data.extend_from_slice(&actual.to_ne_bytes());

        let range = format.get_rel_loc(rel_data, &data).unwrap();
        assert_eq!(data[8..12], data[range]);
    }

    #[test]
    fn unterminated_utf16_string_leaves_nothing_after_it() {
        // The odd trailing byte isn't exposed as the next field.
        let mut format = EventFormat::new();
        format.add_field(EventField::new(
            "w".into(), "wstring".into(), LocationType::StaticUTF16String, 0, 0));
        format.add_field(EventField::new(
            "b".into(), "u8".into(), LocationType::Static, 0, 1));

        let data = b"h\0i\0!";
        let mut w = format.try_get_field_data_closure("w").unwrap();
        let mut b = format.try_get_field_data_closure("b").unwrap();
        assert_eq!(w(data), b"h\0i\0");
        assert_eq!(b(data), EMPTY);

        let got: Vec<&[u8]> = format.fields_with_data(data)
            .map(|(_, bytes)| bytes)
            .collect();
        assert_eq!(got, vec![&b"h\0i\0"[..], EMPTY]);
    }

    // ── StaticLenPrefix32Array (u32-prefixed byte array) tests ──

    fn blob32_format() -> EventFormat {
        // u32 + blob32 + u32: the EventSource `byte[]` layout.
        let mut format = EventFormat::new();
        format.add_field(EventField::new(
            "Before".into(), "s32".into(), LocationType::Static, 0, 4));
        format.add_field(EventField::new(
            "Data".into(), "binary".into(),
            LocationType::StaticLenPrefix32Array, 4, 0));
        format.add_field(EventField::new(
            "After".into(), "s32".into(), LocationType::Static, 0, 4));
        format
    }

    fn blob32_payload(blob: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&7i32.to_le_bytes());
        data.extend_from_slice(&(blob.len() as u32).to_le_bytes());
        data.extend_from_slice(blob);
        data.extend_from_slice(&9i32.to_le_bytes());
        data
    }

    #[test]
    fn blob32_closures_resolve_data_and_following_field() {
        let format = blob32_format();
        let data = blob32_payload(&[1, 2, 3, 4, 5]);

        let mut before = format.try_get_field_data_closure("Before").unwrap();
        let mut blob = format.try_get_field_data_closure("Data").unwrap();
        let mut after = format.try_get_field_data_closure("After").unwrap();

        assert_eq!(before(&data), &7i32.to_le_bytes());
        assert_eq!(blob(&data), &[1, 2, 3, 4, 5]);
        assert_eq!(after(&data), &9i32.to_le_bytes());
    }

    #[test]
    fn blob32_fields_with_data_matches_closures() {
        let format = blob32_format();

        for blob in [&[][..], &[0xAA][..], &[1, 2, 3, 4, 5, 6, 7, 8, 9][..]] {
            let data = blob32_payload(blob);
            let got: Vec<&[u8]> = format.fields_with_data(&data)
                .map(|(_, bytes)| bytes)
                .collect();

            assert_eq!(got.len(), 3);
            assert_eq!(got[0], &7i32.to_le_bytes());
            assert_eq!(got[1], blob);
            assert_eq!(got[2], &9i32.to_le_bytes());
        }
    }

    #[test]
    fn blob32_length_past_end_is_empty_and_breaks_following() {
        let format = blob32_format();

        // Length claims far more bytes than present (including a value that
        // would overflow `4 + len` on 32-bit hosts).
        for claimed in [100u32, u32::MAX] {
            let mut data = Vec::new();
            data.extend_from_slice(&7i32.to_le_bytes());
            data.extend_from_slice(&claimed.to_le_bytes());
            data.extend_from_slice(&[1, 2, 3]);

            let mut blob = format.try_get_field_data_closure("Data").unwrap();
            let mut after = format.try_get_field_data_closure("After").unwrap();
            assert_eq!(blob(&data), EMPTY);
            assert_eq!(after(&data), EMPTY);

            let got: Vec<&[u8]> = format.fields_with_data(&data)
                .map(|(_, bytes)| bytes)
                .collect();
            assert_eq!(got, vec![&7i32.to_le_bytes()[..], EMPTY, EMPTY]);
        }
    }

    #[test]
    fn blob32_truncated_prefix_is_empty() {
        let format = blob32_format();

        // Only 2 of the 4 prefix bytes are present.
        let mut data = Vec::new();
        data.extend_from_slice(&7i32.to_le_bytes());
        data.extend_from_slice(&[5, 0]);

        let mut blob = format.try_get_field_data_closure("Data").unwrap();
        let mut after = format.try_get_field_data_closure("After").unwrap();
        assert_eq!(blob(&data), EMPTY);
        assert_eq!(after(&data), EMPTY);

        let got: Vec<&[u8]> = format.fields_with_data(&data)
            .map(|(_, bytes)| bytes)
            .collect();
        assert_eq!(got, vec![&7i32.to_le_bytes()[..], EMPTY, EMPTY]);
    }

    #[test]
    fn blob32_mixed_with_other_variable_fields() {
        // blob32 + counted_string + blob32 + u16 exercises both skip kinds.
        let mut format = EventFormat::new();
        format.add_field(EventField::new(
            "A".into(), "binary".into(), LocationType::StaticLenPrefix32Array, 0, 0));
        format.add_field(EventField::new(
            "S".into(), "counted_string".into(), LocationType::StaticLenPrefixArray, 0, 0));
        format.add_field(EventField::new(
            "B".into(), "binary".into(), LocationType::StaticLenPrefix32Array, 0, 0));
        format.add_field(EventField::new(
            "Tail".into(), "u16".into(), LocationType::Static, 0, 2));

        let mut data = Vec::new();
        data.extend_from_slice(&2u32.to_le_bytes());
        data.extend_from_slice(&[0xA1, 0xA2]);
        data.extend_from_slice(&3u16.to_ne_bytes());
        data.extend_from_slice(b"xyz");
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&0xBEEFu16.to_le_bytes());

        let mut tail = format.try_get_field_data_closure("Tail").unwrap();
        assert_eq!(tail(&data), &0xBEEFu16.to_le_bytes());

        let got: Vec<&[u8]> = format.fields_with_data(&data)
            .map(|(_, bytes)| bytes)
            .collect();
        assert_eq!(got, vec![&[0xA1, 0xA2][..], b"xyz", EMPTY, &0xBEEFu16.to_le_bytes()]);
    }

    // ── StaticLenPrefixArray (counted string) tests ─────────────

    #[test]
    fn counted_string_data_closure_single_field() {
        // A single counted_string field at offset 0.
        // Wire format: [u16 byte_count] [payload bytes]
        let mut format = EventFormat::new();
        format.add_field(EventField::new(
            "Msg".into(), "counted_string".into(),
            LocationType::StaticLenPrefixArray, 0, 0,
        ));

        // "Hello" as counted ANSI: len=5, then 5 ASCII bytes
        let mut data = Vec::new();
        data.extend_from_slice(&5u16.to_ne_bytes()); // byte count
        data.extend_from_slice(b"Hello");

        let mut closure = format.try_get_field_data_closure("Msg")
            .expect("closure for counted_string");
        assert_eq!(closure(&data), b"Hello");
    }

    #[test]
    fn counted_string_data_closure_empty_string() {
        let mut format = EventFormat::new();
        format.add_field(EventField::new(
            "Msg".into(), "counted_string".into(),
            LocationType::StaticLenPrefixArray, 0, 0,
        ));

        // Empty counted string: len=0, no payload
        let data = 0u16.to_ne_bytes().to_vec();

        let mut closure = format.try_get_field_data_closure("Msg")
            .expect("closure for empty counted_string");
        assert_eq!(closure(&data), b"");
    }

    #[test]
    fn counted_string_data_closure_out_of_bounds() {
        let mut format = EventFormat::new();
        format.add_field(EventField::new(
            "Msg".into(), "counted_string".into(),
            LocationType::StaticLenPrefixArray, 0, 0,
        ));

        // byte_count says 10 but only 3 bytes of payload
        let mut data = Vec::new();
        data.extend_from_slice(&10u16.to_ne_bytes());
        data.extend_from_slice(b"abc");

        let mut closure = format.try_get_field_data_closure("Msg")
            .expect("closure for truncated counted_string");
        // Should return EMPTY (safe, no panic)
        assert_eq!(closure(&data), EMPTY);
    }

    #[test]
    fn counted_string_followed_by_scalar() {
        // counted_string + u32: tests the skip chain.
        // The u32 field's offset must be resolved dynamically
        // by skipping past the counted string's length-prefix + payload.
        let mut format = EventFormat::new();
        format.add_field(EventField::new(
            "Name".into(), "counted_string".into(),
            LocationType::StaticLenPrefixArray, 0, 0,
        ));
        format.add_field(EventField::new(
            "Code".into(), "u32".into(),
            LocationType::Static, 0, 4,
        ));

        // "Hi" (2 bytes) + u32(42)
        let mut data = Vec::new();
        data.extend_from_slice(&2u16.to_ne_bytes()); // byte count
        data.extend_from_slice(b"Hi");
        data.extend_from_slice(&42u32.to_ne_bytes());

        let mut name_closure = format.try_get_field_data_closure("Name")
            .expect("closure for Name");
        assert_eq!(name_closure(&data), b"Hi");

        let mut code_closure = format.try_get_field_data_closure("Code")
            .expect("closure for Code after counted_string");
        assert_eq!(code_closure(&data), &42u32.to_ne_bytes());
    }

    #[test]
    fn two_counted_strings_followed_by_scalar() {
        // Two consecutive counted_string fields + u64.
        let mut format = EventFormat::new();
        format.add_field(EventField::new(
            "First".into(), "counted_string".into(),
            LocationType::StaticLenPrefixArray, 0, 0,
        ));
        format.add_field(EventField::new(
            "Second".into(), "counted_string".into(),
            LocationType::StaticLenPrefixArray, 0, 0,
        ));
        format.add_field(EventField::new(
            "Val".into(), "u64".into(),
            LocationType::Static, 0, 8,
        ));

        // "ABC" (3 bytes) + "DE" (2 bytes) + u64(99)
        let mut data = Vec::new();
        data.extend_from_slice(&3u16.to_ne_bytes());
        data.extend_from_slice(b"ABC");
        data.extend_from_slice(&2u16.to_ne_bytes());
        data.extend_from_slice(b"DE");
        data.extend_from_slice(&99u64.to_ne_bytes());

        let mut first = format.try_get_field_data_closure("First")
            .expect("First");
        assert_eq!(first(&data), b"ABC");

        let mut second = format.try_get_field_data_closure("Second")
            .expect("Second");
        assert_eq!(second(&data), b"DE");

        let mut val = format.try_get_field_data_closure("Val")
            .expect("Val");
        assert_eq!(val(&data), &99u64.to_ne_bytes());
    }

    #[test]
    fn scalar_then_counted_string_then_scalar() {
        // u32 + counted_string + u32: mixed layout.
        let mut format = EventFormat::new();
        format.add_field(EventField::new(
            "Id".into(), "u32".into(),
            LocationType::Static, 0, 4,
        ));
        format.add_field(EventField::new(
            "Status".into(), "counted_string".into(),
            LocationType::StaticLenPrefixArray, 4, 0,
        ));
        format.add_field(EventField::new(
            "Time".into(), "double".into(),
            LocationType::Static, 0, 8,
        ));

        // Id=7, Status="OK" (2 bytes), Time=1.5
        let mut data = Vec::new();
        data.extend_from_slice(&7u32.to_ne_bytes());
        data.extend_from_slice(&2u16.to_ne_bytes());
        data.extend_from_slice(b"OK");
        data.extend_from_slice(&1.5f64.to_ne_bytes());

        let mut id = format.try_get_field_data_closure("Id").expect("Id");
        assert_eq!(id(&data), &7u32.to_ne_bytes());

        let mut status = format.try_get_field_data_closure("Status").expect("Status");
        assert_eq!(status(&data), b"OK");

        let mut time = format.try_get_field_data_closure("Time").expect("Time");
        assert_eq!(time(&data), &1.5f64.to_ne_bytes());
    }

    #[test]
    fn counted_string_too_short_for_prefix() {
        let mut format = EventFormat::new();
        format.add_field(EventField::new(
            "Msg".into(), "counted_string".into(),
            LocationType::StaticLenPrefixArray, 0, 0,
        ));

        // Only 1 byte — not enough for the u16 prefix
        let data = vec![0x05];

        let mut closure = format.try_get_field_data_closure("Msg")
            .expect("closure");
        assert_eq!(closure(&data), EMPTY);
    }
    
    // ── DynRelative / DynAbsolute resolution tests ──────────────

    /// Builds the 4-byte ftrace dynamic-location descriptor: the high 16
    /// bits hold the payload length and the low 16 bits hold the offset to
    /// the payload (measured from the descriptor end for `__rel_loc`, or
    /// from the record start for `__data_loc`).
    const fn dyn_descriptor(length: u16, offset: u16) -> [u8; 4] {
        (((length as u32) << 16) | offset as u32).to_ne_bytes()
    }

    /// Builds a single-field format holding a dynamic-location descriptor.
    fn dyn_format(type_name: &str, location: LocationType) -> EventFormat {
        let mut format = EventFormat::new();
        format.add_field(EventField::new(
            "data".into(), type_name.into(), location, 0, 4,
        ));
        format
    }

    /// Resolves a field via its data closure, panicking if none is produced.
    fn resolve<'a>(format: &EventFormat, name: &str, data: &'a [u8]) -> &'a [u8] {
        let mut closure = format.try_get_field_data_closure(name)
            .unwrap_or_else(|| panic!("no data closure for field {name}"));
        closure(data)
    }

    // Scenario: payload immediately follows the descriptor.

    #[test]
    fn dyn_relative_payload_immediately_after_descriptor() {
        let format = dyn_format("__rel_loc u8[]", LocationType::DynRelative);

        let payload = 123456789u32.to_ne_bytes();
        let mut data = Vec::new();
        data.extend_from_slice(&dyn_descriptor(payload.len() as u16, 0));
        data.extend_from_slice(&payload);

        assert_eq!(resolve(&format, "data", &data), &payload);
    }

    #[test]
    fn dyn_absolute_payload_immediately_after_descriptor() {
        let format = dyn_format("__data_loc u8[]", LocationType::DynAbsolute);

        let payload = 123456789u32.to_ne_bytes();
        // Absolute offset from record start: the payload begins right after
        // the 4-byte descriptor, so the stored offset is 4.
        let mut data = Vec::new();
        data.extend_from_slice(&dyn_descriptor(payload.len() as u16, 4));
        data.extend_from_slice(&payload);

        assert_eq!(resolve(&format, "data", &data), &payload);
    }

    // Scenario: payload sits after some padding.

    #[test]
    fn dyn_relative_payload_after_padding() {
        let format = dyn_format("__rel_loc u8[]", LocationType::DynRelative);

        let pad = 987654321u32.to_ne_bytes();
        let payload = 123456789u32.to_ne_bytes();
        // Relative offset is measured from the END of the 4-byte descriptor,
        // so skipping `pad` (4 bytes) means a stored offset of 4.
        let mut data = Vec::new();
        data.extend_from_slice(&dyn_descriptor(payload.len() as u16, pad.len() as u16));
        data.extend_from_slice(&pad);
        data.extend_from_slice(&payload);

        assert_eq!(resolve(&format, "data", &data), &payload);
    }

    #[test]
    fn dyn_absolute_offset_is_from_record_start() {
        let format = dyn_format("__data_loc u8[]", LocationType::DynAbsolute);

        let pad = 987654321u32.to_ne_bytes();
        let payload = 123456789u32.to_ne_bytes();
        // Absolute offset is measured from the START of the record, so the
        // payload at byte 8 (4-byte descriptor + 4-byte pad) stores offset 8.
        let payload_offset = 8u16;
        let mut data = Vec::new();
        data.extend_from_slice(&dyn_descriptor(payload.len() as u16, payload_offset));
        data.extend_from_slice(&pad);
        data.extend_from_slice(&payload);

        assert_eq!(resolve(&format, "data", &data), &payload);
    }

    // Scenario: resolution via the public EventFieldRef accessor.

    #[test]
    fn dyn_relative_resolves_via_get_data() {
        // Exercises the public EventFieldRef accessor, not just the closure.
        let format = dyn_format("__rel_loc u8[]", LocationType::DynRelative);
        let field = format.get_field_ref_unchecked("data");

        let payload = 123456789u32.to_ne_bytes();
        let mut data = Vec::new();
        data.extend_from_slice(&dyn_descriptor(payload.len() as u16, 0));
        data.extend_from_slice(&payload);

        assert_eq!(format.get_data(field, &data), &payload);
    }

    #[test]
    fn dyn_absolute_resolves_via_get_data() {
        // Exercises the public EventFieldRef accessor, not just the closure.
        let format = dyn_format("__data_loc u8[]", LocationType::DynAbsolute);
        let field = format.get_field_ref_unchecked("data");

        let payload = 123456789u32.to_ne_bytes();
        let mut data = Vec::new();
        data.extend_from_slice(&dyn_descriptor(payload.len() as u16, 4));
        data.extend_from_slice(&payload);

        assert_eq!(format.get_data(field, &data), &payload);
    }

    // Scenario: a dynamic field followed by a later static field.

    #[test]
    fn dyn_relative_followed_by_static_field() {
        /* A DynRelative descriptor followed by a static u32. Both are
         * fixed-size in the static layout, so the static field's offset
         * resolves straight through without a skip entry. */
        let mut format = EventFormat::new();
        format.add_field(EventField::new(
            "blob".into(), "__rel_loc u8[]".into(),
            LocationType::DynRelative, 0, 4,
        ));
        format.add_field(EventField::new(
            "code".into(), "u32".into(),
            LocationType::Static, 4, 4,
        ));

        let code = 42u32.to_ne_bytes();
        let payload = 123456789u32.to_ne_bytes();
        // The blob payload lives after the static u32, so the relative offset
        // is 4 (skip past the u32 that immediately follows the descriptor).
        let mut data = Vec::new();
        data.extend_from_slice(&dyn_descriptor(payload.len() as u16, code.len() as u16)); // 0..4
        data.extend_from_slice(&code);                                                    // 4..8
        data.extend_from_slice(&payload);                                                 // 8..12

        assert_eq!(resolve(&format, "blob", &data), &payload);
        assert_eq!(resolve(&format, "code", &data), &code);
    }

    // Scenario: malformed descriptors resolve to EMPTY (both location types).

    #[test]
    fn dyn_loc_zero_length_payload_is_empty() {
        // A length-0 descriptor yields an empty payload even though more
        // bytes follow it in the record.
        for location in [LocationType::DynRelative, LocationType::DynAbsolute] {
            let format = dyn_format("dyn u8[]", location);

            let mut data = Vec::new();
            data.extend_from_slice(&dyn_descriptor(0, 0));
            data.extend_from_slice(&42u32.to_ne_bytes());

            assert_eq!(resolve(&format, "data", &data), EMPTY);
        }
    }

    #[test]
    fn dyn_loc_truncated_descriptor_returns_empty() {
        // Fewer than the 4 bytes needed to even read the descriptor.
        for location in [LocationType::DynRelative, LocationType::DynAbsolute] {
            let format = dyn_format("dyn u8[]", location);
            let data = vec![0u8; 2];

            assert_eq!(resolve(&format, "data", &data), EMPTY);
        }
    }

    #[test]
    fn dyn_loc_payload_past_end_returns_empty() {
        // The descriptor claims a 16-byte payload but only 4 bytes follow it.
        for location in [LocationType::DynRelative, LocationType::DynAbsolute] {
            let format = dyn_format("dyn u8[]", location);

            let mut data = Vec::new();
            data.extend_from_slice(&dyn_descriptor(16, 0));
            data.extend_from_slice(&1u32.to_ne_bytes());

            assert_eq!(resolve(&format, "data", &data), EMPTY);
        }
    }
}
