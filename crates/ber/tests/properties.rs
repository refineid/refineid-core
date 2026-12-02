// Copyright 2026 Petri Koistinen
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Property-based tests for BER-TLV encoding and decoding.

use proptest::arbitrary::any;
use proptest::collection;
use proptest::strategy::Strategy;
use proptest::test_runner::{TestCaseError, TestRunner};
use refineid_ber::{BerEncodeError, BerEncoder, BerTlvAny, BerTlvIter, tlv, tlv2};

/// Five low bits of a tag leader byte; all-ones signals a multi-byte tag.
const MULTI_BYTE_TAG_MASK: u8 = 0x1F;
/// Continuation bit on a multi-byte tag's second octet.
const TAG_MORE_OCTETS: u8 = 0x80;
/// Bit shift placing the leading octet into the upper half of a two-byte tag.
const HIGH_BYTE_SHIFT: u32 = 8;
/// Largest payload length generated per record (crosses short, 1-byte and 2-byte long forms).
const MAX_VALUE_LEN: usize = 300;
/// Largest arbitrary byte slice fed to the parser.
const MAX_ARBITRARY_WIRE_LEN: usize = 512;
/// Maximum number of records in a concatenated sequence test.
const MAX_RECORD_COUNT: usize = 8;

/// Valid single-byte BER tags (low five bits are not all set).
fn valid_one_byte_tag() -> impl Strategy<Value = u8> {
    any::<u8>().prop_filter("single-byte tag must not set all five low bits", |&tag| {
        (tag & MULTI_BYTE_TAG_MASK) != MULTI_BYTE_TAG_MASK
    })
}

/// Valid two-byte BER tags (leader has all five low bits set, continuation bit clear).
fn valid_two_byte_tag() -> impl Strategy<Value = u16> {
    (any::<u8>(), any::<u8>()).prop_map(|(lead, low)| {
        let hi = lead | MULTI_BYTE_TAG_MASK;
        let lo = low & !TAG_MORE_OCTETS;
        (u16::from(hi) << HIGH_BYTE_SHIFT) | u16::from(lo)
    })
}

fn check_eq<T: PartialEq + core::fmt::Debug>(left: &T, right: &T) -> Result<(), TestCaseError> {
    if left == right {
        Ok(())
    } else {
        Err(TestCaseError::fail(format!(
            "assertion failed: left={left:?} != right={right:?}"
        )))
    }
}

fn check_true(cond: bool, msg: &str) -> Result<(), TestCaseError> {
    if cond {
        Ok(())
    } else {
        Err(TestCaseError::fail(msg.to_owned()))
    }
}

#[test]
fn one_byte_tag_round_trips() {
    let mut runner = TestRunner::default();
    let strategy = (
        valid_one_byte_tag(),
        collection::vec(any::<u8>(), 0..=MAX_VALUE_LEN),
    );
    runner
        .run(&strategy, |(tag, value)| {
            let encoded = tlv(tag, &value).expect("valid one-byte tag and bounded value encode");
            let decoded = BerTlvAny::parse(&encoded).expect("encoded TLV decodes");
            check_eq(&decoded.tag(), &u16::from(tag))?;
            check_eq(&decoded.value(), &value.as_slice())?;
            check_eq(&decoded.size(), &encoded.len())?;
            Ok(())
        })
        .expect("one-byte BER round-trip property holds");
}

#[test]
fn two_byte_tag_round_trips() {
    let mut runner = TestRunner::default();
    let strategy = (
        valid_two_byte_tag(),
        collection::vec(any::<u8>(), 0..=MAX_VALUE_LEN),
    );
    runner
        .run(&strategy, |(tag, value)| {
            let encoded = tlv2(tag, &value).expect("valid two-byte tag and bounded value encode");
            let decoded = BerTlvAny::parse(&encoded).expect("encoded two-byte TLV decodes");
            check_eq(&decoded.tag(), &tag)?;
            check_eq(&decoded.value(), &value.as_slice())?;
            check_eq(&decoded.size(), &encoded.len())?;
            Ok(())
        })
        .expect("two-byte BER round-trip property holds");
}

#[test]
fn malformed_one_byte_tag_is_rejected() {
    let mut runner = TestRunner::default();
    let strategy = (
        any::<u8>(),
        collection::vec(any::<u8>(), 0..=MAX_RECORD_COUNT),
    );
    runner
        .run(&strategy, |(lead, value)| {
            let bad_tag = lead | MULTI_BYTE_TAG_MASK;
            let err =
                tlv(bad_tag, &value).expect_err("multi-byte leader is invalid for one-byte tag");
            check_eq(
                &err,
                &BerEncodeError::MalformedTag {
                    tag: u16::from(bad_tag),
                },
            )?;
            Ok(())
        })
        .expect("malformed one-byte tag rejection property holds");
}

#[test]
fn encoder_sequence_iterates_in_order() {
    let mut runner = TestRunner::default();
    let record_strategy = (
        valid_one_byte_tag(),
        collection::vec(any::<u8>(), 0..=MAX_VALUE_LEN),
    );
    let strategy = collection::vec(record_strategy, 0..=MAX_RECORD_COUNT);
    runner
        .run(&strategy, |records| {
            let mut encoder = BerEncoder::default();
            for (tag, value) in &records {
                encoder
                    .push_tlv(*tag, value)
                    .expect("valid one-byte record encodes");
            }
            let wire = encoder.finish();
            let decoded: Vec<(u16, Vec<u8>)> = BerTlvIter::new(&wire)
                .map(|item| {
                    let rec = item.expect("encoded stream decodes cleanly");
                    (rec.tag(), rec.value().to_vec())
                })
                .collect();
            let expected: Vec<(u16, Vec<u8>)> = records
                .into_iter()
                .map(|(tag, value)| (u16::from(tag), value))
                .collect();
            check_eq(&decoded, &expected)?;
            Ok(())
        })
        .expect("BER encoder sequence property holds");
}

#[test]
fn arbitrary_bytes_never_panic_and_reencode_canonically() {
    let mut runner = TestRunner::default();
    let strategy = collection::vec(any::<u8>(), 0..=MAX_ARBITRARY_WIRE_LEN);
    runner
        .run(&strategy, |bytes| {
            if let Ok(record) = BerTlvAny::parse(&bytes) {
                check_true(record.size() <= bytes.len(), "record size exceeds input")?;
                let reencoded = match u8::try_from(record.tag()) {
                    Ok(tag) => tlv(tag, record.value()),
                    Err(_) => tlv2(record.tag(), record.value()),
                }
                .expect("decoded record re-encodes");
                check_true(
                    reencoded.len() <= record.size(),
                    "canonical re-encoding grew",
                )?;
                let again = BerTlvAny::parse(&reencoded).expect("re-encoded record decodes");
                check_eq(&again.tag(), &record.tag())?;
                check_eq(&again.value(), &record.value())?;
            }
            Ok(())
        })
        .expect("arbitrary BER bytes property holds");
}
