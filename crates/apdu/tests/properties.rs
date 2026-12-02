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

//! Property-based tests for ISO 7816-4 APDU framing and status words.

use proptest::arbitrary::any;
use proptest::collection;
use proptest::sample;
use proptest::strategy::Strategy;
use proptest::test_runner::{TestCaseError, TestRunner};
use refineid_apdu::{
    APDU_HEADER_LEN, ApduClass, CommandApdu, CommandHeader, ResponseApdu, SHORT_APDU_DATA_MAX,
    StatusWord,
};

/// Extra bytes beyond `SHORT_APDU_DATA_MAX` to exercise boundary rejection.
const OVERFLOW_MARGIN: usize = 32;
/// Largest payload length generated for case-3 and case-4 APDU tests.
const MAX_CASE_DATA_LEN: usize = SHORT_APDU_DATA_MAX + OVERFLOW_MARGIN;
/// Single-octet length of an Lc or Le field in a short-form APDU.
const SHORT_LEN_FIELD: usize = 1;

/// All supported APDU class bytes.
const CLASSES: &[ApduClass] = &[
    ApduClass::Plain,
    ApduClass::SecureMessaging,
    ApduClass::ChainedFirst,
];

/// Strategy producing an arbitrary four-byte APDU command header.
fn command_header() -> impl Strategy<Value = CommandHeader> {
    (
        sample::select(CLASSES),
        any::<u8>(),
        any::<u8>(),
        any::<u8>(),
    )
        .prop_map(|(class, instruction, p1, p2)| CommandHeader {
            class,
            instruction,
            p1,
            p2,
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
fn status_word_round_trips_bytes_and_u16() {
    let mut runner = TestRunner::default();
    let strategy = (any::<u8>(), any::<u8>());
    runner
        .run(&strategy, |(sw1, sw2)| {
            let raw = u16::from_be_bytes([sw1, sw2]);
            let sw = StatusWord::from_bytes(sw1, sw2);
            check_eq(&sw.as_u16(), &raw)?;
            check_eq(&StatusWord::from_u16(raw), &sw)?;
            check_eq(&sw.is_success(), &(sw == StatusWord::Success))?;

            let response = ResponseApdu {
                body: Vec::new(),
                sw1,
                sw2,
            };
            check_eq(&response.status_word(), &sw)?;
            check_eq(&response.is_ok(), &sw.is_success())?;
            Ok(())
        })
        .expect("status word round-trip property holds");
}

#[test]
fn case_1_and_case_2_encode_exact_header_and_le() {
    let mut runner = TestRunner::default();
    let strategy = (command_header(), any::<u8>());
    runner
        .run(&strategy, |(header, le)| {
            let expected_header = header.to_bytes();
            let c1 = CommandApdu::case_1(header);
            check_eq(&c1.as_bytes(), &expected_header.as_slice())?;

            let c2 = CommandApdu::case_2(header, le);
            let bytes = c2.as_bytes();
            check_eq(&bytes.len(), &(APDU_HEADER_LEN + SHORT_LEN_FIELD))?;
            check_eq(&&bytes[..APDU_HEADER_LEN], &expected_header.as_slice())?;
            check_eq(&bytes[APDU_HEADER_LEN], &le)?;
            Ok(())
        })
        .expect("case-1 and case-2 encoding property holds");
}

#[test]
fn case_3_accepts_only_in_range_short_payloads() {
    let mut runner = TestRunner::default();
    let strategy = (
        command_header(),
        collection::vec(any::<u8>(), 0..=MAX_CASE_DATA_LEN),
    );
    runner
        .run(&strategy, |(header, data)| {
            let expected_header = header.to_bytes();
            let fits = !data.is_empty() && data.len() <= SHORT_APDU_DATA_MAX;
            match CommandApdu::case_3(header, &data) {
                Ok(cmd) => {
                    check_true(fits, "case_3 accepted out-of-range payload")?;
                    let bytes = cmd.as_bytes();
                    check_eq(&&bytes[..APDU_HEADER_LEN], &expected_header.as_slice())?;
                    check_eq(&usize::from(bytes[APDU_HEADER_LEN]), &data.len())?;
                    check_eq(
                        &&bytes[APDU_HEADER_LEN + SHORT_LEN_FIELD..],
                        &data.as_slice(),
                    )?;
                }
                Err(_) => {
                    check_true(!fits, "case_3 rejected in-range payload")?;
                }
            }
            Ok(())
        })
        .expect("case-3 boundary property holds");
}

#[test]
fn case_4_encodes_header_lc_data_and_le() {
    let mut runner = TestRunner::default();
    let strategy = (
        command_header(),
        collection::vec(any::<u8>(), 0..=MAX_CASE_DATA_LEN),
        any::<u8>(),
    );
    runner
        .run(&strategy, |(header, data, le)| {
            let expected_header = header.to_bytes();
            let fits = !data.is_empty() && data.len() <= SHORT_APDU_DATA_MAX;
            match CommandApdu::case_4(header, &data, le) {
                Ok(cmd) => {
                    check_true(fits, "case_4 accepted out-of-range payload")?;
                    let bytes = cmd.as_bytes();
                    check_eq(&&bytes[..APDU_HEADER_LEN], &expected_header.as_slice())?;
                    check_eq(&usize::from(bytes[APDU_HEADER_LEN]), &data.len())?;
                    let data_start = APDU_HEADER_LEN + SHORT_LEN_FIELD;
                    let data_end = data_start + data.len();
                    check_eq(&&bytes[data_start..data_end], &data.as_slice())?;
                    check_eq(&bytes[data_end], &le)?;
                }
                Err(_) => {
                    check_true(!fits, "case_4 rejected in-range payload")?;
                }
            }
            Ok(())
        })
        .expect("case-4 boundary property holds");
}
