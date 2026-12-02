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

//! Property-based tests for ISO 7816-3 Answer-to-Reset (ATR) parsing.

use proptest::arbitrary::any;
use proptest::collection;
use proptest::sample;
use proptest::test_runner::{TestCaseError, TestRunner};
use refineid_atr::Atr;

/// ISO 7816-3 direct-convention initial character TS.
const TS_DIRECT: u8 = 0x3B;
/// ISO 7816-3 inverse-convention initial character TS.
const TS_INVERSE: u8 = 0x3F;
/// Valid ISO 7816-3 initial characters.
const VALID_TS: &[u8] = &[TS_DIRECT, TS_INVERSE];
/// Maximum ISO 7816-3 ATR length is 33 octets; test beyond it to exercise truncation/overflow.
const MAX_ARBITRARY_ATR_LEN: usize = 48;
/// Maximum number of historical bytes encodable in the low nibble of T0.
const MAX_HISTORICAL_BYTES: usize = 15;

fn check_eq<T: PartialEq + core::fmt::Debug>(left: &T, right: &T) -> Result<(), TestCaseError> {
    if left == right {
        Ok(())
    } else {
        Err(TestCaseError::fail(format!(
            "assertion failed: left={left:?} != right={right:?}"
        )))
    }
}

#[test]
fn t0_only_atr_round_trips_for_every_valid_ts_and_historical_slice() {
    let mut runner = TestRunner::default();
    let strategy = (
        sample::select(VALID_TS),
        collection::vec(any::<u8>(), 0..=MAX_HISTORICAL_BYTES),
    );
    runner
        .run(&strategy, |(ts, historical)| {
            let t0 = u8::try_from(historical.len()).expect("historical length fits in u8");
            let mut raw = Vec::with_capacity(historical.len() + VALID_TS.len());
            raw.push(ts);
            raw.push(t0);
            raw.extend_from_slice(&historical);

            let atr = Atr::new(&raw).expect("well-formed T=0 ATR parses");
            check_eq(&atr.to_wire_bytes(), &raw)?;
            check_eq(&atr.tck().is_some(), &false)?;
            check_eq(&atr.supports_non_t0_protocol(), &false)?;
            check_eq(&atr.historical_bytes().as_bytes(), &historical.as_slice())?;
            Ok(())
        })
        .expect("T=0 ATR round-trip property holds");
}

#[test]
fn arbitrary_bytes_never_panic_and_accepted_atr_round_trips() {
    let mut runner = TestRunner::default();
    let strategy = collection::vec(any::<u8>(), 0..=MAX_ARBITRARY_ATR_LEN);
    runner
        .run(&strategy, |bytes| {
            if let Ok(atr) = Atr::new(&bytes) {
                let wire = atr.to_wire_bytes();
                check_eq(&wire, &bytes)?;
                check_eq(&Atr::new(&wire).as_ref(), &Ok(&atr))?;
                check_eq(&atr.tck().is_some(), &atr.supports_non_t0_protocol())?;
                check_eq(
                    &atr.historical_bytes().len(),
                    &usize::from(atr.t0().historical_byte_count()),
                )?;
            }
            Ok(())
        })
        .expect("arbitrary ATR bytes property holds");
}
