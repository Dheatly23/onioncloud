#![no_main]

use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

use onioncloud_ll_circuit::controller::CircuitController;

#[derive(Debug, Clone, Arbitrary)]
enum Step {
    Insert(NonZeroU32),
    Delete(usize),
    ClearTime(usize),
    SetTime(usize, u32),
}

type Data = Vec<Step>;

fuzz_target!(|data: Data| {
    //println!("{data:#?}");
    let mut cont = CircuitController::<()>::default();
    let mut ids = Vec::new();
    let now = Instant::now();

    for i in data {
        match i {
            Step::Insert(i) => {
                //println!("insert {i}");
                cont.register(i, ());
                ids.push(i);
            }
            Step::Delete(i) => {
                if !ids.is_empty() {
                    let i = ids[i % ids.len()];
                    //println!("delete {i}");
                    cont.unregister(i);
                }
            }
            Step::ClearTime(i) => {
                if !ids.is_empty()
                    && let Some(mut i) = cont.get(ids[i % ids.len()])
                {
                    //println!("clear {}", i.circ_id());
                    i.__test__set_timeout(None);
                }
            }
            Step::SetTime(i, d) => {
                if !ids.is_empty()
                    && let Some(mut i) = cont.get(ids[i % ids.len()])
                {
                    //println!("set {} to {d} seconds", i.circ_id());
                    i.__test__set_timeout(Some(now + Duration::from_secs(d.into())));
                }
            }
        }
    }

    //println!("done");
    cont.__test__verify_heap_invariant(now);
});
