//! Circuit controller.

use std::collections::hash_map::HashMap;
use std::num::NonZeroU32;
use std::pin::Pin;

use pin_project::pin_project;

pub struct CircuitController<C> {
    map: HashMap<NonZeroU32, Pin<Box<Inner<C>>>>,
}

#[pin_project]
struct Inner<C> {
    #[pin]
    controller: C,

    recv_ready: bool,
    send_ready: bool,
}

impl<C> Default for CircuitController<C> {
    #[inline]
    fn default() -> Self {
        Self {
            map: HashMap::new(),
        }
    }
}

impl<C> CircuitController<C> {
    pub fn register(&mut self, circ_id: NonZeroU32, controller: C) {
        self.map.entry(circ_id).or_insert_with(|| {
            Box::pin(Inner {
                controller,

                recv_ready: false,
                send_ready: false,
            })
        });
    }

    pub fn unregister(&mut self, circ_id: NonZeroU32) {
        self.map.remove(&circ_id);
    }
}
