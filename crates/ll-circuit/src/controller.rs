//! Circuit controller.

use std::cell::{Cell as StdCell, UnsafeCell};
use std::cmp::Ordering::{Equal, Greater, Less};
use std::collections::hash_map::HashMap;
use std::debug_assert_matches;
use std::marker::{PhantomData, PhantomPinned};
use std::mem::replace;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::ptr::NonNull;
use std::task::Context;
use std::time::Instant;

use onioncloud_ll_cell::cell::{Cell, CellHeader};
use onioncloud_ll_cell::typed::destroy::DestroyReason;
use pin_project::pin_project;

use crate::handle::{CircuitHandle, HandleBuilder, ShutdownCause, ShutdownHandleBuilder};

type Heap<C> = UnsafeCell<Vec<NonNull<Inner<C>>>>;

pub struct CircuitController<C> {
    map: HashMap<NonZeroU32, Pin<Box<Inner<C>>>>,

    heap: Heap<C>,
}

// SAFETY: The entire controller is borrowed when borrowing controller inner.
unsafe impl<C: Send> Send for CircuitController<C> {}
// SAFETY: The entire controller is borrowed when borrowing controller inner.
unsafe impl<C: Sync> Sync for CircuitController<C> {}

#[pin_project(!Unpin)]
struct Inner<C> {
    #[pin]
    controller: C,

    has_polled: bool,
    timeout: Option<Instant>,
    heap_ix: StdCell<usize>,

    #[pin]
    _pinned: PhantomData<(PhantomPinned, *mut Inner<C>)>,
}

impl<C> Default for CircuitController<C> {
    #[inline]
    fn default() -> Self {
        Self {
            map: HashMap::new(),

            heap: UnsafeCell::new(Vec::new()),
        }
    }
}

impl<C> CircuitController<C> {
    pub fn register(&mut self, circ_id: NonZeroU32, controller: C) {
        self.map.entry(circ_id).or_insert_with(|| {
            Box::pin(Inner {
                controller,

                has_polled: false,
                timeout: None,
                heap_ix: StdCell::new(0),

                _pinned: PhantomData,
            })
        });
    }

    pub fn unregister(&mut self, circ_id: NonZeroU32) {
        let Some(v) = self.map.remove(&circ_id) else {
            return;
        };
        if let Some(t) = v.timeout {
            heap_remove(&self.heap, (&*v).into(), t);
        }
        debug_assert_matches!(
            unsafe { &*self.heap.get() }
                .iter()
                .enumerate()
                .find(|(_, t)| **t == NonNull::from(&*v)),
            None
        );
    }

    pub fn iter(&mut self) -> impl Iterator<Item = CircuitControllerItem<'_, C>> {
        let heap = &self.heap;
        self.map
            .iter_mut()
            .map(move |(k, v)| CircuitControllerItem {
                circ_id: *k,
                inner: v.as_mut(),
                heap,
            })
    }

    pub fn get(&mut self, circ_id: NonZeroU32) -> Option<CircuitControllerItem<'_, C>> {
        Some(CircuitControllerItem {
            inner: self.map.get_mut(&circ_id)?.as_mut(),
            circ_id,
            heap: &self.heap,
        })
    }

    pub fn min_timeout(&self) -> Option<Instant> {
        // SAFETY: Controller is borrowed.
        unsafe { (&*self.heap.get()).first()?.as_ref().timeout }
    }

    /// **Only used for testing and fuzzing.**
    #[cfg(any(test, fuzzing))]
    #[expect(nonstandard_style)]
    pub fn __test__verify_heap_invariant(&self, epoch: Instant) {
        let heap = unsafe { &*self.heap.get() };
        for (k, v) in self.map.iter() {
            if v.timeout.is_none() {
                for (i, &t) in heap.iter().enumerate() {
                    assert_ne!(t, NonNull::from(&**v), "mismatch at index {i} and key {k}");
                }
            } else {
                for (i, &t) in heap.iter().enumerate() {
                    if i == v.heap_ix.get() {
                        assert_eq!(t, NonNull::from(&**v), "mismatch at index {i} and key {k}");
                    } else {
                        assert_ne!(t, NonNull::from(&**v), "mismatch at index {i} and key {k}");
                    }
                }
            }
        }

        for (i, p1) in heap.iter().enumerate() {
            let j = child_ix(i);
            for j in j..=j + 1 {
                if j >= heap.len() {
                    break;
                }
                let p2 = &heap[j];
                let (t1, t2) = unsafe { (p1.as_ref().timeout, p2.as_ref().timeout) };
                let Some(t1) = t1 else {
                    panic!("timeout of index {i} is None");
                };
                let Some(t2) = t2 else {
                    panic!("timeout of index {j} is None");
                };
                assert!(
                    t1 <= t2,
                    "error at index {i} and {j} ({:?} > {:?})",
                    t1 - epoch,
                    t2 - epoch
                );
            }
        }
    }
}

pub struct CircuitControllerItem<'a, C> {
    circ_id: NonZeroU32,
    inner: Pin<&'a mut Inner<C>>,
    heap: &'a Heap<C>,
}

impl<C> CircuitControllerItem<'_, C> {
    /// Gets circuit ID.
    #[inline]
    #[must_use]
    pub fn circ_id(&self) -> NonZeroU32 {
        self.circ_id
    }

    pub fn handle<R>(
        &mut self,
        cx: &mut Context<'_>,
        rt: &R,
        time: Instant,
        is_same_poll: bool,
        recv_cell: &mut Option<Cell>,
        send_cell: &mut Option<Cell>,
    ) -> Result<Option<DestroyReason>, <C as CircuitHandle<R>>::Error>
    where
        C: CircuitHandle<R>,
    {
        let mut this = self.inner.as_mut().project();

        if is_same_poll {
            *this.has_polled = false;
        }

        if replace(this.has_polled, true) {
            return Ok(None);
        }

        let mut builder = HandleBuilder::default();
        builder.is_timeout(matches!(*this.timeout, Some(t) if t < time));
        builder
            .cx(cx)
            .runtime(rt)
            .time(time)
            .circ_id(self.circ_id)
            .is_same_poll(is_same_poll);
        builder.send_ready(send_cell.is_none());
        if let Some(cell) = recv_cell.take() {
            if cell.header.circuit == self.circ_id.into() {
                builder.cell(cell);
            } else {
                *recv_cell = Some(cell);
            }
        }
        let handle = builder.build();
        drop(builder);

        let mut ret = match this.controller.as_mut().handle(handle) {
            Ok(v) => v,
            Err(e) => {
                let mut builder = ShutdownHandleBuilder::default();
                builder
                    .cx(cx)
                    .runtime(rt)
                    .time(time)
                    .cause(ShutdownCause::Error(&e));
                let handle = builder.build();
                drop(builder);

                this.controller.shutdown(handle);

                return Err(e);
            }
        };

        if let Some((cell, command)) = ret.take_cell() {
            debug_assert_matches!(send_cell, None);
            *send_cell = Some(Cell::new(
                CellHeader {
                    command,
                    circuit: self.circ_id.into(),
                },
                cell,
            ));
        }

        if let Some(reason) = ret.destroy {
            let mut builder = ShutdownHandleBuilder::default();
            builder
                .cx(cx)
                .runtime(rt)
                .time(time)
                .cause(ShutdownCause::SelfDestroyed(reason));
            let handle = builder.build();
            drop(builder);

            this.controller.shutdown(handle);

            return Ok(Some(reason));
        }

        self.set_timeout(ret.timeout);

        Ok(None)
    }

    fn set_timeout(&mut self, timeout: Option<Instant>) {
        let r = NonNull::from(&*self.inner);
        let this = self.inner.as_mut().project();
        let p = this.timeout;
        match (&*p, timeout) {
            (None, t @ Some(_)) => {
                *p = t;
                heap_insert(self.heap, r);
            }
            (&Some(t), None) => {
                *p = None;
                heap_remove(self.heap, r, t);
            }
            (Some(a), Some(b)) => match (*a).cmp(&b) {
                Equal => (),
                Less => {
                    *p = Some(b);
                    heap_down(self.heap, this.heap_ix.get());
                }
                Greater => {
                    *p = Some(b);
                    heap_up(self.heap, this.heap_ix.get());
                }
            },
            (None, None) => (),
        }
    }

    /// **Only used for testing and fuzzing.**
    #[cfg(any(test, fuzzing))]
    #[expect(nonstandard_style)]
    #[inline]
    pub fn __test__set_timeout(&mut self, timeout: Option<Instant>) {
        self.set_timeout(timeout);
    }
}

fn parent_ix(i: usize) -> usize {
    (i - 1) / 2
}

fn child_ix(i: usize) -> usize {
    2 * i + 1
}

fn heap_up<C>(heap: &Heap<C>, ix: usize) {
    // SAFETY: Controller is mutably borrowed.
    let heap = unsafe { &mut *heap.get() };
    let mut i = ix;
    while i > 0 {
        let j = parent_ix(i);
        let (a, b);
        // SAFETY: Controller is mutably borrowed.
        unsafe {
            a = &heap[i].as_ref().timeout;
            b = &heap[j].as_ref().timeout;
        }
        if *a >= *b {
            break;
        }
        // SAFETY: Controller is mutably borrowed.
        unsafe { heap[j].as_ref().heap_ix.set(i) };
        heap.swap(i, j);
        i = j;
    }
    // SAFETY: Controller is mutably borrowed.
    unsafe { heap[i].as_ref().heap_ix.set(i) };
}

#[expect(clippy::many_single_char_names)]
fn heap_down<C>(heap: &Heap<C>, ix: usize) {
    // SAFETY: Controller is mutably borrowed.
    let heap = unsafe { &mut *heap.get() };
    let mut i = ix;
    loop {
        let mut j = child_ix(i);
        if j >= heap.len() {
            break;
        }

        // SAFETY: Controller is mutably borrowed.
        let a = unsafe { &heap[i].as_ref().timeout };

        // SAFETY: Controller is mutably borrowed.
        let t = unsafe { &heap[j].as_ref().timeout };
        let mut b = (*a > *t).then_some(t);

        if j + 1 < heap.len() {
            // SAFETY: Controller is mutably borrowed.
            let t = unsafe { &heap[j + 1].as_ref().timeout };
            if *b.unwrap_or(a) > *t {
                j += 1;
                b = Some(t);
            }
        }

        if b.is_none() {
            break;
        }

        // SAFETY: Controller is mutably borrowed.
        unsafe { heap[j].as_ref().heap_ix.set(i) };
        heap.swap(i, j);
        i = j;
    }
    // SAFETY: Controller is mutably borrowed.
    unsafe { heap[i].as_ref().heap_ix.set(i) };
}

fn heap_insert<C>(heap: &Heap<C>, p: NonNull<Inner<C>>) {
    // SAFETY: Controller is mutably borrowed.
    let v = unsafe { &mut *heap.get() };
    let i = v.len();
    v.push(p);
    heap_up(heap, i);
}

fn heap_remove<C>(heap: &Heap<C>, p: NonNull<Inner<C>>, old: Instant) {
    // SAFETY: Controller is mutably borrowed.
    let v = unsafe { &mut *heap.get() };
    // SAFETY: Controller is mutably borrowed.
    let i = unsafe { p.as_ref().heap_ix.replace(0) };
    let t = v.swap_remove(i);
    debug_assert_eq!(t, p);
    if i >= v.len() {
        return;
    }
    debug_assert_ne!(p, v[i]);
    // SAFETY: Controller is mutably borrowed.
    let new = unsafe { &v[i].as_ref().timeout };
    match new.cmp(&Some(old)) {
        Less => heap_up(heap, i),
        Greater => heap_down(heap, i),
        // SAFETY: Controller is mutably borrowed.
        Equal => unsafe { v[i].as_ref().heap_ix.set(i) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::Duration;

    use test_log::test;
    use tracing::{info, instrument};

    #[test]
    fn test_empty() {
        #[instrument]
        fn run() {
            let controller = CircuitController::<()>::default();
            controller.__test__verify_heap_invariant(Instant::now());
            assert_eq!(controller.min_timeout(), None);
        }

        run();
    }

    #[test]
    fn test_one_no_timeout() {
        #[instrument]
        fn run() {
            let id = NonZeroU32::new(1).unwrap();
            let mut controller = CircuitController::<()>::default();

            info!("registering with ID {id}");
            controller.register(id, ());
            let mut item = controller.get(id).expect("id should exist");
            item.__test__set_timeout(None);
            assert_eq!(item.inner.timeout, None);

            info!("verifying");
            controller.__test__verify_heap_invariant(Instant::now());
            assert_eq!(controller.min_timeout(), None);
        }

        run();
    }

    #[test]
    fn test_one_with_timeout() {
        #[instrument]
        fn run() {
            let id = NonZeroU32::new(1).unwrap();
            let time = Instant::now();
            let mut controller = CircuitController::<()>::default();

            info!("registering with ID {id}");
            controller.register(id, ());
            let mut item = controller.get(id).expect("id should exist");
            item.__test__set_timeout(Some(time));
            assert_eq!(item.inner.timeout, Some(time));

            info!("verifying");
            controller.__test__verify_heap_invariant(time);
            assert_eq!(controller.min_timeout(), Some(time));
        }

        run();
    }

    #[test]
    fn test_two_timeout_after() {
        #[instrument]
        fn run() {
            let i1 = NonZeroU32::new(1).unwrap();
            let i2 = NonZeroU32::new(2).unwrap();
            let t1 = Instant::now();
            let t2 = t1 + Duration::from_secs(1);
            let mut controller = CircuitController::<()>::default();

            info!("registering with ID {i1}");
            controller.register(i1, ());
            let mut item = controller.get(i1).expect("id should exist");
            item.__test__set_timeout(Some(t1));
            assert_eq!(item.inner.timeout, Some(t1));

            info!("registering with ID {i2}");
            controller.register(i2, ());
            let mut item = controller.get(i2).expect("id should exist");
            item.__test__set_timeout(Some(t2));
            assert_eq!(item.inner.timeout, Some(t2));

            info!("verifying");
            controller.__test__verify_heap_invariant(t1);
            assert_eq!(controller.min_timeout(), Some(t1));
        }

        run();
    }

    #[test]
    fn test_two_timeout_before() {
        #[instrument]
        fn run() {
            let i1 = NonZeroU32::new(1).unwrap();
            let i2 = NonZeroU32::new(2).unwrap();
            let t1 = Instant::now();
            let t2 = t1 - Duration::from_secs(1);
            let mut controller = CircuitController::<()>::default();

            info!("registering with ID {i1}");
            controller.register(i1, ());
            let mut item = controller.get(i1).expect("id should exist");
            item.__test__set_timeout(Some(t1));
            assert_eq!(item.inner.timeout, Some(t1));

            info!("registering with ID {i2}");
            controller.register(i2, ());
            let mut item = controller.get(i2).expect("id should exist");
            item.__test__set_timeout(Some(t2));
            assert_eq!(item.inner.timeout, Some(t2));

            info!("verifying");
            controller.__test__verify_heap_invariant(t2);
            assert_eq!(controller.min_timeout(), Some(t2));
        }

        run();
    }
}
