//! Circuit opener trait and implementation.

use std::fmt::{Debug, Formatter, Result as FmtResult};
use std::marker::PhantomData;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures_core::Stream;
use onioncloud_runtime::{HasMpsc, HasSpsc};
use pin_project::pin_project;
use tracing::{instrument, trace};

/// Trait for circuit opener.
pub trait CircuitOpener {
    /// Runtime.
    type Runtime;
    /// Circuit open request item.
    type Item;

    /// Try to get circuit open request.
    ///
    /// Returns [`Poll::Pending`] if there is no request available.
    fn get_request(self: Pin<&mut Self>, args: Args<'_, '_, Self::Runtime>) -> Poll<Self::Item>;
}

pub struct Args<'a, 'b, R> {
    /// Runtime.
    rt: &'a R,

    /// Context.
    cx: &'a mut Context<'b>,

    /// Is same poll cycle?
    is_same_poll: bool,

    _phantom: PhantomData<*mut u8>,
}

impl<R: Debug> Debug for Args<'_, '_, R> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("Args")
            .field("cx", self.cx)
            .field("runtime", self.rt)
            .field("is_same_poll", &self.is_same_poll)
            .finish_non_exhaustive()
    }
}

/// Argument for [`CircuitOpener`].
impl<'b, R> Args<'_, 'b, R> {
    /// Gets async context.
    #[inline]
    #[must_use]
    pub fn cx(&mut self) -> &mut Context<'b> {
        self.cx
    }

    /// Gets runtime.
    #[inline]
    #[must_use]
    pub fn runtime(&self) -> &R {
        self.rt
    }

    /// Checks if it's in the same poll cycle.
    #[inline]
    #[must_use]
    pub fn is_same_poll(&self) -> bool {
        self.is_same_poll
    }
}

/// [`Args`] builder.
#[must_use]
pub struct ArgsBuilder<'a, 'b, R> {
    /// Context.
    cx: Option<&'a mut Context<'b>>,

    /// Runtime.
    rt: Option<&'a R>,

    /// Is same poll cycle?
    is_same_poll: bool,

    built: bool,

    _phantom: PhantomData<*mut u8>,
}

impl<R> Default for ArgsBuilder<'_, '_, R> {
    fn default() -> Self {
        Self {
            cx: None,
            rt: None,
            is_same_poll: false,
            built: false,
            _phantom: PhantomData,
        }
    }
}

impl<'a, 'b, R> ArgsBuilder<'a, 'b, R> {
    /// Sets async context. **REQUIRED**
    ///
    /// # Panics
    ///
    /// Panics if it has been set.
    #[inline]
    pub fn cx(&mut self, cx: &'a mut Context<'b>) -> &mut Self {
        assert!(self.cx.is_none(), "cx has already been set");
        self.cx = Some(cx);
        self
    }

    /// Sets runtime. **REQUIRED**
    ///
    /// # Panics
    ///
    /// Panics if it has been set.
    #[inline]
    pub fn runtime(&mut self, rt: &'a R) -> &mut Self {
        assert!(self.rt.is_none(), "runtime has already been set");
        self.rt = Some(rt);
        self
    }

    /// Sets `is_same_poll`.
    #[inline]
    pub fn is_same_poll(&mut self, v: bool) -> &mut Self {
        self.is_same_poll = v;
        self
    }

    /// Builds [`Args`].
    ///
    /// Builder **should not** be reused afterwards.
    ///
    /// # Panics
    ///
    /// Panics if any of the required fields is not set.
    #[inline]
    #[must_use]
    pub fn build(&mut self) -> Args<'a, 'b, R> {
        assert!(!self.built, "builder must not be reused");
        self.built = true;

        Args {
            cx: self.cx.take().expect(REQ_MSG),
            rt: self.rt.take().expect(REQ_MSG),
            is_same_poll: self.is_same_poll,
            _phantom: PhantomData,
        }
    }
}

static REQ_MSG: &str = "required field is not set";

#[derive(Debug)]
enum State {
    Ready,
    Pending,
    Closed,
}

#[derive(Debug)]
#[pin_project]
struct RecvCircuitOpener<T> {
    #[pin]
    stream: T,
    state: State,
}

impl<T: Stream> RecvCircuitOpener<T> {
    #[instrument(
        level = "debug",
        name = "RecvCircuitOpener::get_request",
        skip_all,
        fields(is_same_poll)
    )]
    fn poll(self: Pin<&mut Self>, is_same_poll: bool, cx: &mut Context) -> Poll<T::Item> {
        let this = self.project();
        match this.state {
            State::Closed => Poll::Pending,
            State::Pending if is_same_poll => Poll::Pending,
            _ => match this.stream.poll_next(cx) {
                Poll::Pending => {
                    if matches!(this.state, State::Ready) {
                        *this.state = State::Pending;
                        trace!("no circuit open request found");
                    }
                    Poll::Pending
                }
                Poll::Ready(None) => {
                    *this.state = State::Closed;
                    trace!("stream is closed");
                    Poll::Pending
                }
                Poll::Ready(Some(v)) => {
                    *this.state = State::Ready;
                    trace!("circuit open request found");
                    Poll::Ready(v)
                }
            },
        }
    }
}

#[pin_project]
pub struct SPSCRecvCircuitOpener<R: HasSpsc, T: 'static + Send + Sync> {
    #[pin]
    inner: RecvCircuitOpener<R::Receiver<T>>,
}

impl<R: HasSpsc, T: 'static + Send + Sync> Debug for SPSCRecvCircuitOpener<R, T>
where
    R::Receiver<T>: Debug,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("SPSCRecvCircuitOpener")
            .field("inner", &self.inner)
            .finish()
    }
}

impl<R: HasSpsc, T: 'static + Send + Sync> SPSCRecvCircuitOpener<R, T> {
    #[inline]
    #[must_use]
    pub fn new(stream: R::Receiver<T>) -> Self {
        Self {
            inner: RecvCircuitOpener {
                stream,
                state: State::Ready,
            },
        }
    }
}

impl<R: HasSpsc, T: 'static + Send + Sync> CircuitOpener for SPSCRecvCircuitOpener<R, T> {
    type Runtime = R;
    type Item = T;

    #[inline]
    fn get_request(self: Pin<&mut Self>, mut args: Args<R>) -> Poll<T> {
        self.project().inner.poll(args.is_same_poll(), args.cx())
    }
}

#[pin_project]
pub struct MPSCRecvCircuitOpener<R: HasMpsc, T: 'static + Send + Sync> {
    #[pin]
    inner: RecvCircuitOpener<R::Receiver<T>>,
}

impl<R: HasMpsc, T: 'static + Send + Sync> Debug for MPSCRecvCircuitOpener<R, T>
where
    R::Receiver<T>: Debug,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("MPSCRecvCircuitOpener")
            .field("inner", &self.inner)
            .finish()
    }
}

impl<R: HasMpsc, T: 'static + Send + Sync> MPSCRecvCircuitOpener<R, T> {
    #[inline]
    #[must_use]
    pub fn new(stream: R::Receiver<T>) -> Self {
        Self {
            inner: RecvCircuitOpener {
                stream,
                state: State::Ready,
            },
        }
    }
}

impl<R: HasMpsc, T: 'static + Send + Sync> CircuitOpener for MPSCRecvCircuitOpener<R, T> {
    type Runtime = R;
    type Item = T;

    #[inline]
    fn get_request(self: Pin<&mut Self>, mut args: Args<R>) -> Poll<T> {
        self.project().inner.poll(args.is_same_poll(), args.cx())
    }
}
