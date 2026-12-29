//! Circuit handler trait definition.

use std::error::Error;
use std::marker::PhantomData;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::task::Context;
use std::thread::panicking;
use std::time::Instant;

use onioncloud_ll_cell::cache::{Cachable, CellCache, CellCacheExt as _};
use onioncloud_ll_cell::cell::{Cell, CellHeader, CellTy};
use onioncloud_ll_cell::typed::destroy::DestroyReason;
use tracing::warn;

/// Circuit handler.
#[allow(clippy::missing_errors_doc)]
pub trait CircuitHandle<R> {
    /// Error type.
    type Error: Error;

    /// General handle.
    ///
    /// It is guaranteed to be eventually called by channel controller after calling other methods.
    /// It will be called when channel controller is polled.
    /// It may be called multiple times within the same poll call,
    /// use [`Handle::is_same_poll`] to optimize it.
    fn handle(self: Pin<&mut Self>, args: Handle<R>) -> Result<Return, Self::Error>;

    /// Returns [`true`] if handle is ready to receive cell.
    ///
    /// If it returns [`false`], it is guaranteed that the next [`Self::handle`] call will not contain cell.
    /// (AKA [`Handle::take_cell`] will return [`None`]).
    ///
    /// NOTE: Not receiving cell may blocks other handlers from receiving their cell.
    fn recv_ready(&self) -> bool;

    /// Shutdown handle.
    fn shutdown(self: Pin<&mut Self>, args: ShutdownHandle<R, Self::Error>) {
        let _ = args;
    }
}

#[derive(Debug)]
pub struct Handle<'a, 'b, R> {
    /// Context.
    cx: &'a mut Context<'b>,

    /// Circuit ID.
    circ_id: NonZeroU32,

    /// Current time.
    time: Instant,

    /// Runtime.
    rt: &'a R,

    /// `true` if in the same poll cycle.
    is_same_poll: bool,

    /// `true` if timeout has been reached.
    is_timeout: bool,

    /// `true` if controller is ready to send cell.
    send_ready: bool,

    /// Cell that is received.
    cell: Option<(CellTy, u8)>,

    _phantom: PhantomData<*mut u8>,
}

impl<R> Drop for Handle<'_, '_, R> {
    fn drop(&mut self) {
        #[cfg(debug_assertions)]
        if !panicking() && self.cell.is_some() {
            warn!("Handle dropped before received cell is taken. This might be a bug.");
        }
    }
}

impl<R> Cachable for Handle<'_, '_, R> {
    #[inline]
    fn cache<C: ?Sized + CellCache>(mut self, c: &C) {
        if let Some((t, _)) = self.cell.take() {
            c.discard(t);
        }
    }
}

impl<'b, R> Handle<'_, 'b, R> {
    /// Gets current async context.
    #[inline]
    pub fn cx(&mut self) -> &mut Context<'b> {
        self.cx
    }

    /// Gets circuit ID.
    ///
    /// It is guaranteed to be the same for the lifetime of [`CircuitHandle`].
    #[inline]
    #[must_use]
    pub fn circ_id(&self) -> NonZeroU32 {
        self.circ_id
    }

    /// Gets current time.
    ///
    /// Use this instead of checking global time [`Instant::now`] because runtime may do time emulation.
    #[inline]
    #[must_use]
    pub fn time(&self) -> Instant {
        self.time
    }

    /// Gets runtime.
    #[inline]
    #[must_use]
    pub fn runtime(&self) -> &R {
        self.rt
    }

    /// Checks if timeout had fired.
    #[inline]
    #[must_use]
    pub fn is_timeout(&self) -> bool {
        self.is_timeout
    }

    /// Checks if handle is in the same polling cycle.
    ///
    /// # About Polling Cycle
    ///
    /// Channel controller may poll it's [`CircuitHandle`] multiple times within the same [`poll`](`std::future::Future::poll`) call.
    /// Implementers of [`CircuitHandle`] may do optimization (eg. not repolling channel) by using this flag.
    #[inline]
    #[must_use]
    pub fn is_same_poll(&self) -> bool {
        self.is_same_poll
    }

    /// Takes received cell destined to this handle.
    #[inline]
    pub fn take_cell(&mut self) -> Option<Cell> {
        let (cell, command) = self.cell.take()?;
        Some(Cell::new(
            CellHeader {
                command,
                circuit: self.circ_id.get(),
            },
            cell,
        ))
    }

    /// Checks if controller is ready to send cell.
    #[inline]
    #[must_use]
    pub fn send_ready(&self) -> bool {
        self.send_ready
    }
}

/// Builder for [`Handle`].
#[derive(Debug)]
pub struct HandleBuilder<'a, 'b, R> {
    /// Context.
    cx: Option<&'a mut Context<'b>>,

    /// Circuit ID.
    circ_id: Option<NonZeroU32>,

    /// Current time.
    time: Option<Instant>,

    /// Runtime.
    rt: Option<&'a R>,

    /// `true` if in the same poll cycle.
    is_same_poll: bool,

    /// `true` if timeout has been reached.
    is_timeout: bool,

    /// `true` if controller is ready to send cell.
    send_ready: bool,

    /// Cell that is received.
    cell: Option<(CellTy, u8)>,
}

impl<R> Default for HandleBuilder<'_, '_, R> {
    fn default() -> Self {
        Self {
            cx: None,
            circ_id: None,
            time: None,
            rt: None,
            is_same_poll: false,
            is_timeout: false,
            send_ready: false,
            cell: None,
        }
    }
}

impl<'a, 'b, R> HandleBuilder<'a, 'b, R> {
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

    /// Sets circuit ID. **REQUIRED**
    ///
    /// # Panics
    ///
    /// Panics if it has been set.
    #[inline]
    pub fn circ_id(&mut self, circ_id: NonZeroU32) -> &mut Self {
        assert!(self.circ_id.is_none(), "circ_id has already been set");
        self.circ_id = Some(circ_id);
        self
    }

    /// Sets current time. **REQUIRED**
    ///
    /// # Panics
    ///
    /// Panics if it has been set.
    #[inline]
    pub fn time(&mut self, time: Instant) -> &mut Self {
        assert!(self.time.is_none(), "time has already been set");
        self.time = Some(time);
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

    /// Marks in same poll cycle.
    #[inline]
    pub fn is_same_poll(&mut self, v: bool) -> &mut Self {
        self.is_same_poll = v;
        self
    }

    /// Marks timeout.
    #[inline]
    pub fn is_timeout(&mut self, v: bool) -> &mut Self {
        self.is_timeout = v;
        self
    }

    /// Marks ready to send cell.
    #[inline]
    pub fn send_ready(&mut self, v: bool) -> &mut Self {
        self.send_ready = v;
        self
    }

    /// Sets cell to be received.
    ///
    /// # Panics
    ///
    /// Panics if it has been set.
    #[inline]
    pub fn cell(&mut self, cell: Cell) -> &mut Self {
        assert!(self.cell.is_none(), "cell has already been set");
        self.cell = Some((cell.data, cell.header.command));
        self
    }

    /// Builds [`Handle`].
    ///
    /// # Panics
    ///
    /// Panics if any of the required fields are not set.
    #[inline]
    #[must_use]
    pub fn build(&mut self) -> Handle<'a, 'b, R> {
        Handle {
            cx: self.cx.take().expect(REQ_MSG),
            circ_id: self.circ_id.take().expect(REQ_MSG),
            time: self.time.take().expect(REQ_MSG),
            rt: self.rt.take().expect(REQ_MSG),
            cell: self.cell.take(),
            is_same_poll: self.is_same_poll,
            is_timeout: self.is_timeout,
            send_ready: self.send_ready,
            _phantom: PhantomData,
        }
    }
}

/// Return value of [`CircuitHandle::handle`].
#[derive(Debug)]
#[must_use = "handle return value must be returned"]
pub struct Return {
    /// Set this to [`Some`] to start destroying this circuit.
    ///
    /// After shutdown, handle will be dropped.
    pub destroy: Option<DestroyReason>,

    /// Set or reset timeout.
    ///
    /// If set to [`None`], it cancels the current timeout.
    /// Keep setting it to ensure timeout is not cancelled.
    pub timeout: Option<Instant>,

    /// Cell to be send.
    cell: Option<(CellTy, u8)>,

    #[cfg(debug_assertions)]
    circ_id: Option<NonZeroU32>,

    _phantom: PhantomData<*mut u8>,
}

impl Cachable for Return {
    #[inline]
    fn cache<C: ?Sized + CellCache>(mut self, c: &C) {
        if let Some((t, _)) = self.cell.take() {
            c.discard(t);
        }
    }
}

impl Return {
    /// Creates new [`Return`].
    #[inline]
    pub fn new<R>(handle: &Handle<R>) -> Self {
        let _ = handle;

        Self {
            destroy: None,
            timeout: None,
            cell: None,
            #[cfg(debug_assertions)]
            circ_id: handle.send_ready.then_some(handle.circ_id),
            _phantom: PhantomData,
        }
    }

    /// Marks handler for shutdown.
    #[inline]
    pub fn shutdown(self) -> Self {
        self.shutdown_with_reason(DestroyReason::None)
    }

    /// Marks handler for shutdown with given reason.
    #[inline]
    pub fn shutdown_with_reason(mut self, reason: DestroyReason) -> Self {
        self.destroy = Some(reason);
        self
    }

    /// Sets timeout for handler.
    #[inline]
    pub fn with_timeout(mut self, timeout: Instant) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Sets cell to be send.
    ///
    /// **NOTE: DO NOT** set this unless [`Handle::send_ready`] returns [`true`]!
    /// Sending cell when controller is not ready will cause warning and the cell will be dropped.
    #[inline]
    pub fn set_cell(&mut self, cell: Cell) {
        #[cfg(debug_assertions)]
        if let id = self.circ_id.map_or_default(Into::into)
            && cell.header.circuit != id
        {
            warn!(
                "Circuit ID to be send mismatch! This might be a bug. (expected: {}, got: {})",
                id, cell.header.circuit
            );
        }

        self.set_raw_cell(cell.header.command, cell.data);
    }

    /// Sets raw cell to be send.
    ///
    /// **NOTE: DO NOT** set this unless [`Handle::send_ready`] returns [`true`]!
    /// Sending cell when controller is not ready will cause warning and the cell will be dropped.
    #[inline]
    pub fn set_raw_cell(&mut self, command: u8, cell: CellTy) {
        debug_assert!(self.circ_id.is_some(), "Circuit is not ready to send cell!");

        self.cell = Some((cell, command));
    }

    /// Sets cell to be send.
    ///
    /// This is a convenience method around [`Self::set_cell`].
    #[inline]
    pub fn with_cell(mut self, cell: Cell) -> Self {
        self.set_cell(cell);
        self
    }

    /// Sets raw cell to be send.
    ///
    /// This is a convenience method around [`Self::set_raw_cell`].
    #[inline]
    pub fn with_raw_cell(mut self, command: u8, cell: CellTy) -> Self {
        self.set_raw_cell(command, cell);
        self
    }

    #[inline]
    pub fn take_cell(&mut self) -> Option<(CellTy, u8)> {
        self.cell.take()
    }
}

/// Shutdown handle arguments.
///
/// Used as argument of [`ChannelHandle::shutdown`].
pub struct ShutdownHandle<'a, 'b, R, E> {
    /// Context.
    cx: &'a mut Context<'b>,

    /// Current time.
    time: Instant,

    /// Runtime.
    rt: &'a R,

    /// Shutdown cause.
    ty: ShutdownCause<'a, E>,

    _phantom: PhantomData<*mut u8>,
}

/// Shutdown cause.
#[derive(Debug)]
#[non_exhaustive]
pub enum ShutdownCause<'a, E> {
    /// Error happened.
    Error(&'a E),
    /// Unknown error happened.
    UnknownError(&'a (dyn 'static + Error)),
    /// Socket unexpectedly closed.
    SocketClosed,
    /// Circuit destroyed by remote.
    RemoteDestroyed(Option<DestroyReason>),
    /// Circuit destroyed by self.
    SelfDestroyed(DestroyReason),
}

impl<'a, E> ShutdownCause<'a, E> {
    /// Reborrow.
    #[inline]
    #[must_use]
    pub fn reborrow(&self) -> ShutdownCause<'_, E> {
        match *self {
            Self::Error(e) => ShutdownCause::Error(e),
            Self::UnknownError(e) => ShutdownCause::UnknownError(e),
            Self::SocketClosed => ShutdownCause::SocketClosed,
            Self::RemoteDestroyed(v) => ShutdownCause::RemoteDestroyed(v),
            Self::SelfDestroyed(v) => ShutdownCause::SelfDestroyed(v),
        }
    }

    /// Cast error type.
    #[inline]
    #[must_use]
    pub fn cast<E2>(self) -> ShutdownCause<'a, E2>
    where
        E: 'static + Error,
        E2: 'static + Error,
    {
        match self {
            Self::Error(e) => match (e as &dyn Error).downcast_ref::<E2>() {
                Some(e) => ShutdownCause::Error(e),
                None => ShutdownCause::UnknownError(e),
            },
            Self::UnknownError(e) => match e.downcast_ref::<E2>() {
                Some(e) => ShutdownCause::Error(e),
                None => ShutdownCause::UnknownError(e),
            },
            Self::SocketClosed => ShutdownCause::SocketClosed,
            Self::RemoteDestroyed(v) => ShutdownCause::RemoteDestroyed(v),
            Self::SelfDestroyed(v) => ShutdownCause::SelfDestroyed(v),
        }
    }
}

impl<'b, R, E> ShutdownHandle<'_, 'b, R, E> {
    /// Gets async context.
    #[inline]
    #[must_use]
    pub fn cx(&mut self) -> &mut Context<'b> {
        self.cx
    }

    /// Gets current time.
    #[inline]
    #[must_use]
    pub fn time(&self) -> Instant {
        self.time
    }

    /// Gets runtime.
    #[inline]
    #[must_use]
    pub fn runtime(&self) -> &R {
        self.rt
    }

    /// Gets shutdown cause.
    #[inline]
    #[must_use]
    pub fn cause(&self) -> ShutdownCause<'_, E> {
        self.ty.reborrow()
    }
}

/// [`ShutdownHandle`] builder.
#[must_use]
pub struct ShutdownHandleBuilder<'a, 'b, R, E> {
    /// Context.
    cx: Option<&'a mut Context<'b>>,

    /// Current time.
    time: Option<Instant>,

    /// Runtime.
    rt: Option<&'a R>,

    /// Shutdown type.
    ty: Option<ShutdownCause<'a, E>>,

    built: bool,

    _phantom: PhantomData<*mut u8>,
}

impl<R, E> Default for ShutdownHandleBuilder<'_, '_, R, E> {
    fn default() -> Self {
        Self {
            cx: None,
            time: None,
            rt: None,
            ty: None,
            built: false,
            _phantom: PhantomData,
        }
    }
}

impl<'a, 'b, R, E> ShutdownHandleBuilder<'a, 'b, R, E> {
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

    /// Sets current time. **REQUIRED**
    ///
    /// # Panics
    ///
    /// Panics if it has been set.
    #[inline]
    pub fn time(&mut self, time: Instant) -> &mut Self {
        assert!(self.time.is_none(), "time has already been set");
        self.time = Some(time);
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

    /// Sets shutdown cause. **REQUIRED**
    ///
    /// # Panics
    ///
    /// Panics if it has been set.
    #[inline]
    pub fn cause(&mut self, ty: ShutdownCause<'a, E>) -> &mut Self {
        assert!(self.ty.is_none(), "shutdown cause has already been set");
        self.ty = Some(ty);
        self
    }

    /// Builds [`Handle`].
    ///
    /// Builder **should not** be reused afterwards.
    ///
    /// # Panics
    ///
    /// Panics if any of the required fields is not set.
    #[inline]
    #[must_use]
    pub fn build(&mut self) -> ShutdownHandle<'a, 'b, R, E> {
        assert!(!self.built, "builder must not be reused");
        self.built = true;

        ShutdownHandle {
            cx: self.cx.take().expect(REQ_MSG),
            time: self.time.take().expect(REQ_MSG),
            rt: self.rt.take().expect(REQ_MSG),
            ty: self.ty.take().expect(REQ_MSG),
            _phantom: PhantomData,
        }
    }
}

static REQ_MSG: &str = "required field is not set";
