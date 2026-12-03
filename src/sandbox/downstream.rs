//! Downstream response.

use {
    crate::{
        body::Body, downstream::DownstreamResponse, error::Error,
        sandbox::async_item::PendingResponse,
    },
    hyper::http::response::Response,
    tokio::sync::mpsc::{OwnedPermit, Sender, error::TrySendError},
};

/// Downstream response states.
///
/// See [`Sandbox::set_downstream_response_sender`][set] and
/// [`Sandbox::send_downstream_response`][send] for more information.
///
/// [send]: struct.Sandbox.html#method.send_downstream_response
/// [set]: struct.Sandbox.html#method.set_downstream_response_sender
pub enum DownstreamResponseState {
    /// A channel has been opened, but no response has been sent yet.
    Unsent(Sender<DownstreamResponse>),
    /// The guest has initiated a proxy to Pushpin; the response will come from there.
    HandingOffToPushpin,
    /// The guest has initiated a proxy to a Backend; the response will come from there.
    HandingOffToBackend,
    /// A response has already been sent downstream.
    Sent,
}

impl DownstreamResponseState {
    /// Open a channel to send a [`Response`][resp] downstream, given a [`oneshot::Sender`][sender].
    ///
    /// [resp]: https://docs.rs/http/latest/http/response/struct.Response.html
    /// [sender]: https://docs.rs/tokio/latest/tokio/sync/oneshot/struct.Sender.html
    pub fn new(sender: Sender<DownstreamResponse>) -> Self {
        DownstreamResponseState::Unsent(sender)
    }

    pub fn is_unsent(&self) -> bool {
        matches!(self, Self::Unsent(_))
    }

    /// Send a [`Response`][resp] downstream.
    ///
    /// Yield an error if a response has already been sent.
    ///
    /// # Panics
    ///
    /// This method will panic if the associated receiver was dropped prematurely.
    ///
    /// [resp]: https://docs.rs/http/latest/http/response/struct.Response.html
    pub async fn send(&mut self, response: Response<Body>) -> Result<(), Error> {
        let Self::Unsent(sender) = self else {
            return Err(Error::DownstreamRespSending);
        };

        // Only 103 Early Hints responses are allowed to be sent by the guest.
        //
        // Other 1xx status codes are not allowed and generate an `InvalidArgument` error.
        if response.status().as_u16() == 103 {
            let _ = sender.send(DownstreamResponse::Http(response)).await;
            return Ok(());
        } else if response.status().is_informational() {
            return Err(Error::InvalidArgument);
        }

        // Mark this `DownstreamResponse` as having been sent, and match on the previous value.
        sender
            .send(DownstreamResponse::Http(response))
            .await
            .map_err(|_| ())
            .expect("response receiver is open");
        *self = Self::Sent;

        Ok(())
    }

    /// Ensure the downstream response sender is closed, and send the provided response if it
    /// isn't.
    pub fn send_close(&mut self, response: Response<Body>) {
        let Self::Unsent(sender) = self else {
            return;
        };

        let _ = sender.try_send(DownstreamResponse::Http(response));
        *self = Self::Sent;
    }

    pub async fn send_pending(&mut self, pending: PendingResponse) -> Result<(), Error> {
        let Self::Unsent(sender) = self else {
            return Err(Error::DownstreamRespSending);
        };

        // Send and transfer to `Sent`:
        sender
            .send(DownstreamResponse::Pending(pending.into()))
            .await
            .map_err(|_| ())
            .expect("response receiver is open");
        *self = Self::Sent;

        Ok(())
    }

    /// Hands the downstream request off with `handoff`, a `HandoffTo*`, in place of sending a
    /// response, moving to the matching `HandingOffTo*` state.
    ///
    /// This doesn't wait. If the channel is full, as it can be with early hints in it, the state
    /// stays unsent, and this gives back a [`PendingHandoff`] to wait for room and then pass to
    /// [`Self::complete_handoff`].
    ///
    /// Yield an error if a response has already been sent.
    ///
    /// # Panics
    ///
    /// This method will panic if the associated receiver was dropped prematurely.
    pub fn hand_off(
        &mut self,
        handoff: DownstreamResponse,
    ) -> Result<Option<PendingHandoff>, Error> {
        let Self::Unsent(sender) = self else {
            return Err(Error::DownstreamRespSending);
        };
        let next = Self::handing_off_to(&handoff);
        let pending = match sender.try_reserve() {
            Ok(permit) => {
                permit.send(handoff);
                None
            }
            Err(TrySendError::Full(())) => Some(PendingHandoff {
                sender: sender.clone(),
                handoff,
            }),
            Err(TrySendError::Closed(())) => panic!("response receiver is open"),
        };
        if pending.is_none() {
            *self = next;
        }
        Ok(pending)
    }

    /// Completes a handoff that [`Self::hand_off`] found no room for, now that there is.
    ///
    /// Fails if a response was sent, or another handoff made, in the meantime.
    pub fn complete_handoff(&mut self, reserved: ReservedHandoff) -> Result<(), Error> {
        if !self.is_unsent() {
            return Err(Error::DownstreamRespSending);
        }
        let ReservedHandoff { permit, handoff } = reserved;
        *self = Self::handing_off_to(&handoff);
        permit.send(handoff);
        Ok(())
    }

    /// The state after handing off with `handoff`.
    fn handing_off_to(handoff: &DownstreamResponse) -> Self {
        match handoff {
            DownstreamResponse::HandoffToPushpin(_) => Self::HandingOffToPushpin,
            DownstreamResponse::HandoffToBackend(_) => Self::HandingOffToBackend,
            DownstreamResponse::Http(_) | DownstreamResponse::Pending(_) => {
                unreachable!("not a handoff")
            }
        }
    }
}

/// A handoff waiting for room in the downstream response channel; see
/// [`DownstreamResponseState::hand_off`].
///
/// Waiting needs no access to the response state, which is only changed once there is room.
pub struct PendingHandoff {
    sender: Sender<DownstreamResponse>,
    handoff: DownstreamResponse,
}

impl PendingHandoff {
    /// Waits for room in the channel.
    ///
    /// # Panics
    ///
    /// This method will panic if the associated receiver was dropped prematurely.
    pub async fn reserve(self) -> ReservedHandoff {
        let permit = self
            .sender
            .reserve_owned()
            .await
            .map_err(|_| ())
            .expect("response receiver is open");
        ReservedHandoff {
            permit,
            handoff: self.handoff,
        }
    }
}

/// A handoff with room reserved for it, to pass to [`DownstreamResponseState::complete_handoff`].
pub struct ReservedHandoff {
    permit: OwnedPermit<DownstreamResponse>,
    handoff: DownstreamResponse,
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::handoff::HandoffInfo,
        tokio::sync::mpsc::{Receiver, channel},
    };

    fn handoff() -> DownstreamResponse {
        DownstreamResponse::HandoffToBackend(HandoffInfo {
            backend_name: "backend".to_owned(),
            request_info: None,
        })
    }

    /// A state whose channel is full of early hints, which leave it unsent.
    async fn full_of_early_hints() -> (DownstreamResponseState, Receiver<DownstreamResponse>) {
        let (sender, receiver) = channel(2);
        let mut state = DownstreamResponseState::new(sender);
        for _ in 0..2 {
            let hint = Response::builder().status(103).body(Body::empty()).unwrap();
            state.send(hint).await.unwrap();
        }
        assert!(state.is_unsent());
        (state, receiver)
    }

    #[tokio::test]
    async fn handoff_with_room_is_sent_at_once() {
        let (sender, mut receiver) = channel(2);
        let mut state = DownstreamResponseState::new(sender);
        assert!(state.hand_off(handoff()).unwrap().is_none());
        assert!(matches!(
            state,
            DownstreamResponseState::HandingOffToBackend
        ));
        assert!(matches!(
            receiver.recv().await,
            Some(DownstreamResponse::HandoffToBackend(_))
        ));
    }

    #[tokio::test]
    async fn handoff_after_early_hints_waits_for_room() {
        let (mut state, mut receiver) = full_of_early_hints().await;
        let pending = state.hand_off(handoff()).unwrap().expect("channel is full");
        // Nothing is handed off until there is room.
        assert!(state.is_unsent());

        assert!(matches!(
            receiver.recv().await,
            Some(DownstreamResponse::Http(_))
        ));
        let reserved = pending.reserve().await;
        state.complete_handoff(reserved).unwrap();
        assert!(matches!(
            state,
            DownstreamResponseState::HandingOffToBackend
        ));

        assert!(matches!(
            receiver.recv().await,
            Some(DownstreamResponse::Http(_))
        ));
        assert!(matches!(
            receiver.recv().await,
            Some(DownstreamResponse::HandoffToBackend(_))
        ));
    }

    #[tokio::test]
    async fn handoff_after_early_hints_fails_if_a_response_was_sent_meanwhile() {
        let (mut state, mut receiver) = full_of_early_hints().await;
        let pending = state.hand_off(handoff()).unwrap().expect("channel is full");
        receiver.recv().await.unwrap();
        let reserved = pending.reserve().await;
        state.send_close(Response::new(Body::empty()));
        assert!(matches!(
            state.complete_handoff(reserved),
            Err(Error::DownstreamRespSending)
        ));
    }
}
