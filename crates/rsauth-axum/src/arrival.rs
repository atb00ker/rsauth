//! Requests whose body is still on its way. The auth routes run on tasks of their own, so that a
//! change is finished also when nobody waits for its answer any more. Until the body has arrived
//! there is nothing to finish: the task then ends with the wait for it, and gives back the body,
//! its memory and the connection.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::Request;
use axum::http::StatusCode;
use http_body::{Frame, SizeHint};
use tokio::task::AbortHandle;

use crate::error::HttpError;

/// How long a route waits for the whole request body.
const BODY_DEADLINE: Duration = Duration::from_secs(60);

/// The output of `reading`, which reads a request body, or `408` when the body has not arrived
/// within [`BODY_DEADLINE`]. Every body that rsauth reads is read under it.
pub(crate) async fn in_time<F: Future>(reading: F) -> Result<F::Output, HttpError> {
    tokio::time::timeout(BODY_DEADLINE, reading)
        .await
        .map_err(|_| {
            HttpError::transport(
                StatusCode::REQUEST_TIMEOUT,
                "Request body was not received in time.",
                "REQUEST_TIMEOUT",
            )
        })
}

/// What happened first to a request. Only the first outcome counts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outcome {
    /// The whole body arrived, or nothing reads it: the request runs to its end.
    Arrived,
    /// Nobody waits for the answer any more: the request does not run.
    GivenUp,
}

/// Whether the body of one request arrived before the wait for its answer ended.
#[derive(Clone, Debug, Default)]
pub(crate) struct Arrival(Arc<OnceLock<Outcome>>);

impl Arrival {
    /// `request` with a body that tells the returned arrival when it is complete.
    pub(crate) fn watch(request: Request) -> (Request, Self) {
        let arrival = Self::default();
        if request.body().is_end_stream() {
            arrival.settle(Outcome::Arrived);
            return (request, arrival);
        }
        let request = request.map(|body| {
            Body::new(Arriving {
                body,
                arrival: arrival.clone(),
            })
        });
        (request, arrival)
    }

    /// Ends `task` when the returned value is dropped before the body has arrived.
    pub(crate) fn needed_by(self, task: AbortHandle) -> Wait {
        Wait {
            arrival: self,
            task,
        }
    }

    /// Whether `outcome` is the one that counts.
    fn settle(&self, outcome: Outcome) -> bool {
        *self.0.get_or_init(|| outcome) == outcome
    }
}

/// Held by whoever waits for the answer.
pub(crate) struct Wait {
    arrival: Arrival,
    task: AbortHandle,
}

impl Drop for Wait {
    fn drop(&mut self) {
        if self.arrival.settle(Outcome::GivenUp) {
            self.task.abort();
        }
    }
}

/// A request body that settles its [`Arrival`] at its end, or when it is dropped unread.
struct Arriving {
    body: Body,
    arrival: Arrival,
}

impl HttpBody for Arriving {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let frame = ready!(Pin::new(&mut self.body).poll_frame(context));
        if frame.is_none() && !self.arrival.settle(Outcome::Arrived) {
            // The task is about to end: its request must not start to run meanwhile.
            return Poll::Ready(Some(Err(axum::Error::new("the request was given up"))));
        }
        Poll::Ready(frame)
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl Drop for Arriving {
    fn drop(&mut self) {
        self.arrival.settle(Outcome::Arrived);
    }
}
