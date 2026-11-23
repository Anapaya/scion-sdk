// Copyright 2026 Anapaya Systems
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Endhost API client for the endhost APIs of one group.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use endhost_api_client::client::EndhostApiClient;
use endhost_api_models::underlays::Underlays;
use futures::{FutureExt, StreamExt, future::BoxFuture, stream::FuturesUnordered};
use reqwest_connect_rpc::client::CrpcClientError;
use sciparse::{identifier::isd_asn::IsdAsn, segment::SegmentsPage};
use url::Url;

/// Endhost API client that fails over between the endhost APIs of one group.
///
/// The endhost APIs of one group offer the same data. The client sends each request to the current
/// endhost API first. The client also sends the request to the next endhost API in these cases:
///
/// - An endhost API returns an error.
/// - No endhost API answers within the failover timeout. The client keeps the slow request open,
///   because the slow endhost API can still answer first.
///
/// The client uses the first answer that succeeds. The endhost API that gives this answer becomes
/// the current endhost API. After the client has asked all endhost APIs, it waits for the open
/// requests.
///
/// The client does not enforce a request timeout. Make sure that each [`EndhostApiClient`] has a
/// timeout.
pub(crate) struct FailoverEndhostApiClient {
    apis: Vec<(Url, Arc<dyn EndhostApiClient>)>,
    failover_timeout: Duration,
    /// The index in `apis` of the current endhost API.
    current: AtomicUsize,
}

impl FailoverEndhostApiClient {
    /// Creates a client with `first` as the current endhost API.
    pub(crate) fn new(
        first: (Url, Arc<dyn EndhostApiClient>),
        others: impl IntoIterator<Item = (Url, Arc<dyn EndhostApiClient>)>,
        failover_timeout: Duration,
    ) -> Self {
        Self {
            apis: std::iter::once(first).chain(others).collect(),
            failover_timeout,
            current: AtomicUsize::new(0),
        }
    }

    /// Returns the URL of the current endhost API.
    pub(crate) fn current_url(&self) -> &Url {
        &self.apis[self.current.load(Ordering::Relaxed)].0
    }

    /// Returns the URLs of all endhost APIs of the client.
    pub(crate) fn urls(&self) -> impl Iterator<Item = &Url> {
        self.apis.iter().map(|(url, _)| url)
    }

    /// Sends `request` to the endhost APIs, starting with the current endhost API.
    async fn send<'a, T>(
        &'a self,
        request: impl Fn(&'a dyn EndhostApiClient) -> BoxFuture<'a, Result<T, CrpcClientError>>,
    ) -> Result<T, CrpcClientError> {
        let current = self.current.load(Ordering::Relaxed);
        let len = self.apis.len();
        let ask =
            |index: usize| request(self.apis[index].1.as_ref()).map(move |result| (index, result));

        let mut open = FuturesUnordered::new();
        open.push(ask(current));

        // Ask the next endhost API after an error or after the failover timeout.
        for next in (1..len).map(|offset| (current + offset) % len) {
            match tokio::time::timeout(self.failover_timeout, open.next()).await {
                Ok(Some((index, Ok(response)))) => {
                    self.current.store(index, Ordering::Relaxed);
                    return Ok(response);
                }
                Ok(Some((index, Err(error)))) => {
                    tracing::debug!(
                        endhost_api = %self.apis[index].0,
                        %error,
                        "Endhost API request failed, ask another endhost API"
                    );
                }
                Ok(None) => unreachable!("`open` holds at least one request in each iteration"),
                // The slow requests stay in `open`. The next request runs in parallel to them.
                Err(_) => {
                    tracing::debug!(
                        next_endhost_api = %self.apis[next].0,
                        timeout = ?self.failover_timeout,
                        "No endhost API answered in time, also ask the next endhost API"
                    );
                }
            }
            open.push(ask(next));
        }

        // Wait for the open requests after the client has asked all endhost APIs.
        while let Some((index, result)) = open.next().await {
            match result {
                Ok(response) => {
                    self.current.store(index, Ordering::Relaxed);
                    return Ok(response);
                }
                Err(error) if open.is_empty() => return Err(error),
                Err(error) => {
                    tracing::debug!(
                        endhost_api = %self.apis[index].0,
                        %error,
                        "Endhost API request failed, wait for the other open requests"
                    );
                }
            }
        }
        unreachable!("the loop returns the result of the last open request")
    }
}

#[async_trait::async_trait]
impl EndhostApiClient for FailoverEndhostApiClient {
    async fn list_underlays(&self, isd_as: IsdAsn) -> Result<Underlays, CrpcClientError> {
        self.send(|client| client.list_underlays(isd_as)).await
    }

    async fn list_segments(
        &self,
        src: IsdAsn,
        dst: IsdAsn,
        page_size: i32,
        page_token: String,
    ) -> Result<SegmentsPage, CrpcClientError> {
        // TODO(pagination): Send a request with a page token only to the endhost API that issued
        // the token, or start again at the first page after a failover.
        self.send(|client| client.list_segments(src, dst, page_size, page_token.clone()))
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// An endhost API client that counts its requests and gives a fixed result.
    struct FakeClient {
        outcome: Outcome,
        page_tokens: Mutex<Vec<String>>,
    }

    #[derive(Clone, Copy)]
    enum Outcome {
        Answer,
        AnswerAfter(Duration),
        /// Fails with an error whose source is the given name.
        Error(&'static str),
        NoAnswer,
    }

    impl FakeClient {
        fn new(outcome: Outcome) -> Arc<Self> {
            Arc::new(Self {
                outcome,
                page_tokens: Mutex::new(Vec::new()),
            })
        }

        fn requests(&self) -> usize {
            self.page_tokens.lock().unwrap().len()
        }

        async fn answer<T: Default>(&self, page_token: String) -> Result<T, CrpcClientError> {
            self.page_tokens.lock().unwrap().push(page_token);
            match self.outcome {
                Outcome::Answer => Ok(T::default()),
                Outcome::AnswerAfter(delay) => {
                    tokio::time::sleep(delay).await;
                    Ok(T::default())
                }
                Outcome::Error(name) => {
                    Err(CrpcClientError::ConnectionError {
                        context: "fake".into(),
                        source: name.into(),
                    })
                }
                Outcome::NoAnswer => std::future::pending().await,
            }
        }
    }

    #[async_trait::async_trait]
    impl EndhostApiClient for FakeClient {
        async fn list_underlays(&self, _isd_as: IsdAsn) -> Result<Underlays, CrpcClientError> {
            self.answer(String::new()).await
        }

        async fn list_segments(
            &self,
            _src: IsdAsn,
            _dst: IsdAsn,
            _page_size: i32,
            page_token: String,
        ) -> Result<SegmentsPage, CrpcClientError> {
            self.answer(page_token).await
        }
    }

    const FAILOVER_TIMEOUT: Duration = Duration::from_secs(3);
    /// The time that a slow endhost API needs after the failover timeout.
    const SLOW: Duration = Duration::from_secs(1);

    fn url(index: usize) -> Url {
        Url::parse(&format!("http://endhost-api-{index}.example.org")).unwrap()
    }

    fn failover_client(clients: &[Arc<FakeClient>]) -> FailoverEndhostApiClient {
        let mut apis = clients
            .iter()
            .enumerate()
            .map(|(i, client)| (url(i), client.clone() as Arc<dyn EndhostApiClient>));
        let first = apis.next().unwrap();
        FailoverEndhostApiClient::new(first, apis, FAILOVER_TIMEOUT)
    }

    fn list_underlays(
        client: &FailoverEndhostApiClient,
    ) -> impl Future<Output = Result<Underlays, CrpcClientError>> + '_ {
        client.list_underlays(IsdAsn::WILDCARD)
    }

    /// Returns the name of the fake endhost API whose error `result` holds.
    fn failed_endhost_api(result: Result<Underlays, CrpcClientError>) -> String {
        match result {
            Err(CrpcClientError::ConnectionError { source, .. }) => source.to_string(),
            Err(error) => panic!("expected the error of a fake endhost API, got {error:?}"),
            Ok(_) => panic!("expected an error"),
        }
    }

    #[tokio::test]
    async fn asks_only_the_current_endhost_api_if_it_answers() {
        let first = FakeClient::new(Outcome::Answer);
        let second = FakeClient::new(Outcome::Answer);
        let client = failover_client(&[first.clone(), second.clone()]);

        list_underlays(&client).await.unwrap();

        assert_eq!(first.requests(), 1);
        assert_eq!(second.requests(), 0);
        assert_eq!(client.current_url(), &url(0));
    }

    #[tokio::test]
    async fn keeps_the_endhost_api_that_answered_after_an_error() {
        let first = FakeClient::new(Outcome::Error("first"));
        let second = FakeClient::new(Outcome::Answer);
        let client = failover_client(&[first.clone(), second.clone()]);

        list_underlays(&client).await.unwrap();
        list_underlays(&client).await.unwrap();

        assert_eq!(first.requests(), 1);
        assert_eq!(second.requests(), 2);
        assert_eq!(client.current_url(), &url(1));
    }

    #[tokio::test(start_paused = true)]
    async fn asks_the_next_endhost_api_after_the_failover_timeout() {
        let first = FakeClient::new(Outcome::NoAnswer);
        let second = FakeClient::new(Outcome::Answer);
        let client = failover_client(&[first.clone(), second.clone()]);

        let start = tokio::time::Instant::now();
        list_underlays(&client).await.unwrap();

        assert_eq!(start.elapsed(), FAILOVER_TIMEOUT);
        assert_eq!(second.requests(), 1);
        assert_eq!(client.current_url(), &url(1));
    }

    #[tokio::test(start_paused = true)]
    async fn keeps_a_slow_endhost_api_that_answers_first() {
        let first = FakeClient::new(Outcome::AnswerAfter(FAILOVER_TIMEOUT + SLOW));
        let second = FakeClient::new(Outcome::NoAnswer);
        let client = failover_client(&[first.clone(), second.clone()]);

        let start = tokio::time::Instant::now();
        list_underlays(&client).await.unwrap();

        assert_eq!(start.elapsed(), FAILOVER_TIMEOUT + SLOW);
        assert_eq!(second.requests(), 1);
        assert_eq!(client.current_url(), &url(0));
    }

    #[tokio::test(start_paused = true)]
    async fn waits_for_a_slow_endhost_api_if_the_next_one_fails() {
        let first = FakeClient::new(Outcome::AnswerAfter(FAILOVER_TIMEOUT + SLOW));
        let second = FakeClient::new(Outcome::Error("second"));
        let client = failover_client(&[first.clone(), second.clone()]);

        let start = tokio::time::Instant::now();
        list_underlays(&client).await.unwrap();

        assert_eq!(start.elapsed(), FAILOVER_TIMEOUT + SLOW);
        assert_eq!(first.requests(), 1);
        assert_eq!(second.requests(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn asks_the_next_endhost_api_at_once_after_an_error() {
        let first = FakeClient::new(Outcome::Error("first"));
        let second = FakeClient::new(Outcome::Answer);
        let client = failover_client(&[first, second.clone()]);

        let start = tokio::time::Instant::now();
        list_underlays(&client).await.unwrap();

        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(second.requests(), 1);
    }

    #[tokio::test]
    async fn continues_with_the_first_endhost_api_after_the_last_one() {
        let first = FakeClient::new(Outcome::Answer);
        let second = FakeClient::new(Outcome::Answer);
        let third = FakeClient::new(Outcome::Error("third"));
        let client = failover_client(&[first.clone(), second.clone(), third.clone()]);
        client.current.store(2, Ordering::Relaxed);

        list_underlays(&client).await.unwrap();

        assert_eq!(third.requests(), 1);
        assert_eq!(first.requests(), 1);
        assert_eq!(second.requests(), 0);
        assert_eq!(client.current_url(), &url(0));
    }

    #[tokio::test]
    async fn returns_the_error_of_the_last_endhost_api_if_all_fail() {
        let first = FakeClient::new(Outcome::Error("first"));
        let second = FakeClient::new(Outcome::Error("second"));
        let client = failover_client(&[first.clone(), second.clone()]);

        assert_eq!(failed_endhost_api(list_underlays(&client).await), "second");
        assert_eq!(first.requests(), 1);
        assert_eq!(second.requests(), 1);
        assert_eq!(client.current_url(), &url(0));
    }

    #[tokio::test(start_paused = true)]
    async fn returns_the_error_of_a_single_endhost_api_at_once() {
        let only = FakeClient::new(Outcome::Error("only"));
        let client = failover_client(std::slice::from_ref(&only));

        let start = tokio::time::Instant::now();
        let result = list_underlays(&client).await;

        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(failed_endhost_api(result), "only");
        assert_eq!(only.requests(), 1);
        assert_eq!(client.current_url(), &url(0));
    }

    #[tokio::test(start_paused = true)]
    async fn asks_the_third_endhost_api_after_two_failover_timeouts() {
        let first = FakeClient::new(Outcome::NoAnswer);
        let second = FakeClient::new(Outcome::NoAnswer);
        let third = FakeClient::new(Outcome::Answer);
        let client = failover_client(&[first.clone(), second.clone(), third.clone()]);

        let start = tokio::time::Instant::now();
        list_underlays(&client).await.unwrap();

        assert_eq!(start.elapsed(), FAILOVER_TIMEOUT * 2);
        assert_eq!(first.requests(), 1);
        assert_eq!(second.requests(), 1);
        assert_eq!(third.requests(), 1);
        assert_eq!(client.current_url(), &url(2));
    }

    #[tokio::test(start_paused = true)]
    async fn waits_for_the_last_endhost_api_without_the_failover_timeout() {
        let only = FakeClient::new(Outcome::NoAnswer);
        let client = failover_client(&[only]);

        let result = tokio::time::timeout(FAILOVER_TIMEOUT * 2, list_underlays(&client)).await;

        assert!(
            result.is_err(),
            "the request must not stop at the failover timeout"
        );
    }

    #[tokio::test]
    async fn sends_the_same_segment_request_to_the_next_endhost_api() {
        let first = FakeClient::new(Outcome::Error("first"));
        let second = FakeClient::new(Outcome::Answer);
        let client = failover_client(&[first.clone(), second.clone()]);
        let src = "1-ff00:0:110".parse().unwrap();
        let dst = "1-ff00:0:111".parse().unwrap();

        client
            .list_segments(src, dst, 128, String::new())
            .await
            .unwrap();

        assert_eq!(*first.page_tokens.lock().unwrap(), [""]);
        assert_eq!(*second.page_tokens.lock().unwrap(), [""]);
    }
}
