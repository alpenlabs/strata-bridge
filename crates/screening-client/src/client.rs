//! [`ScreeningClient`]: building it from the node's configuration, and asking the sidecar.

use std::time::Duration;

use algebra::retry::{Strategy, retry_with};
use anyhow::{Context, bail, ensure};
use async_trait::async_trait;
use bitcoin::Network;
use jsonrpsee::{
    core::ClientError,
    http_client::{HeaderMap, HeaderValue, HttpClient, HttpClientBuilder},
};
use strata_bridge_exec::sidecar_hook::SidecarHook;
use strata_bridge_screening_api::{
    Action, Assessment, AssessmentRequest, Decision, DepositRequest, WithdrawalRequest,
    rpc::ScreeningApiClient, unix_ms,
};
use tracing::{debug, info, warn};
use url::{Host, Url};

use crate::ScreeningSidecarConfig;

/// Wait between two calls for the same request.
const RETRY_DELAY: Duration = Duration::from_secs(2);

/// Calls repeated for one request before giving up. With [`RETRY_DELAY`] this gives the sidecar at
/// least a minute to screen the parties.
const MAX_RETRIES: usize = 30;

/// Longest lifetime of an answer that the client accepts, in milliseconds. This cap stops a faulty
/// service from issuing a long-lived grant.
const MAX_ASSESSMENT_TTL_MS: u64 = 300_000;

/// Why one call to the sidecar gave no decision.
#[derive(Debug, thiserror::Error)]
enum NoDecision {
    #[error("the call failed: {0:?}")]
    Call(#[from] ClientError),
    #[error("the answer is stale or for another request")]
    Unusable,
    #[error("the sidecar deferred: {0:?}")]
    Deferred(String),
}

/// Asks the screening sidecar whether this node may take an action.
#[derive(Debug)]
pub struct ScreeningClient {
    http: HttpClient,
    /// [`RETRY_DELAY`], except in tests, which retry faster against a real server.
    retry_delay: Duration,
}

impl ScreeningClient {
    /// Builds the client for `config`, or returns `None` when the sidecar is disabled. Validates
    /// the configuration and reads the token; does not contact the service. Logs which of the two
    /// it is, since a missing or misspelled section also means disabled.
    ///
    /// A missing token is accepted only when the node runs in `dev` mode off mainnet.
    pub fn from_config(
        config: &ScreeningSidecarConfig,
        network: Network,
        dev: bool,
    ) -> anyhow::Result<Option<Self>> {
        let ScreeningSidecarConfig::Enabled {
            endpoint,
            token_env,
            request_timeout,
        } = config
        else {
            info!("screening sidecar disabled; deposits and withdrawals are not screened");
            return Ok(None);
        };
        ensure!(
            (Duration::from_millis(1)..=Duration::from_secs(300)).contains(request_timeout),
            "screening sidecar request_timeout must be between 1 ms and 300 s"
        );
        let endpoint = parse_endpoint(endpoint)?;

        let mut headers = HeaderMap::new();
        match token_env {
            Some(name) => {
                // The error never carries the variable's value.
                let token = std::env::var(name)
                    .ok()
                    .filter(|token| !token.is_empty())
                    .with_context(|| {
                        format!(
                            "screening sidecar token variable {name} is missing, empty or not \
                             valid Unicode"
                        )
                    })?;
                let mut value = HeaderValue::from_str(&format!("Bearer {token}"))
                    .context("invalid screening sidecar token")?;
                value.set_sensitive(true);
                headers.insert("authorization", value);
            }
            None if network == Network::Bitcoin => {
                bail!("the screening sidecar requires token_env on mainnet")
            }
            None if !dev => {
                bail!(
                    "the screening sidecar requires token_env unless the node runs with dev = true"
                )
            }
            None => warn!("screening sidecar authentication is off (dev mode, no token_env)"),
        }

        let http = HttpClientBuilder::default()
            .request_timeout(*request_timeout)
            .max_response_size(64 * 1024)
            .set_headers(headers)
            .build(endpoint.as_str())?;
        info!(
            %endpoint,
            "screening sidecar enabled; new deposits and assigned withdrawals wait for its decision"
        );
        Ok(Some(Self {
            http,
            retry_delay: RETRY_DELAY,
        }))
    }

    /// Asks the sidecar about `action` until it decides. Returns [`Decision::Defer`] once the
    /// retries run out.
    async fn decide(&self, action: Action) -> Decision {
        let request = AssessmentRequest::new(action);
        let request_id = request.id();
        let strategy = Strategy::fixed_delay(self.retry_delay)
            .with_max_retries(MAX_RETRIES)
            .on_retry(move |error, _, _| match error {
                NoDecision::Deferred(_) => debug!(%request_id, %error, "asking again"),
                _ => {
                    warn!(%request_id, %error, "no usable answer from the screening sidecar; asking again")
                }
            });

        let http = self.http.clone();
        let call = request.clone();
        let assessment = retry_with(strategy, move || assess(http.clone(), call.clone())).await;
        match assessment {
            Ok(Assessment {
                decision, reason, ..
            }) => {
                if decision == Decision::Decline {
                    warn!(%request_id, ?reason, action = ?request.action, "screening sidecar declined");
                }
                decision
            }
            // Each retried call is already logged, and the executor logs that the action waits.
            Err(_) => Decision::Defer,
        }
    }
}

#[async_trait]
impl SidecarHook for ScreeningClient {
    async fn deposit_participation(&self, request: &DepositRequest) -> Decision {
        self.decide(Action::DepositRequest(request.clone())).await
    }

    async fn withdrawal_fulfillment(&self, request: &WithdrawalRequest) -> Decision {
        self.decide(Action::WithdrawalRequest(request.clone()))
            .await
    }
}

/// Calls the sidecar once. Only a decision that counts for `request` is a success.
async fn assess(http: HttpClient, request: AssessmentRequest) -> Result<Assessment, NoDecision> {
    let assessment = http.assess(request.clone()).await?;
    if !assessment.valid_for(&request, unix_ms(), MAX_ASSESSMENT_TTL_MS) {
        return Err(NoDecision::Unusable);
    }
    if assessment.decision == Decision::Defer {
        return Err(NoDecision::Deferred(assessment.reason));
    }
    Ok(assessment)
}

/// Parses the sidecar's URL, which must use HTTPS unless it is a loopback address.
fn parse_endpoint(endpoint: &str) -> anyhow::Result<Url> {
    let endpoint = Url::parse(endpoint).context("invalid screening sidecar URL")?;
    ensure!(
        matches!(endpoint.scheme(), "http" | "https")
            && endpoint.username().is_empty()
            && endpoint.password().is_none()
            && endpoint.query().is_none()
            && endpoint.fragment().is_none(),
        "screening sidecar URL must be HTTP(S), without embedded credentials, query or fragment"
    );
    let is_loopback = match endpoint.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(name)) => name == "localhost",
        None => false,
    };
    ensure!(
        endpoint.scheme() == "https" || is_loopback,
        "remote screening sidecar URL requires HTTPS"
    );
    Ok(endpoint)
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use bitcoin::{Amount, Txid, hashes::Hash};
    use bitcoin_bosd::Descriptor;
    use jsonrpsee::{
        server::{RpcModule, Server, ServerHandle},
        types::ErrorObjectOwned,
    };

    use super::*;

    /// Cargo sets this variable for every test, so it can stand in for the token.
    const SET_VARIABLE: &str = "CARGO_PKG_NAME";

    fn config(endpoint: &str, token_env: Option<&str>) -> ScreeningSidecarConfig {
        ScreeningSidecarConfig::Enabled {
            endpoint: endpoint.into(),
            token_env: token_env.map(str::to_owned),
            request_timeout: Duration::from_secs(1),
        }
    }

    fn config_error(config: ScreeningSidecarConfig, network: Network, dev: bool) -> String {
        ScreeningClient::from_config(&config, network, dev)
            .unwrap_err()
            .to_string()
    }

    fn deposit() -> DepositRequest {
        DepositRequest {
            drt_txid: Txid::all_zeros(),
            drt_vout: 1,
            amount: Amount::from_sat(1),
        }
    }

    fn withdrawal() -> WithdrawalRequest {
        WithdrawalRequest {
            deposit_idx: 7,
            assignee: 0,
            deadline: 1_000,
            amount: Amount::from_sat(1),
            operator_fee: Amount::ZERO,
            destination: Descriptor::new_p2wpkh(&[1; 20]),
        }
    }

    /// A sidecar that answers its n-th call, counted from 0, with `answer(n, request)`. Returns a
    /// client for it that retries fast, and the number of calls.
    async fn sidecar(
        answer: impl Fn(usize, &AssessmentRequest) -> Result<Assessment, ErrorObjectOwned>
        + Send
        + Sync
        + 'static,
    ) -> (ScreeningClient, Arc<AtomicUsize>, ServerHandle) {
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = calls.clone();
        let server = Server::builder().build("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", server.local_addr().unwrap());
        let mut module = RpcModule::new(());
        module
            .register_method("screening_assess", move |params, _, _| {
                let request: AssessmentRequest = params.one().unwrap();
                answer(counted.fetch_add(1, Ordering::SeqCst), &request)
            })
            .unwrap();
        let mut client =
            ScreeningClient::from_config(&config(&endpoint, None), Network::Regtest, true)
                .unwrap()
                .unwrap();
        client.retry_delay = Duration::from_millis(1);
        (client, calls, server.start(module))
    }

    fn assessment(request: &AssessmentRequest, decision: Decision, lifetime_ms: u64) -> Assessment {
        let now = unix_ms();
        Assessment {
            request_id: request.id(),
            decision,
            reason: "test".into(),
            assessed_at_ms: now,
            expires_at_ms: now + lifetime_ms,
        }
    }

    #[test]
    fn a_remote_sidecar_requires_https() {
        for accepted in [
            "http://127.0.0.1:8099",
            "http://[::1]:8099",
            "http://localhost:8099",
            "https://192.0.2.10:8099",
        ] {
            assert!(parse_endpoint(accepted).is_ok(), "{accepted}");
        }
        for rejected in [
            "http://192.0.2.10:8099",
            "ftp://127.0.0.1:8099",
            "https://user:secret@sidecar.example",
            "https://sidecar.example/?key=abc",
        ] {
            assert!(parse_endpoint(rejected).is_err(), "{rejected}");
        }
    }

    #[test]
    fn a_disabled_config_builds_no_client() {
        let disabled = ScreeningSidecarConfig::Disabled;
        let client = ScreeningClient::from_config(&disabled, Network::Bitcoin, false);
        assert!(client.unwrap().is_none());
    }

    #[test]
    fn a_token_is_required_except_in_dev_mode_off_mainnet() {
        let without = config("http://127.0.0.1:8099", None);
        assert!(config_error(without.clone(), Network::Regtest, false).contains("dev = true"));
        assert!(config_error(without.clone(), Network::Bitcoin, true).contains("on mainnet"));
        assert!(ScreeningClient::from_config(&without, Network::Signet, true).is_ok());

        let with = config("http://127.0.0.1:8099", Some(SET_VARIABLE));
        assert!(ScreeningClient::from_config(&with, Network::Bitcoin, false).is_ok());
        let unset = config("http://127.0.0.1:8099", Some("BRIDGE_TEST_UNSET_VARIABLE"));
        assert!(config_error(unset, Network::Regtest, true).contains("BRIDGE_TEST_UNSET_VARIABLE"));
    }

    #[test]
    fn an_out_of_range_timeout_is_rejected() {
        for timeout in [Duration::ZERO, Duration::from_secs(301)] {
            let config = ScreeningSidecarConfig::Enabled {
                endpoint: "http://127.0.0.1:8099".into(),
                token_env: None,
                request_timeout: timeout,
            };
            assert!(config_error(config, Network::Regtest, true).contains("request_timeout"));
        }
    }

    /// Each question reaches the sidecar as its own action, and its answer comes back at once.
    #[tokio::test]
    async fn both_questions_are_asked_and_answered() {
        for answer in [Decision::Proceed, Decision::Decline] {
            let (client, calls, _server) = sidecar(move |call, request| {
                let expected = if call == 0 {
                    Action::DepositRequest(deposit())
                } else {
                    Action::WithdrawalRequest(withdrawal())
                };
                assert_eq!(request.action, expected);
                Ok(assessment(request, answer, 1_000))
            })
            .await;
            assert_eq!(client.deposit_participation(&deposit()).await, answer);
            assert_eq!(client.withdrawal_fulfillment(&withdrawal()).await, answer);
            assert_eq!(calls.load(Ordering::SeqCst), 2);
        }
    }

    /// An error, an expired answer, an answer to another request and a `Defer` all decide nothing.
    #[tokio::test]
    async fn the_sidecar_is_asked_again_until_it_decides() {
        let (client, calls, _server) = sidecar(|call, request| match call {
            0 => Err(ErrorObjectOwned::owned(-32001, "busy", None::<()>)),
            1 => Ok(assessment(request, Decision::Proceed, 0)),
            2 => {
                let other = AssessmentRequest::new(Action::WithdrawalRequest(withdrawal()));
                Ok(assessment(&other, Decision::Proceed, 1_000))
            }
            3 => Ok(assessment(request, Decision::Defer, 1_000)),
            _ => Ok(assessment(request, Decision::Decline, 1_000)),
        })
        .await;
        let decision = client.deposit_participation(&deposit()).await;
        assert_eq!(decision, Decision::Decline);
        assert_eq!(calls.load(Ordering::SeqCst), 5);
    }

    #[tokio::test]
    async fn the_client_defers_once_the_retries_run_out() {
        let (client, calls, _server) =
            sidecar(|_, request| Ok(assessment(request, Decision::Defer, 1_000))).await;
        let decision = client.deposit_participation(&deposit()).await;
        assert_eq!(decision, Decision::Defer);
        assert_eq!(calls.load(Ordering::SeqCst), MAX_RETRIES + 1);
    }
}
