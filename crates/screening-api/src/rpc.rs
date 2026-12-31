//! The JSON-RPC method `screening_assess`.
//!
//! The server side (`ScreeningApiServer`, implemented by a screening service) is always generated;
//! the `client` feature adds `ScreeningApiClient` for the bridge, as in the bridge's own RPC crate.

use jsonrpsee::{core::RpcResult, proc_macros::rpc};

use crate::{Assessment, AssessmentRequest};

/// `screening_assess`: the bridge sends one request, the service returns its assessment.
#[cfg_attr(not(feature = "client"), rpc(server, namespace = "screening"))]
#[cfg_attr(feature = "client", rpc(server, client, namespace = "screening"))]
pub trait ScreeningApi {
    /// Answers one request.
    #[method(name = "assess")]
    async fn assess(&self, request: AssessmentRequest) -> RpcResult<Assessment>;
}

#[cfg(test)]
mod tests {
    use jsonrpsee::core::async_trait;

    use super::*;

    struct Unreachable;

    #[async_trait]
    impl ScreeningApiServer for Unreachable {
        async fn assess(&self, _request: AssessmentRequest) -> RpcResult<Assessment> {
            unreachable!("only the method name is checked")
        }
    }

    /// Deployed bridges and services call this exact name. A change here is a protocol change.
    #[test]
    fn the_method_is_screening_assess() {
        let module = Unreachable.into_rpc();
        assert_eq!(
            module.method_names().collect::<Vec<_>>(),
            ["screening_assess"]
        );
    }
}
