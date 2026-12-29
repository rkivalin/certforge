pub mod dns01;
pub mod http01;
pub mod tls_alpn01;

use std::time::Duration;

use crate::acme::ChallengeInfo;
use crate::error::Result;

/// A challenge solver that can present and clean up ACME challenges.
#[async_trait::async_trait]
pub trait Solver: Send + Sync {
    /// Present a challenge to make it available for ACME validation. A solver
    /// that listens fails when it can bind none of its addresses, and tries
    /// them again at the next challenge.
    async fn present(&self, challenge: &ChallengeInfo) -> Result<()>;

    /// Clean up a challenge after validation (success or failure). One that
    /// isn't presented, or only in part, is no error.
    async fn cleanup(&self, challenge: &ChallengeInfo) -> Result<()>;

    /// Present the challenges of an order that are this solver's. After an
    /// error, any of them may be presented or not: clean up all of them.
    async fn present_all(&self, challenges: &[ChallengeInfo]) -> Result<()> {
        for challenge in challenges {
            self.present(challenge).await?;
        }
        Ok(())
    }

    /// Clean up the challenges that `present_all` was given, whether or not it
    /// succeeded. What fails is logged, and the rest goes on.
    async fn cleanup_all(&self, challenges: &[ChallengeInfo]) {
        for challenge in challenges {
            if let Err(e) = self.cleanup(challenge).await {
                tracing::warn!(identifier = %challenge.identifier, error = %e, "failed to clean up challenge");
            }
        }
    }

    /// Propagation delay to wait after presenting challenges.
    /// Returns None for solvers that don't need a delay (HTTP-01, TLS-ALPN-01).
    fn propagation_delay(&self) -> Option<Duration> {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::net::{SocketAddr, TcpListener, TcpStream};

    use super::*;
    use http01::{Http01StandaloneSolver, Http01WebrootSolver};
    use tls_alpn01::TlsAlpn01Solver;
    use tls_alpn01::tests::{challenge, free, free_address};

    type New = fn(Vec<SocketAddr>) -> Box<dyn Solver>;

    /// The solvers that listen, each with two addresses of its own.
    fn servers(host: u8) -> [(&'static str, New, [SocketAddr; 2]); 2] {
        let addresses = |host| [free_address(host), free_address(host + 1)];
        [
            (
                "HTTP-01",
                |listen| Box::new(Http01StandaloneSolver::new(listen)),
                addresses(host),
            ),
            (
                "TLS-ALPN-01",
                |listen| Box::new(TlsAlpn01Solver::new(listen)),
                addresses(host + 2),
            ),
        ]
    }

    #[tokio::test]
    async fn fails_when_a_server_binds_no_address() {
        let challenge = challenge("test.example.com");
        for (kind, new, listen) in servers(10) {
            let solver = new(listen.to_vec());
            let held = listen.map(|address| TcpListener::bind(address).unwrap());
            let Err(error) = solver.present(&challenge).await else {
                panic!("{kind} presents a challenge that nothing serves");
            };
            let cause = "Address already in use (os error 98)";
            let [first, second] = listen;
            let expected = format!(
                "solver error: {kind} failed to bind any address: \
                 {first}: {cause}, {second}: {cause}"
            );
            assert_eq!(error.to_string(), expected);

            held.into_iter().for_each(free);
            let result = solver.present(&challenge).await;
            result.unwrap_or_else(|e| panic!("{kind} fails once its addresses are free: {e}"));
        }
    }

    #[tokio::test]
    async fn serves_when_it_binds_one_address_of_two() {
        for (kind, new, listen) in servers(20) {
            let _held = TcpListener::bind(listen[0]).unwrap();
            let result = new(listen.to_vec())
                .present(&challenge("test.example.com"))
                .await;
            result.unwrap_or_else(|e| panic!("{kind} fails with one address of two: {e}"));
            TcpStream::connect(listen[1]).unwrap();
        }
    }

    #[tokio::test]
    async fn cleans_up_a_challenge_that_was_never_presented() {
        let challenge = challenge("test.example.com");
        for (kind, new, listen) in servers(40) {
            let result = new(listen.to_vec()).cleanup(&challenge).await;
            result.unwrap_or_else(|e| panic!("{kind} fails: {e}"));
        }

        let directory = tempfile::tempdir().unwrap();
        let solver = Http01WebrootSolver::new(directory.path().to_owned());
        let result = solver.cleanup(&challenge).await;
        result.unwrap_or_else(|e| panic!("the webroot fails: {e}"));
    }
}
