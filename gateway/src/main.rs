//! Runs the gateway against a teeVM canister. Configured by environment variables:
//!
//! - `TEEVM_CANISTER_ID` (required): the canister.
//! - `TEEVM_PAY_TO` (required): the Base Sepolia address that receives payments.
//! - `TEEVM_IC_URL`: the replica, `http://127.0.0.1:8000` by default. The root key is fetched
//!   when it is a local address.
//! - `TEEVM_GATEWAY_IDENTITY`: an Ed25519 PEM file for the gateway's principal. Without it the
//!   gateway makes up a principal and prints it, to be added with the canister's `set_gateways`.
//! - `TEEVM_FACILITATOR`: a facilitator URL, `https://x402.org/facilitator` by default, or `mock`
//!   for an in-memory facilitator that gives every payer 1,000 test USDC.
//! - `TEEVM_LISTEN`: the address to serve on, `127.0.0.1:8402` by default.
//! - `TEEVM_PUBLIC_URL`: the URL clients use, for the x402 resource field.
//!
//! Only Base Sepolia is supported, so no configuration can take real funds.

use std::{env, error::Error, sync::Arc};

use candid::Principal;
use ic_agent::{Agent, Identity, identity::BasicIdentity};
use teevm_gateway::{
    canister::AgentCanister,
    evm::{self, BASE_SEPOLIA},
    facilitator::{Facilitator, HttpFacilitator, MockFacilitator},
    http,
    service::{Gateway, GatewayConfig},
};

/// Long enough for a run at the full fuel limit, then settlement.
const MAX_TIMEOUT_SECONDS: u64 = 300;
const MOCK_BALANCE: u128 = 1_000 * 1_000_000;

fn var(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.is_empty())
}

fn required(name: &str) -> Result<String, String> {
    var(name).ok_or_else(|| format!("{name} is required"))
}

fn identity() -> Result<BasicIdentity, Box<dyn Error>> {
    if let Some(path) = var("TEEVM_GATEWAY_IDENTITY") {
        return Ok(BasicIdentity::from_pem_file(path)?);
    }
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(|error| error.to_string())?;
    Ok(BasicIdentity::from_raw_key(&seed))
}

async fn serve<F: Facilitator>(
    facilitator: F,
    canister: AgentCanister,
    pay_to: evm::Address,
    listen: &str,
    public_url: String,
) -> Result<(), Box<dyn Error>> {
    let config = GatewayConfig {
        network: BASE_SEPOLIA,
        pay_to,
        max_timeout_seconds: MAX_TIMEOUT_SECONDS,
    };
    let app = http::router(Arc::new(Gateway::new(config, facilitator, canister)), public_url);
    let listener = tokio::net::TcpListener::bind(listen).await?;
    println!("serving on http://{}", listener.local_addr()?);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let canister_id = Principal::from_text(required("TEEVM_CANISTER_ID")?)?;
    let pay_to = evm::parse_hex(&required("TEEVM_PAY_TO")?).ok_or("TEEVM_PAY_TO is not a 0x address")?;
    let ic_url = var("TEEVM_IC_URL").unwrap_or_else(|| "http://127.0.0.1:8000".to_string());
    let listen = var("TEEVM_LISTEN").unwrap_or_else(|| "127.0.0.1:8402".to_string());
    let public_url = var("TEEVM_PUBLIC_URL").unwrap_or_else(|| format!("http://{listen}"));

    let identity = identity()?;
    println!("gateway principal: {}", identity.sender()?);
    let agent = Agent::builder().with_url(&ic_url).with_identity(identity).build()?;
    if ic_url.starts_with("http://127.0.0.1") || ic_url.starts_with("http://localhost") {
        agent.fetch_root_key().await?;
    }
    let canister = AgentCanister::new(agent, canister_id);

    match var("TEEVM_FACILITATOR").as_deref() {
        Some("mock") => {
            println!("facilitator: in-memory mock, no chain");
            serve(
                MockFacilitator::new(BASE_SEPOLIA, MOCK_BALANCE),
                canister,
                pay_to,
                &listen,
                public_url,
            )
            .await
        }
        url => {
            let url = url.unwrap_or("https://x402.org/facilitator");
            println!("facilitator: {url} on {}", BASE_SEPOLIA.caip2);
            serve(HttpFacilitator::new(url), canister, pay_to, &listen, public_url).await
        }
    }
}
