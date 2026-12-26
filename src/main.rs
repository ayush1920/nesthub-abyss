use std::sync::Arc;

#[tokio::main]
async fn main() {
    let config = nesthub::AppConfig::from_env();
    let ext = Arc::new(nesthub_abyss::AbyssExtension::new());
    nesthub::run_server(config, vec![ext]).await;
}
