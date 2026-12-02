use rusty_daytona::{DaytonaClient, DaytonaConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let id = std::env::var("DAYTONA_SANDBOX_ID")?;
    let client = DaytonaClient::new(DaytonaConfig::default())?;
    let sandbox = client.get_sandbox(&id).await?;
    println!("Sandbox state: {:?}", sandbox.state);
    Ok(())
}
