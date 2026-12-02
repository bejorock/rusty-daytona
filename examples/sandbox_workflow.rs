use rusty_daytona::{DaytonaClient, DaytonaConfig, Sandbox};

const REMOTE_FILE: &str = "/tmp/rusty-daytona-example.txt";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = DaytonaClient::new(DaytonaConfig::default())?;
    let sandbox = match client.create_sandbox().await {
        Ok(sandbox) => sandbox,
        Err(error) => {
            if let Some(id) = error.sandbox_id() {
                eprintln!("Sandbox ID for reconciliation: {id}");
            }
            eprintln!("Create failed; inspect the disposable project before trying again.");
            return Err(error.into());
        }
    };
    // Keep this ID privately for recovery. Do not log it in production.
    eprintln!("Sandbox ID for cleanup: {}", sandbox.id());

    let work = upload_and_run(&sandbox).await;
    // Attempt deletion even when work returns an error. This is not a Drop guard.
    let deletion = sandbox.delete().await;
    match &deletion {
        Ok(()) => eprintln!("Deletion observed; verify cleanup separately."),
        Err(error) => eprintln!("Deletion unconfirmed: {error}; reconcile in Daytona."),
    }
    work?;
    deletion?;
    Ok(())
}

async fn upload_and_run(sandbox: &Sandbox) -> Result<(), Box<dyn std::error::Error>> {
    sandbox
        .write_text(REMOTE_FILE, "Hello from rusty-daytona!\n")
        .await?;
    // Literal trusted shell text; use ProcessCommand::Argv for untrusted arguments.
    let result = sandbox.run("cat /tmp/rusty-daytona-example.txt").await?;
    println!(
        "Collected {} stdout bytes; log stop: {:?}",
        result.stdout().len(),
        result.execution().logs().stop()
    );
    if result.exit_code() != Some(0) {
        return Err(std::io::Error::other(format!(
            "unexpected exit code: {:?}",
            result.exit_code()
        ))
        .into());
    }
    Ok(())
}
