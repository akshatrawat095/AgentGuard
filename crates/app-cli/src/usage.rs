//! Optional monthly counts. Never pass session or workspace data to the reporter.
use anyhow::Result;
use hyper::{Request, body::Bytes};
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use std::{path::Path, time::Duration};

const ENDPOINT: &str = "https://agentguard-community.vercel.app/api/usage";

#[derive(clap::Subcommand)]
pub enum Action {
    /// Send a rotating random identifier after a successful run each month.
    Enable,
    /// Stop reporting and erase the local identifier.
    Disable,
    /// Show the local setting without contacting the counter.
    Status,
}

fn database() -> std::path::PathBuf {
    core_store::data_dir().join("optional-usage.sqlite")
}

fn configure_at(path: &Path, action: Action) -> Result<bool> {
    if !path.exists() && !matches!(action, Action::Enable) {
        return Ok(false);
    }
    let db = Connection::open(path)?;
    db.execute_batch(
        "PRAGMA secure_delete=ON;
        CREATE TABLE IF NOT EXISTS consent (
          singleton INTEGER PRIMARY KEY CHECK(singleton=1),
          month TEXT, token TEXT, attempted TEXT, sent INTEGER DEFAULT 0
        );",
    )?;
    match action {
        Action::Enable => db.execute("INSERT OR IGNORE INTO consent(singleton) VALUES(1)", [])?,
        Action::Disable => db.execute("DELETE FROM consent", [])?,
        Action::Status => 0,
    };
    Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM consent)", [], |r| r.get(0))?)
}

pub fn configure(action: Action) -> Result<()> {
    let path = database();
    if matches!(action, Action::Enable) {
        std::fs::create_dir_all(core_store::data_dir())?;
    }
    if configure_at(&path, action)? {
        println!(
            "Monthly usage counting enabled. A random monthly ID and UTC month go to {ENDPOINT} after success. The host may log IP addresses. Stop with agentguard usage disable."
        );
    } else {
        println!("Monthly usage counting disabled.");
    }
    Ok(())
}

// Reserve one attempt per UTC day, including concurrent exits. A lost response
// retries with the same ID, so the collector can count it exactly once.
fn reserve(db: &mut Connection, day: &str) -> Result<Option<(String, String)>> {
    let month = &day[..7];
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "UPDATE consent SET month=?1,token=?2,attempted=NULL,sent=0 WHERE month IS NOT ?1",
        (month, uuid::Uuid::new_v4().simple().to_string()),
    )?;
    let token = tx
        .query_row(
            "UPDATE consent SET attempted=?1 WHERE sent=0 AND attempted IS NOT ?1 RETURNING token",
            [day],
            |r| r.get::<_, String>(0),
        )
        .optional()?;
    tx.commit()?;
    Ok(token.map(|id| (month.to_owned(), id)))
}

fn payload(month: &str, id: &str) -> String {
    serde_json::json!({"month":month, "id":id}).to_string()
}

async fn post(body: String) -> Result<bool> {
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_native_roots()?
        .https_only()
        .enable_http1()
        .build();
    let client = Client::builder(TokioExecutor::new()).build(https);
    let req = Request::post(ENDPOINT)
        .header("content-type", "application/json")
        .body(http_body_util::Full::new(Bytes::from(body)))?;
    Ok(client.request(req).await?.status() == 204)
}

pub async fn after_success() {
    if std::env::var_os("DO_NOT_TRACK").is_some() || std::env::var_os("CI").is_some() {
        return;
    }
    let path = database();
    if !path.is_file() {
        return;
    }
    let Ok(mut db) = Connection::open(path) else {
        return;
    };
    if db.busy_timeout(Duration::ZERO).is_err() {
        return;
    }
    let Ok(day) = db.query_row("SELECT date('now')", [], |r| r.get::<_, String>(0)) else {
        return;
    };
    let Ok(Some((month, id))) = reserve(&mut db, &day) else {
        return;
    };
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return;
    }
    if matches!(
        tokio::time::timeout(Duration::from_secs(2), post(payload(&month, &id))).await,
        Ok(Ok(true))
    ) {
        let _ = db.execute("UPDATE consent SET sent=1 WHERE token=?1", [id]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_off_retry_rotation_and_revocation() {
        let file = std::env::temp_dir().join(format!("ag-{}.sqlite", uuid::Uuid::new_v4()));
        assert!(!configure_at(&file, Action::Status).unwrap());
        assert!(!file.exists());
        assert!(configure_at(&file, Action::Enable).unwrap());
        let mut db = Connection::open(&file).unwrap();
        let (month, id) = reserve(&mut db, "2026-12-01").unwrap().unwrap();
        assert_eq!(month, "2026-12");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&payload(&month, &id)).unwrap(),
            serde_json::json!({"id":id,"month":"2026-12"})
        );
        assert!(reserve(&mut db, "2026-12-01").unwrap().is_none());
        assert_eq!(reserve(&mut db, "2026-12-02").unwrap().unwrap().1, id);
        db.execute("UPDATE consent SET sent=1", []).unwrap();
        assert!(reserve(&mut db, "2026-12-03").unwrap().is_none());
        assert_ne!(reserve(&mut db, "2027-01-01").unwrap().unwrap().1, id);
        assert!(!configure_at(&file, Action::Disable).unwrap());
        assert!(reserve(&mut db, "2027-02-01").unwrap().is_none());
        drop(db);
        std::fs::remove_file(file).unwrap();
    }
}
