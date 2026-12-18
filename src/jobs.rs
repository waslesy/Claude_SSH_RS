//! Gateway-local jobs; no extra listener or remote state store.
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Default)]
pub struct Jobs(Arc<Mutex<Vec<Job>>>);
struct Job {
    session: String,
    host: String,
    id: String,
    red: bool,
    cancel: CancellationToken,
    result: Option<(Instant, Result<Value, String>)>,
}
impl Jobs {
    fn prune(jobs: &mut Vec<Job>) {
        jobs.retain(|j| {
            j.result
                .as_ref()
                .is_none_or(|(at, _)| at.elapsed() < Duration::from_secs(600))
        });
    }
    pub fn start<F, Fut>(
        &self,
        session: &str,
        host: &str,
        id: &str,
        red: bool,
        run: F,
    ) -> Result<Value, String>
    where
        F: FnOnce(CancellationToken) -> Fut,
        Fut: Future<Output = Result<Value, String>> + Send + 'static,
    {
        let mut jobs = self.0.lock().unwrap();
        Self::prune(&mut jobs);
        if jobs
            .iter()
            .any(|j| j.session == session && j.host == host && j.id == id)
        {
            return Err("job_id_in_use: 使用 status 核对原任务，不重复启动".into());
        }
        if jobs.len() >= 64 || jobs.iter().any(|j| j.host == host && j.result.is_none()) {
            return Err("busy".into());
        }
        let cancel = CancellationToken::new();
        let future = run(cancel.clone());
        jobs.push(Job {
            session: session.into(),
            host: host.into(),
            id: id.into(),
            red,
            cancel: cancel.clone(),
            result: None,
        });
        let store = self.clone();
        let key = (session.to_owned(), host.to_owned(), id.to_owned());
        tokio::spawn(async move {
            let outcome = tokio::spawn(future)
                .await
                .unwrap_or_else(|_| Ok(json!({"state":"unknown","reason":"worker_join_failed"})));
            let mut jobs = store.0.lock().unwrap();
            if let Some(j) = jobs
                .iter_mut()
                .find(|j| j.session == key.0 && j.host == key.1 && j.id == key.2)
            {
                j.result = Some((Instant::now(), outcome))
            }
        });
        Ok(json!({"job_id":id,"host":host,"state":"submitted","finished":false}))
    }
    pub fn query(
        &self,
        session: &str,
        host: &str,
        id: &str,
        cancel: bool,
        red: bool,
    ) -> Result<Value, String> {
        let mut jobs = self.0.lock().unwrap();
        Self::prune(&mut jobs);
        let j = jobs
            .iter()
            .find(|j| j.session == session && j.host == host && j.id == id)
            .ok_or("job_not_found_or_expired: 不要自动重跑")?;
        if let Some((_, result)) = &j.result {
            if j.red && !red {
                return Err("red_window_required".into());
            }
            let mut value = result.clone()?;
            value["finished"] = true.into();
            value["job_id"] = id.into();
            value["cancel_requested"] = j.cancel.is_cancelled().into();
            return Ok(value);
        }
        if cancel {
            j.cancel.cancel();
        }
        Ok(
            json!({"job_id":id,"host":host,"state":if j.cancel.is_cancelled(){"cancelling"}else{"running"},"finished":false}),
        )
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn query_only_owner_and_require_live_grant_for_argv_output() {
        let jobs = Jobs::default();
        let task = |token: CancellationToken| async move {
            token.cancelled().await;
            Ok(json!({"state":"unknown"}))
        };
        jobs.start("s", "a", "1", true, task).unwrap();
        jobs.start("s", "b", "1", false, task).unwrap();
        assert!(jobs.start("s", "a", "2", true, task).is_err());
        assert!(jobs.query("x", "a", "1", true, true).is_err());
        assert_eq!(
            jobs.query("s", "a", "1", false, false).unwrap()["state"],
            "running"
        );
        jobs.query("s", "a", "1", true, false).unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while jobs.query("s", "a", "1", false, true).unwrap()["finished"] == false {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            jobs.query("s", "a", "1", false, false).unwrap_err(),
            "red_window_required"
        );
        assert_eq!(
            jobs.query("s", "b", "1", true, false).unwrap()["state"],
            "cancelling"
        );
        jobs.0.lock().unwrap()[0].result.as_mut().unwrap().0 =
            Instant::now() - Duration::from_secs(601);
        assert!(jobs.query("s", "a", "1", false, true).is_err());
    }
}
