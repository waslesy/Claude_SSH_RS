//! Per-alias idle ownership. The MCP read permit is held from before connect/spawn
//! until return, so starting and checked-out readers already consume capacity.
use std::sync::{Arc, Mutex, OnceLock, Weak};
use tokio::{
    process::Child,
    sync::Notify,
    task::JoinHandle,
    time::{Duration, Instant, sleep_until},
};

pub(super) const REMOTE_IDLE_SECS: u64 = 60;
const LEGACY: Duration = Duration::from_secs(45);
// Candidate burst grace. Keep the most recently returned channel until just before
// the remote watchdog (allow 5 s for transport and scheduling differences).
const EXTRA: Duration = Duration::from_secs(3);
const KEEP: Duration = Duration::from_secs(REMOTE_IDLE_SECS - 5);

#[derive(Default, Debug)]
pub struct Readers {
    // Entries are ordered by return, oldest first. Checkout transfers sole ownership.
    idle: Arc<Mutex<Vec<(Instant, Child)>>>,
    changed: Arc<Notify>,
    worker: OnceLock<JoinHandle<()>>,
}
fn next(idle: &[(Instant, Child)]) -> Option<Instant> {
    let (oldest, _) = idle.first()?;
    let limit = *oldest + KEEP;
    // Both must actually be idle for the grace period. Never extend an
    // individual channel beyond its own retention deadline.
    Some(match idle.last() {
        Some((newest, _)) if idle.len() > 1 => limit.min(*newest + EXTRA),
        _ => limit,
    })
}
impl Readers {
    pub(super) fn take(&self, auto: bool) -> Option<Child> {
        let mut idle = self.idle.lock().unwrap();
        idle.retain_mut(|(_, ch)| matches!(ch.try_wait(), Ok(None)));
        if auto {
            while next(&idle).is_some_and(|t| t <= Instant::now()) {
                idle.remove(0);
            }
        } else {
            idle.retain(|(at, _)| at.elapsed() < LEGACY);
        }
        // Prefer the newest healthy channel. The remaining entry automatically
        // gets its own long deadline if it is now the only idle one.
        idle.pop().map(|(_, ch)| ch)
    }
    pub(super) fn put(&self, child: Child, auto: bool) {
        let mut idle = self.idle.lock().unwrap();
        idle.push((Instant::now(), child));
        if auto {
            self.worker.get_or_init(|| {
                tokio::spawn(Self::reap(Arc::downgrade(&self.idle), self.changed.clone()))
            });
            self.changed.notify_one();
        }
    }
    async fn reap(weak: Weak<Mutex<Vec<(Instant, Child)>>>, changed: Arc<Notify>) {
        loop {
            let (deadline, expired) = {
                let Some(pool) = weak.upgrade() else { return };
                let mut idle = pool.lock().unwrap();
                let deadline = next(&idle);
                // A wake carries no authority over a child. Recompute from the
                // current idle identities and their current return timestamps.
                let expired = deadline
                    .filter(|t| *t <= Instant::now())
                    .map(|_| idle.remove(0).1);
                (deadline, expired)
            };
            if let Some(mut child) = expired {
                let _ = child.kill().await;
                continue;
            }
            if let Some(t) = deadline {
                tokio::select! {_=sleep_until(t)=>(),_=changed.notified()=>()}
            } else {
                changed.notified().await;
            }
        }
    }
}
impl Drop for Readers {
    fn drop(&mut self) {
        if let Some(w) = self.worker.take() {
            w.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn channel() -> Child {
        tokio::process::Command::new("/bin/cat")
            .stdin(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    }
    async fn tick(d: Duration) {
        tokio::time::advance(d).await;
        tokio::task::yield_now().await;
    }
    #[tokio::test(start_paused = true)]
    async fn trims_extra_then_last() {
        let pool = Readers::default();
        let first = channel();
        let second = channel();
        let keep = second.id();
        pool.put(first, true);
        pool.put(second, true);
        assert_eq!(pool.idle.lock().unwrap().len(), 2);
        tick(EXTRA).await;
        assert_eq!(
            pool.idle
                .lock()
                .unwrap()
                .iter()
                .map(|e| e.1.id())
                .collect::<Vec<_>>(),
            [keep]
        );
        tick(KEEP - EXTRA).await;
        // Allow the reaper to finish waitpid on the first real child.
        for _ in 0..10000 {
            if pool.idle.lock().unwrap().is_empty() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("last reader still pooled");
    }
    #[tokio::test(start_paused = true)]
    async fn old_deadline_cannot_kill_checked_out_or_returned_reader() {
        let pool = Readers::default();
        pool.put(channel(), true);
        tick(KEEP - Duration::from_secs(1)).await;
        let mut borrowed = pool.take(true).unwrap();
        tick(Duration::from_secs(2)).await;
        assert!(borrowed.try_wait().unwrap().is_none());
        pool.put(borrowed, true);
        tick(KEEP - Duration::from_secs(1)).await;
        assert!(pool.take(true).is_some());
    }
    #[tokio::test(start_paused = true)]
    async fn short_deadline_rechecks_current_idle_set() {
        let pool = Readers::default();
        pool.put(channel(), true);
        pool.put(channel(), true);
        let borrowed = pool.take(true).unwrap();
        tick(EXTRA).await;
        assert_eq!(pool.idle.lock().unwrap().len(), 1);
        drop(borrowed);
    }
}
