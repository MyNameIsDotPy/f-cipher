use std::sync::mpsc;

/// Runs a blocking operation (file IO, crypto, eventually hardware-key
/// touch waits) on a background thread so the render loop never stalls.
pub struct Job {
    receiver: mpsc::Receiver<Result<String, String>>,
}

impl Job {
    pub fn spawn<F>(f: F) -> Self
    where
        F: FnOnce() -> Result<String, String> + Send + 'static,
    {
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(f());
        });
        Self { receiver }
    }

    /// Returns `Some(result)` once the job has finished, `None` while still running.
    pub fn poll(&self) -> Option<Result<String, String>> {
        match self.receiver.try_recv() {
            Ok(result) => Some(result),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                Some(Err("job thread vanished unexpectedly".to_string()))
            }
        }
    }
}

/// Shared `poll_job` body for every form: if the job finished, render its
/// result into `message` and clear the slot. Called from each form's own
/// `poll_job()` method rather than used directly, so `App::on_tick` keeps
/// a uniform `form.poll_job()` call per form.
pub fn poll_into(job: &mut Option<Job>, message: &mut Option<String>) {
    if let Some(result) = job.as_ref().and_then(Job::poll) {
        *message = Some(match result {
            Ok(msg) => msg,
            Err(err) => format!("error: {err}"),
        });
        *job = None;
    }
}
