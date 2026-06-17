use std::sync::mpsc;

/// Runs a blocking operation on a background thread so the render loop never stalls.
/// Optionally supports streaming progress updates via [`Job::latest_progress`].
pub struct Job {
    result_rx: mpsc::Receiver<Result<String, String>>,
    progress_rx: mpsc::Receiver<f64>,
}

impl Job {
    /// Spawns a job with no progress reporting.
    pub fn spawn<F>(f: F) -> Self
    where
        F: FnOnce() -> Result<String, String> + Send + 'static,
    {
        Self::spawn_with_progress(move |_| f())
    }

    /// Spawns a job that can report progress in `0.0..=1.0`.
    ///
    /// The closure receives a `report` callback; call `report(fraction)` after
    /// each unit of work to stream progress back to the UI tick loop.
    pub fn spawn_with_progress<F>(f: F) -> Self
    where
        F: FnOnce(Box<dyn Fn(f64) + Send>) -> Result<String, String> + Send + 'static,
    {
        let (result_tx, result_rx) = mpsc::channel();
        let (progress_tx, progress_rx) = mpsc::sync_channel(32);

        std::thread::spawn(move || {
            let report: Box<dyn Fn(f64) + Send> = Box::new(move |p: f64| {
                let _ = progress_tx.try_send(p.clamp(0.0, 1.0));
            });
            let _ = result_tx.send(f(report));
        });

        Self {
            result_rx,
            progress_rx,
        }
    }

    /// Returns `Some(result)` once the job has finished, `None` while running.
    pub fn poll(&self) -> Option<Result<String, String>> {
        match self.result_rx.try_recv() {
            Ok(result) => Some(result),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                Some(Err("job thread vanished unexpectedly".to_string()))
            }
        }
    }

    /// Drains the progress channel and returns the most recent value, if any.
    pub fn latest_progress(&self) -> Option<f64> {
        let mut last = None;
        while let Ok(p) = self.progress_rx.try_recv() {
            last = Some(p);
        }
        last
    }
}

/// Shared poll body for forms without progress tracking.
pub fn poll_into(job: &mut Option<Job>, message: &mut Option<String>) {
    if let Some(j) = job.as_ref() {
        if let Some(result) = j.poll() {
            *message = Some(match result {
                Ok(msg) => msg,
                Err(err) => format!("error: {err}"),
            });
            *job = None;
        }
    }
}

/// Shared poll body for forms that track progress.
/// Updates `progress` with the latest fraction and clears it when done.
pub fn poll_into_progress(
    job: &mut Option<Job>,
    message: &mut Option<String>,
    progress: &mut Option<f64>,
) {
    if let Some(j) = job.as_ref() {
        if let Some(p) = j.latest_progress() {
            *progress = Some(p);
        }
        if let Some(result) = j.poll() {
            *message = Some(match result {
                Ok(msg) => msg,
                Err(err) => format!("error: {err}"),
            });
            *job = None;
            *progress = None;
        }
    }
}
