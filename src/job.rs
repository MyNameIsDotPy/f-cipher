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
            Err(mpsc::TryRecvError::Disconnected) => Some(Err("job thread vanished unexpectedly".to_string())),
        }
    }
}
