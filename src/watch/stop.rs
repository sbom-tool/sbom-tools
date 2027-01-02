//! The request to stop a watch.

use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

/// The exit code of a watch that a second Ctrl-C ended at once: 128 and the
/// number of the signal, what a shell reports for a program that did not
/// handle it.
const INTERRUPTED: i32 = 130;

/// Run `install`, which sets the handler, and keep the hangup signal ignored
/// when it was ignored before.
///
/// `ctrlc` handles `SIGHUP` like Ctrl-C and replaces what was there. `nohup`
/// starts a program with the signal ignored so that it outlives its terminal:
/// without this, the watch would end with the terminal all the same.
#[cfg(unix)]
fn keep_hangup_ignored(install: impl FnOnce()) {
    use std::ffi::c_int;

    unsafe extern "C" {
        fn signal(signum: c_int, handler: usize) -> usize;
    }
    /// `SIGHUP` is 1 on every supported Unix (Linux, macOS, BSDs).
    const SIGHUP: c_int = 1;
    /// `SIG_IGN` is 1 on every supported Unix.
    const SIG_IGN: usize = 1;
    /// `SIG_ERR` is -1 on every supported Unix.
    const SIG_ERR: usize = usize::MAX;

    // There is no call that only reads the disposition: set it, and put the
    // old one back.
    // SAFETY: an ignored signal runs no code of this process, and `before` is
    // what the same call returned for the same signal.
    let was_ignored = unsafe {
        let before = signal(SIGHUP, SIG_IGN);
        if before != SIG_IGN && before != SIG_ERR {
            signal(SIGHUP, before);
        }
        before == SIG_IGN
    };
    install();
    if was_ignored {
        // SAFETY: as above.
        unsafe {
            signal(SIGHUP, SIG_IGN);
        }
    }
}

#[cfg(not(unix))]
fn keep_hangup_ignored(install: impl FnOnce()) {
    install();
}

/// Ctrl-C, as the watch loop hears it.
///
/// The handler set a flag that the loop read between two polls, and in
/// between the loop slept: a watch went on for up to its whole interval, five
/// minutes by default, and looked as if it ignored the key. A
/// [`wait`](Self::wait) ends when the request comes.
pub(crate) struct StopRequest {
    requests: Receiver<()>,
    /// Keeps the channel open when there is no handler: a wait on a closed
    /// channel is over at once.
    _open: Sender<()>,
    requested: bool,
}

impl StopRequest {
    fn channel() -> (Sender<()>, Self) {
        let (sender, requests) = mpsc::channel();
        let stop = Self {
            requests,
            _open: sender.clone(),
            requested: false,
        };
        (sender, stop)
    }

    /// Listen for Ctrl-C, and for the signals that ask a program to end
    /// (`SIGTERM` and, unless the watch was started with it ignored,
    /// `SIGHUP`).
    ///
    /// The first one lets the watch finish the file it is working on, which
    /// can be a long network lookup. The second one ends the process at once,
    /// and so does one that comes when no watch listens any more.
    pub(crate) fn on_ctrl_c() -> Self {
        let (sender, stop) = Self::channel();
        let mut asked = false;
        // Not fatal when no handler can be installed: Ctrl-C then ends the
        // process, as it does everywhere else.
        keep_hangup_ignored(|| {
            let _ = ctrlc::set_handler(move || {
                if !ask(&sender, &mut asked) {
                    std::process::exit(INTERRUPTED);
                }
            });
        });
        stop
    }

    /// Whether a stop was requested.
    pub(crate) fn requested(&mut self) -> bool {
        self.requested = self.requested || self.requests.try_recv().is_ok();
        self.requested
    }

    /// Wait for `duration`, or until a stop is requested. Whether one was.
    pub(crate) fn wait(&mut self, duration: Duration) -> bool {
        self.requested = self.requested || self.requests.recv_timeout(duration).is_ok();
        self.requested
    }
}

/// Ask the watch at the other end of `sender` to stop. False when that does
/// not help: it was asked before, or there is none.
fn ask(sender: &Sender<()>, asked: &mut bool) -> bool {
    !std::mem::replace(asked, true) && sender.send(()).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    /// A stop requested in the middle of a wait ends it: it was noticed when
    /// the interval was over.
    #[test]
    fn a_request_ends_a_wait() {
        let (sender, mut stop) = StopRequest::channel();
        let asking = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            sender.send(()).expect("the watch listens");
        });
        let started = Instant::now();
        assert!(stop.wait(Duration::from_secs(300)));
        assert!(started.elapsed() < Duration::from_secs(60));
        asking.join().expect("the request was made");
        // It stays requested, for the checks that come after.
        assert!(stop.requested());
        assert!(stop.wait(Duration::from_secs(300)));
    }

    /// The first Ctrl-C waits for the file the watch is working on. Without
    /// a second one that does not, a slow lookup could not be ended.
    #[test]
    fn a_watch_is_asked_once() {
        let (sender, mut stop) = StopRequest::channel();
        let mut asked = false;
        assert!(ask(&sender, &mut asked));
        assert!(stop.requested());
        assert!(!ask(&sender, &mut asked));

        // The handler outlives its watch.
        let (sender, stop) = StopRequest::channel();
        drop(stop);
        assert!(!ask(&sender, &mut false));
    }

    /// Without a request, and without anyone who could make one, a wait
    /// lasts as long as it says.
    #[test]
    fn a_wait_without_a_request_lasts() {
        let (sender, mut stop) = StopRequest::channel();
        drop(sender);
        let started = Instant::now();
        assert!(!stop.wait(Duration::from_millis(50)));
        assert!(started.elapsed() >= Duration::from_millis(50));
        assert!(!stop.requested());
    }
}
