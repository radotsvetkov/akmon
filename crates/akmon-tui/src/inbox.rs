//! Terminal input in the order it came, with what is known about when it came.
//!
//! Permission prompts must tell a fresh key press from one that waited in the terminal, and a typed
//! key from pasted text. Mouse motion and resizing say nothing about either.

use std::collections::VecDeque;
use std::io;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyEventKind, MouseEventKind};

/// Input that follows a key within this time was pasted or sent by a program, not typed.
const BURST_GAP: Duration = Duration::from_millis(15);

/// Most events taken from the terminal in one go.
const MAX_BATCH: usize = 1024;

/// Where events come from. The tests use a list.
pub(crate) trait EventSource {
    fn poll(&mut self, timeout: Duration) -> io::Result<bool>;
    fn read(&mut self) -> io::Result<Event>;
}

/// The terminal of this process.
pub(crate) struct TerminalEvents;

impl EventSource for TerminalEvents {
    fn poll(&mut self, timeout: Duration) -> io::Result<bool> {
        event::poll(timeout)
    }

    fn read(&mut self) -> io::Result<Event> {
        event::read()
    }
}

/// An event and the time span in which it happened.
#[derive(Debug)]
pub(crate) struct Received {
    pub(crate) event: Event,
    /// No input was waiting at this time, so the event is younger.
    pub(crate) earliest: Instant,
    pub(crate) read: Instant,
}

pub(crate) struct Inbox<S> {
    source: S,
    waiting: VecDeque<Received>,
    no_input_at: Instant,
}

impl<S: EventSource> Inbox<S> {
    pub(crate) fn new(source: S) -> Self {
        Self {
            source,
            waiting: VecDeque::new(),
            no_input_at: Instant::now(),
        }
    }

    /// The next event, waiting up to `timeout` for one. Call it after every frame.
    pub(crate) fn next(&mut self, timeout: Duration) -> io::Result<Option<Received>> {
        self.take_waiting()?;
        if self.waiting.is_empty() && self.source.poll(timeout)? {
            self.take_waiting()?;
        }
        Ok(self.waiting.pop_front())
    }

    /// Whether more keys or pasted text came together with the event that [`Self::next`] returned.
    pub(crate) fn typing_follows(&mut self) -> io::Result<bool> {
        let deadline = Instant::now() + BURST_GAP;
        loop {
            self.take_waiting()?;
            if self.waiting.iter().any(|r| is_typing(&r.event)) {
                return Ok(true);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || !self.source.poll(left)? {
                return Ok(false);
            }
        }
    }

    /// Takes everything that is waiting in the terminal. Mouse motion is dropped: nothing uses it.
    fn take_waiting(&mut self) -> io::Result<()> {
        let earliest = self.no_input_at;
        for _ in 0..MAX_BATCH {
            if !self.source.poll(Duration::ZERO)? {
                self.no_input_at = Instant::now();
                return Ok(());
            }
            let event = self.source.read()?;
            let is_motion = matches!(
                &event,
                Event::Mouse(m) if matches!(m.kind, MouseEventKind::Moved | MouseEventKind::Drag(_))
            );
            if !is_motion {
                self.waiting.push_back(Received {
                    event,
                    earliest,
                    read: Instant::now(),
                });
            }
        }
        Ok(())
    }
}

fn is_typing(event: &Event) -> bool {
    match event {
        Event::Key(key) => key.kind != KeyEventKind::Release,
        Event::Paste(_) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseEvent};

    struct Script(VecDeque<Event>);

    impl EventSource for Script {
        fn poll(&mut self, _timeout: Duration) -> io::Result<bool> {
            Ok(!self.0.is_empty())
        }

        fn read(&mut self) -> io::Result<Event> {
            self.0
                .pop_front()
                .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
        }
    }

    fn inbox(events: impl IntoIterator<Item = Event>) -> Inbox<Script> {
        Inbox::new(Script(events.into_iter().collect()))
    }

    fn key(c: char) -> Event {
        Event::Key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE))
    }

    fn motion() -> Event {
        Event::Mouse(MouseEvent {
            kind: MouseEventKind::Moved,
            column: 1,
            row: 1,
            modifiers: KeyModifiers::NONE,
        })
    }

    #[test]
    fn mouse_motion_and_resizing_are_no_typing() {
        let mut events = vec![motion(); 20];
        events.push(key('y'));
        events.extend(vec![motion(); 20]);
        events.push(Event::Resize(80, 24));
        let mut inbox = inbox(events);
        let received = inbox.next(Duration::ZERO).unwrap().expect("key");
        assert_eq!(received.event, key('y'));
        assert!(!inbox.typing_follows().unwrap());
        let next = inbox.next(Duration::ZERO).unwrap().expect("resize");
        assert_eq!(next.event, Event::Resize(80, 24));
        assert!(inbox.next(Duration::ZERO).unwrap().is_none());
    }

    #[test]
    fn keys_and_pasted_text_that_follow_at_once_are_noticed_and_kept() {
        for follower in [key('e'), Event::Paste("es".into())] {
            let mut inbox = inbox([key('y'), motion(), follower.clone()]);
            inbox.next(Duration::ZERO).unwrap().expect("key");
            assert!(inbox.typing_follows().unwrap());
            let next = inbox.next(Duration::ZERO).unwrap().expect("follower");
            assert_eq!(next.event, follower);
            assert!(!inbox.typing_follows().unwrap());
        }
    }

    /// A key that was waiting after a slow frame may have been pressed when the frame began.
    #[test]
    fn a_waiting_event_is_only_known_to_be_younger_than_the_last_empty_check() {
        let mut inbox = inbox([]);
        assert!(inbox.next(Duration::ZERO).unwrap().is_none());
        let before_frame = Instant::now();
        std::thread::sleep(Duration::from_millis(20));
        inbox.source.0.extend([motion(), key('y')]);
        let waited = inbox.next(Duration::ZERO).unwrap().expect("key");
        assert!(waited.earliest <= before_frame);
        assert!(waited.read >= before_frame + Duration::from_millis(20));
        // The terminal is known to be empty again, whatever the mouse does.
        inbox.source.0.extend([motion(), key('y')]);
        let fresh = inbox.next(Duration::ZERO).unwrap().expect("key");
        assert!(fresh.earliest >= waited.read);
    }
}
