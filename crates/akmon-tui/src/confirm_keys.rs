//! Which keys answer a permission prompt, and when.
//!
//! Keys typed before the user could read the prompt must not approve anything. So a prompt takes
//! approving keys only after it was on screen for [`ANSWER_DELAY`] without typing, starts on Deny,
//! and asks for Enter after any choice that lasts for the whole session. Keys can wait in the
//! terminal while a frame is drawn, so [`KeyTiming`] says when a key was pressed at the earliest.

use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::state::{ConfirmChoice, ConfirmationDialog, OperationType};

/// How long a prompt must be on screen without typing before a key can approve it.
pub(crate) const ANSWER_DELAY: Duration = Duration::from_millis(500);

/// A held key repeats for the first time within this time after it was pressed.
const FIRST_REPEAT: Duration = Duration::from_millis(750);

/// Longest time between later repetitions of a held key.
const NEXT_REPEAT: Duration = Duration::from_millis(250);

/// What is known about the moment in which a key was pressed.
#[derive(Debug, Clone, Copy)]
pub(crate) struct KeyTiming {
    /// The key was pressed after this: no input was waiting then.
    pub(crate) earliest: Instant,
    /// When the key was read.
    pub(crate) read: Instant,
    /// More input came together with the key, as in pasted text.
    pub(crate) is_part_of_burst: bool,
}

#[cfg(test)]
impl KeyTiming {
    /// A single key that was read as soon as it was pressed.
    pub(crate) fn at(now: Instant) -> Self {
        Self {
            earliest: now,
            read: now,
            is_part_of_burst: false,
        }
    }
}

/// The key that approved the last prompt, until it is released.
#[derive(Debug, Clone, Copy)]
pub(crate) struct HeldKey {
    code: KeyCode,
    last_seen: Instant,
    /// How soon the next repetition comes while the key is held.
    gap: Duration,
}

impl HeldKey {
    pub(crate) fn new(code: KeyCode, now: Instant) -> Self {
        Self {
            code,
            last_seen: now,
            gap: FIRST_REPEAT,
        }
    }

    /// Whether `key` is a repetition of this key and not a new press.
    pub(crate) fn repeats(&mut self, key: KeyEvent, now: Instant) -> bool {
        let is_repeat =
            key.code == self.code && now.saturating_duration_since(self.last_seen) < self.gap;
        if is_repeat {
            self.last_seen = now;
            self.gap = NEXT_REPEAT;
        }
        is_repeat
    }
}

/// A final answer to a permission prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Answer {
    Deny,
    AllowOnce,
    /// The same request for the rest of the session.
    AllowSame,
    /// Every file write for the rest of the session.
    AllowAllWrites,
    /// Every shell command that starts with this word for the rest of the session.
    AllowShellPrefix(String),
}

/// Scroll range of the prompt as it is drawn now.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ScrollLimits {
    pub(crate) max: u16,
    pub(crate) page: u16,
}

/// Applies `key` to `dlg` and returns the answer that it gives, if any.
pub(crate) fn press(
    dlg: &mut ConfirmationDialog,
    key: KeyEvent,
    limits: ScrollLimits,
    timing: KeyTiming,
) -> Option<Answer> {
    let plain = key.modifiers.is_empty() || key.modifiers == KeyModifiers::SHIFT;
    let scroll = dlg.scroll_offset.min(limits.max);
    match key.code {
        // Denying is always possible.
        KeyCode::Esc => return Some(Answer::Deny),
        KeyCode::Char('n' | 'N') if plain => return Some(Answer::Deny),
        KeyCode::PageUp => dlg.scroll_offset = scroll.saturating_sub(limits.page),
        KeyCode::PageDown => {
            dlg.scroll_offset = scroll.saturating_add(limits.page).min(limits.max);
        }
        KeyCode::Up => dlg.scroll_offset = scroll.saturating_sub(1),
        KeyCode::Down => dlg.scroll_offset = scroll.saturating_add(1).min(limits.max),
        _ if timing.is_part_of_burst || !dlg.takes_answers(timing.earliest) => {
            dlg.restart_answer_delay(timing.read);
        }
        KeyCode::Char('k') if plain => dlg.scroll_offset = scroll.saturating_sub(1),
        KeyCode::Char('j') if plain => {
            dlg.scroll_offset = scroll.saturating_add(1).min(limits.max);
        }
        KeyCode::BackTab | KeyCode::Left => dlg.cycle_choice_back(),
        KeyCode::Tab if key.modifiers.contains(KeyModifiers::SHIFT) => dlg.cycle_choice_back(),
        KeyCode::Tab | KeyCode::Right => dlg.cycle_choice(),
        KeyCode::Enter if plain => return Some(selected_answer(dlg)),
        KeyCode::Char('1' | 'y') if plain => return Some(Answer::AllowOnce),
        KeyCode::Char('2' | 'Y' | 's' | 'S') if plain => {
            dlg.selected_option = ConfirmChoice::AllowAlways;
        }
        KeyCode::Char('p' | 'P') if plain && broad_answer(dlg) == Some(Answer::AllowAllWrites) => {
            dlg.selected_option = ConfirmChoice::AllowBroad;
        }
        KeyCode::Char('r' | 'R')
            if plain && matches!(broad_answer(dlg), Some(Answer::AllowShellPrefix(_))) =>
        {
            dlg.selected_option = ConfirmChoice::AllowBroad;
        }
        // Not an answer: the user is typing something else.
        _ => dlg.restart_answer_delay(timing.read),
    }
    None
}

fn selected_answer(dlg: &ConfirmationDialog) -> Answer {
    match dlg.selected_option {
        ConfirmChoice::Allow => Answer::AllowOnce,
        ConfirmChoice::AllowAlways => Answer::AllowSame,
        ConfirmChoice::AllowBroad => broad_answer(dlg).unwrap_or(Answer::Deny),
        ConfirmChoice::Deny | ConfirmChoice::ViewMore => Answer::Deny,
    }
}

/// What the broad choice of `dlg` allows, if it offers one.
fn broad_answer(dlg: &ConfirmationDialog) -> Option<Answer> {
    if !dlg.broad_choice_enabled {
        return None;
    }
    match &dlg.operation {
        OperationType::WriteFile { .. } | OperationType::EditFile { .. } => {
            Some(Answer::AllowAllWrites)
        }
        OperationType::RunShell { command, .. } => {
            crate::render::shell_prefix_hint(command).map(Answer::AllowShellPrefix)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use akmon_core::ConfirmationRequest;

    const LIMITS: ScrollLimits = ScrollLimits { max: 9, page: 3 };

    fn write() -> ConfirmationDialog {
        let request = ConfirmationRequest::FileChange { path: "x1".into() };
        crate::render::dialog_from_confirmation(&request, Some("+a"))
    }

    fn shell() -> ConfirmationDialog {
        let request = ConfirmationRequest::Shell {
            command: "touch one".into(),
            cwd: "/work".into(),
        };
        crate::render::dialog_from_confirmation(&request, None)
    }

    fn char_key(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE)
    }

    /// Presses `keys` with `gap` between them, the first one `gap` after the prompt was drawn.
    fn type_keys(
        dlg: &mut ConfirmationDialog,
        keys: impl IntoIterator<Item = KeyEvent>,
        gap: Duration,
    ) -> Option<Answer> {
        let mut now = Instant::now();
        dlg.quiet_since = Some(now);
        keys.into_iter().find_map(|key| {
            now += gap;
            press(dlg, key, LIMITS, KeyTiming::at(now))
        })
    }

    #[test]
    fn typing_that_runs_into_a_prompt_does_not_approve_it() {
        let gap = ANSWER_DELAY - Duration::from_millis(1);
        for mut dlg in [write(), shell()] {
            let mut keys: Vec<_> = "yes please sYpPrR12".chars().map(char_key).collect();
            keys.push(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
            keys.push(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
            assert_eq!(type_keys(&mut dlg, keys, gap), None);
            assert_eq!(dlg.selected_option, ConfirmChoice::Deny);
        }
    }

    #[test]
    fn a_prompt_that_was_never_drawn_can_only_be_denied() {
        let later = Instant::now() + ANSWER_DELAY * 10;
        let mut dlg = write();
        assert_eq!(
            press(&mut dlg, char_key('y'), LIMITS, KeyTiming::at(later)),
            None
        );
        assert_eq!(
            press(&mut dlg, char_key('n'), LIMITS, KeyTiming::at(later)),
            Some(Answer::Deny)
        );
    }

    /// A slow frame or a stopped process: the keys are read late, but were typed early.
    #[test]
    fn keys_that_may_have_waited_in_the_terminal_do_not_approve() {
        let shown = Instant::now();
        for key in ['y', 'p', 's', '1'] {
            let mut dlg = write();
            dlg.mark_shown(shown);
            let timing = KeyTiming {
                earliest: shown + ANSWER_DELAY / 2,
                read: shown + ANSWER_DELAY * 4,
                is_part_of_burst: false,
            };
            assert_eq!(press(&mut dlg, char_key(key), LIMITS, timing), None);
            assert_eq!(dlg.selected_option, ConfirmChoice::Deny);
            // The delay starts again from when the key was read.
            assert!(!dlg.takes_answers(shown + ANSWER_DELAY * 4));
        }
    }

    #[test]
    fn a_key_that_arrives_together_with_other_input_is_no_answer() {
        let shown = Instant::now();
        let mut dlg = write();
        dlg.mark_shown(shown);
        let timing = KeyTiming {
            is_part_of_burst: true,
            ..KeyTiming::at(shown + ANSWER_DELAY * 2)
        };
        assert_eq!(press(&mut dlg, char_key('y'), LIMITS, timing), None);
        assert_eq!(press(&mut dlg, char_key('s'), LIMITS, timing), None);
        assert_eq!(dlg.selected_option, ConfirmChoice::Deny);
    }

    #[test]
    fn a_held_key_repeats_until_it_is_released() {
        let start = Instant::now();
        let mut held = HeldKey::new(KeyCode::Char('y'), start);
        let mut now = start + Duration::from_millis(660);
        for _ in 0..50 {
            assert!(held.repeats(char_key('y'), now));
            now += Duration::from_millis(40);
        }
        assert!(!held.repeats(char_key('s'), now));
        assert!(!held.repeats(char_key('y'), now + NEXT_REPEAT));
    }

    /// Someone who answers a row of prompts quickly loses one key press at most.
    #[test]
    fn separate_presses_are_not_taken_for_a_held_key_twice() {
        let start = Instant::now();
        for gap in [300, 600, 700, 800, 950].map(Duration::from_millis) {
            let mut held = HeldKey::new(KeyCode::Char('y'), start);
            let first = held.repeats(char_key('y'), start + gap);
            assert_eq!(first, gap < FIRST_REPEAT, "{gap:?}");
            if first {
                assert!(!held.repeats(char_key('y'), start + gap * 2), "{gap:?}");
            }
        }
    }

    #[test]
    fn session_wide_answers_need_enter() {
        let enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
        let cases = [
            (write(), 'p', Answer::AllowAllWrites),
            (shell(), 'r', Answer::AllowShellPrefix("touch".into())),
            (write(), 's', Answer::AllowSame),
            (shell(), 'Y', Answer::AllowSame),
        ];
        for (dlg, key, expected) in cases {
            assert_eq!(
                type_keys(&mut dlg.clone(), [char_key(key)], ANSWER_DELAY),
                None
            );
            let answer = type_keys(&mut dlg.clone(), [char_key(key), enter], ANSWER_DELAY);
            assert_eq!(answer, Some(expected));
            // The rest of a word takes the choice back.
            let keys = [char_key(key), char_key('l'), enter];
            let answer = type_keys(&mut dlg.clone(), keys, ANSWER_DELAY);
            assert_eq!(answer, Some(Answer::Deny));
        }
    }

    #[test]
    fn enter_alone_denies_and_y_allows_once() {
        let enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
        assert_eq!(
            type_keys(&mut write(), [enter], ANSWER_DELAY),
            Some(Answer::Deny)
        );
        for key in ['y', '1'] {
            let answer = type_keys(&mut write(), [char_key(key)], ANSWER_DELAY);
            assert_eq!(answer, Some(Answer::AllowOnce));
        }
    }

    #[test]
    fn control_and_alt_combinations_are_no_answers() {
        let enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
        for modifiers in [KeyModifiers::CONTROL, KeyModifiers::ALT] {
            for mut dlg in [write(), shell()] {
                for key in "y1s2prYPRn".chars() {
                    let key = KeyEvent::new(KeyCode::Char(key), modifiers);
                    assert_eq!(type_keys(&mut dlg, [key], ANSWER_DELAY), None, "{key:?}");
                    assert_eq!(dlg.selected_option, ConfirmChoice::Deny, "{key:?}");
                }
                let key = KeyEvent::new(KeyCode::Enter, modifiers);
                assert_eq!(type_keys(&mut dlg, [key], ANSWER_DELAY), None);
                assert_eq!(
                    type_keys(&mut dlg, [enter], ANSWER_DELAY),
                    Some(Answer::Deny)
                );
            }
        }
    }

    #[test]
    fn a_choice_that_is_not_offered_cannot_be_selected() {
        for (mut dlg, key) in [(write(), 'r'), (shell(), 'p')] {
            assert_eq!(type_keys(&mut dlg, [char_key(key)], ANSWER_DELAY), None);
            assert_eq!(dlg.selected_option, ConfirmChoice::Deny);
        }
    }

    #[test]
    fn scrolling_works_at_once_and_does_not_restart_the_delay() {
        let mut dlg = write();
        let start = Instant::now();
        dlg.mark_shown(start);
        let down = KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE);
        let timing = KeyTiming::at(start + ANSWER_DELAY / 2);
        press(&mut dlg, down, LIMITS, timing);
        assert_eq!(dlg.scroll_offset, 3);
        assert!(dlg.takes_answers(start + ANSWER_DELAY));
    }
}
