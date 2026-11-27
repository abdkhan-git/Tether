//! Whether the primary mouse button is held right now.
//!
//! Drop (F4) starts dragging an item out of Tether only while the button is
//! still down: the item is written out first, which can take a moment, and a
//! drag begun after the button was let go would drop wherever the cursor
//! happened to be (and hold the app's main thread while it waits).

/// `Some(true)` while the primary button (the left one, or the right one if
/// the buttons are swapped) is down, `Some(false)` when it is not, `None`
/// where this cannot be read (macOS and Linux for now: callers go ahead).
pub fn primary_button_down() -> Option<bool> {
    imp()
}

#[cfg(windows)]
fn imp() -> Option<bool> {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, VK_LBUTTON, VK_RBUTTON};
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_SWAPBUTTON};
    // SAFETY: GetSystemMetrics takes an index and returns a number; no
    // pointers or handles are involved.
    let swapped = unsafe { GetSystemMetrics(SM_SWAPBUTTON) } != 0;
    let key = if swapped { VK_RBUTTON } else { VK_LBUTTON };
    // SAFETY: GetAsyncKeyState takes a virtual-key code and returns its state;
    // no pointers or handles are involved.
    let state = unsafe { GetAsyncKeyState(i32::from(key)) };
    // The most significant bit is set while the key is down.
    Some(state < 0)
}

#[cfg(not(windows))]
fn imp() -> Option<bool> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_button_state_can_be_read() {
        // Nobody holds the mouse during a test run; on Windows this reads
        // the real state, elsewhere it says it cannot.
        let state = primary_button_down();
        assert!(if cfg!(windows) { state.is_some() } else { state.is_none() });
    }
}
