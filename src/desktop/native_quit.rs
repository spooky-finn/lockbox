//! AppKit termination waits for every window's background vault flush.

use objc2::{
    class, ffi, msg_send,
    runtime::{AnyClass, AnyObject, Bool, Imp, Sel},
    sel,
};
use std::cell::{Cell, RefCell};

#[derive(Default)]
struct Quit {
    windows: usize,
    waiting: bool,
}

impl Quit {
    fn request(&mut self) -> bool {
        self.waiting = self.windows != 0;
        self.waiting
    }

    fn drained(&mut self) -> bool {
        self.windows -= 1;
        self.windows == 0 && std::mem::take(&mut self.waiting)
    }
}

thread_local! {
    static QUIT: RefCell<Quit> = RefCell::new(Quit::default());
    static INSTALLED: Cell<bool> = const { Cell::new(false) };
}

pub(super) struct Window(Cell<bool>);

impl Window {
    pub(super) fn register() -> Self {
        INSTALLED.with(|installed| {
            if !installed.get() {
                installed.set(install());
            }
        });
        QUIT.with(|quit| quit.borrow_mut().windows += 1);
        Self(Cell::new(false))
    }

    pub(super) fn pending() -> bool {
        QUIT.with(|quit| quit.borrow().waiting)
    }

    pub(super) fn finish(&self) {
        if self.0.replace(true)
            || !QUIT
                .try_with(|quit| quit.borrow_mut().drained())
                .unwrap_or(false)
        {
            return;
        }
        // The final window's event loop is still running, on the AppKit thread.
        unsafe {
            let app: *mut AnyObject = msg_send![class!(NSApplication), sharedApplication];
            let _: () = msg_send![app, replyToApplicationShouldTerminate: Bool::YES];
        }
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        self.finish();
    }
}

fn install() -> bool {
    // Tao owns the existing delegate. Add only this optional method, keeping
    // Tao's lifecycle and URL handlers on the same delegate instance.
    unsafe {
        let app: *mut AnyObject = msg_send![class!(NSApplication), sharedApplication];
        let delegate: *mut AnyObject = msg_send![app, delegate];
        let Some(delegate) = delegate.as_ref() else {
            return false;
        };
        let selector = sel!(applicationShouldTerminate:);
        let class = delegate.class() as *const AnyClass as *mut AnyClass;
        let method: Imp = std::mem::transmute(should_terminate as Terminate);
        ffi::class_addMethod(class, selector, method, c"Q@:@".as_ptr()).as_bool()
    }
}

type Terminate = extern "C-unwind" fn(*mut AnyObject, Sel, *mut AnyObject) -> usize;

extern "C-unwind" fn should_terminate(_: *mut AnyObject, _: Sel, _: *mut AnyObject) -> usize {
    const TERMINATE_NOW: usize = 1;
    const TERMINATE_LATER: usize = 2;
    if QUIT.with(|quit| quit.borrow_mut().request()) {
        TERMINATE_LATER
    } else {
        TERMINATE_NOW
    }
}

#[cfg(test)]
mod tests {
    use super::Quit;

    #[test]
    fn only_the_last_window_finishes_a_native_quit() {
        let mut quit = Quit {
            windows: 2,
            waiting: false,
        };
        assert!(quit.request());
        assert!(!quit.drained());
        assert!(quit.waiting);
        assert!(quit.drained());
        assert!(!quit.request());
    }
}
