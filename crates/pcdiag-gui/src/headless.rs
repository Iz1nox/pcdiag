//! A Slint platform without a window: its only window is an off-screen
//! buffer and its clock moves only when told to. Used by `--screenshot`
//! and by the tests that click through components.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Key, Platform, PlatformError, WindowAdapter, WindowEvent};
use slint::{LogicalPosition, PhysicalSize, Rgb8Pixel};

struct HeadlessPlatform {
    window: Rc<MinimalSoftwareWindow>,
    clock: Rc<Cell<Duration>>,
}

impl Platform for HeadlessPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        Ok(self.window.clone())
    }

    fn duration_since_start(&self) -> Duration {
        self.clock.get()
    }
}

/// The off-screen window, and the input to send to it.
pub struct Headless {
    window: Rc<MinimalSoftwareWindow>,
    clock: Rc<Cell<Duration>>,
    size: PhysicalSize,
}

impl Headless {
    /// Installs the platform for this thread. Must come before any other
    /// Slint call on it.
    pub fn install(width: u32, height: u32) -> Result<Self, PlatformError> {
        let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        let clock = Rc::new(Cell::new(Duration::ZERO));
        slint::platform::set_platform(Box::new(HeadlessPlatform {
            window: window.clone(),
            clock: clock.clone(),
        }))
        .map_err(|e| PlatformError::Other(e.to_string()))?;
        let size = PhysicalSize::new(width, height);
        window.set_size(size);
        Ok(Self {
            window,
            clock,
            size,
        })
    }

    /// Lets every running transition finish. Two steps: the first one
    /// starts the animations that a property change has just requested.
    pub fn settle(&self) {
        for _ in 0..2 {
            self.clock.set(self.clock.get() + Duration::from_secs(2));
            slint::platform::update_timers_and_animations();
            self.render();
        }
    }

    /// Moves the clock by less than a transition takes.
    #[cfg(test)]
    pub fn advance(&self, milliseconds: u64) {
        self.clock
            .set(self.clock.get() + Duration::from_millis(milliseconds));
        slint::platform::update_timers_and_animations();
        self.render();
    }

    /// Whether anything on the screen still moves, which keeps the CPU
    /// busy.
    #[cfg(test)]
    pub fn moving(&self) -> bool {
        // Slint knows it from the last redraw of a new moment.
        self.advance(1);
        self.window.window().has_active_animations()
            || slint::platform::duration_until_next_timer_update().is_some()
    }

    pub fn hover(&self, x: f32, y: f32) {
        self.window.dispatch_event(WindowEvent::PointerMoved {
            position: LogicalPosition::new(x, y),
        });
    }

    pub fn tab(&self) {
        let text: slint::SharedString = Key::Tab.into();
        self.window
            .dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
        self.window
            .dispatch_event(WindowEvent::KeyReleased { text });
    }

    #[cfg(test)]
    pub fn click(&self, x: f32, y: f32) {
        let position = LogicalPosition::new(x, y);
        let button = slint::platform::PointerEventButton::Left;
        self.hover(x, y);
        self.window
            .dispatch_event(WindowEvent::PointerPressed { position, button });
        self.window
            .dispatch_event(WindowEvent::PointerReleased { position, button });
    }

    #[cfg(test)]
    pub fn type_text(&self, text: &str) {
        self.window
            .dispatch_event(WindowEvent::KeyPressed { text: text.into() });
        self.window
            .dispatch_event(WindowEvent::KeyReleased { text: text.into() });
    }

    #[cfg(test)]
    pub fn ctrl(&self, key: &str) {
        let control: slint::SharedString = Key::Control.into();
        self.window.dispatch_event(WindowEvent::KeyPressed {
            text: control.clone(),
        });
        self.type_text(key);
        self.window
            .dispatch_event(WindowEvent::KeyReleased { text: control });
    }

    /// The whole window as it looks now, row by row.
    pub fn render(&self) -> Vec<Rgb8Pixel> {
        let width = self.size.width as usize;
        let mut pixels = vec![Rgb8Pixel::default(); width * self.size.height as usize];
        self.window.request_redraw();
        self.window.draw_if_needed(|renderer| {
            renderer.render(&mut pixels, width);
        });
        pixels
    }
}
